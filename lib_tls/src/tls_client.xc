// Copyright 2026 XMOS LIMITED.
// This Software is subject to the terms of the XMOS Public Licence: Version 1.

/*
 * TLS client task: serves tls_if, and drives lib_xtcp (DNS, TCP, SNTP) and
 * the TLS engine (tls_engine.c) for each connection.
 */

#include <xs1.h>
#include <string.h>

#include "tls.h"
#include "tls_engine.h"
#include "xassert.h"

#define DEBUG_UNIT LIB_TLS
#include "debug_print.h"

#define TICK_PERIOD             (XS1_TIMER_HZ / 10)     // 100 ms
#define TICKS_PER_S             (10)
#define TCP_CHUNK               (1460)                  // Largest block given to xtcp send()
#define EVENT_QUEUE_LEN         (16)
#define DNS_TIMEOUT_TICKS       (10 * TICKS_PER_S)
#define SNTP_RETRY_TICKS        (5 * TICKS_PER_S)
#define SNTP_RESYNC_TICKS       (3600 * TICKS_PER_S)
#define SNTP_PORT               (123)
#define NTP_PACKET_LEN          (48)

/* Queue an event for client o, dropping it if the queue is full */
#define PUSH_EVENT(o, type, c)                                              \
  do {                                                                      \
    const unsigned _o = (o);                                                \
    if (ev_count[_o] < EVENT_QUEUE_LEN) {                                   \
      ev_type[_o][(ev_head[_o] + ev_count[_o]) % EVENT_QUEUE_LEN] = (type); \
      ev_conn[_o][(ev_head[_o] + ev_count[_o]) % EVENT_QUEUE_LEN] = (c);    \
      ev_count[_o]++;                                                       \
    }                                                                       \
  } while (0)

#ifndef TLS_TRACE
#define TLS_TRACE               (0)     // 1: print lib_xtcp events and data moved
#endif

#define DNS_NONE                (-1)
#define DNS_SNTP                (-2)

typedef enum {
  CONN_FREE = 0,
  CONN_WAIT_TIME,     // Waiting for SNTP
  CONN_DNS,           // Waiting to resolve, or resolving, the host name
  CONN_TCP,           // TCP connecting
  CONN_TLS,           // TLS handshake
  CONN_OPEN,
  CONN_CLOSED,        // Closed by the server or failed after opening
  CONN_FAILED         // Failed before opening
} conn_state_t;

typedef struct {
  conn_state_t state;
  unsigned owner;
  char host[TLS_HOST_MAX_LEN + 1];
  unsigned host_len;
  uint16_t tcp_port;
  xtcp_ipaddr_t ipaddr;
  int32_t sock;
  int32_t error;
  unsigned deadline;
  unsigned start_time;
  int rx_notified;
  int tx_wanted;
  int tx_blocked;
  int peer_closed;    // The server closed TCP: report the close once its data has been read
} conn_t;

typedef enum {
  SNTP_IDLE = 0,      // Network down
  SNTP_DNS,
  SNTP_WAIT_REPLY,
  SNTP_DONE
} sntp_state_t;

/* Buffers for moving data between xtcp and the engine */
static uint8_t net_buf[TLS_ENGINE_NET_CHUNK];

static void print_ip(const char label[], const xtcp_ipaddr_t ip)
{
  debug_printf("%s %d.%d.%d.%d\n", label, ip[0], ip[1], ip[2], ip[3]);
}

void tls_client(server tls_if i_tls[n_tls], static const unsigned n_tls,
                client xtcp_if i_xtcp,
                const char ca_pem[ca_len], unsigned ca_len)
{
  conn_t conn[TLS_MAX_CONNECTIONS];

  // Events for each client
  uint8_t ev_type[TLS_MAX_CLIENTS][EVENT_QUEUE_LEN];
  int8_t ev_conn[TLS_MAX_CLIENTS][EVENT_QUEUE_LEN];
  unsigned ev_head[TLS_MAX_CLIENTS], ev_count[TLS_MAX_CLIENTS];
  int ev_notified[TLS_MAX_CLIENTS];

  int network_up = 0;
  xtcp_ipaddr_t dns_server = {0, 0, 0, 0};
  int dns_owner = DNS_NONE;
  unsigned dns_deadline = 0;

  sntp_state_t sntp_state = SNTP_IDLE;
  int32_t sntp_sock = -1;
  unsigned sntp_next = 0;
  xtcp_ipaddr_t sntp_ip;

  timer tmr;
  unsigned tick_time;
  unsigned ticks = 0;

  xassert(n_tls <= TLS_MAX_CLIENTS && msg("Too many tls_if clients: increase TLS_MAX_CLIENTS"));

  for (unsigned c = 0; c < TLS_MAX_CONNECTIONS; c++) {
    conn[c].state = CONN_FREE;
    conn[c].sock = -1;
  }
  for (unsigned i = 0; i < TLS_MAX_CLIENTS; i++) {
    ev_head[i] = 0;
    ev_count[i] = 0;
    ev_notified[i] = 0;
  }

  {
    unsigned t0, t1;
    tmr :> t0;
    const int ret = tls_engine_init(ca_pem, ca_len);
    tmr :> t1;
    if (ret != 0) {
      debug_printf("TLS: initialisation failed (%d)\n", ret);
    } else {
      debug_printf("TLS: initialised in %d ms\n", (t1 - t0) / (XS1_TIMER_HZ / 1000));
    }
  }

  tmr :> tick_time;
  tick_time += TICK_PERIOD;

  while (1) {
    // Helpers are written inline as xC cannot pass the interface arrays and
    // local state to functions conveniently; each block is commented.

    select {
      /*
       * lib_xtcp events
       */
      case i_xtcp.event_ready():
        int32_t id;
        const xtcp_event_type_t event = i_xtcp.get_event(id);
        if (TLS_TRACE) {
          debug_printf("TLS trace: xtcp event %d, id %d\n", event, id);
        }
        int c = -1;
        for (unsigned k = 0; k < TLS_MAX_CONNECTIONS; k++) {
          if (conn[k].state != CONN_FREE && conn[k].sock >= 0 && conn[k].sock == id &&
              event != XTCP_DNS_RESULT && event != XTCP_IFUP && event != XTCP_IFDOWN) {
            c = (int)k;
          }
        }

        switch (event) {
          case XTCP_IFUP: {
            const xtcp_ipconfig_t ipconfig = i_xtcp.get_netif_ipconfig(0);
            network_up = 1;
            memcpy(dns_server, ipconfig.gateway, sizeof(xtcp_ipaddr_t));
            print_ip("TLS: network up, DNS server", dns_server);
            sntp_state = SNTP_DNS;
            break;
          }

          case XTCP_IFDOWN:
            debug_printf("TLS: network down\n");
            network_up = 0;
            dns_owner = DNS_NONE;
            sntp_state = SNTP_IDLE;
            sntp_sock = -1;
            for (unsigned k = 0; k < TLS_MAX_CONNECTIONS; k++) {
              if (conn[k].state != CONN_FREE && conn[k].state != CONN_CLOSED &&
                  conn[k].state != CONN_FAILED) {
                const int was_open = (conn[k].state == CONN_OPEN);
                tls_engine_close(k);
                conn[k].sock = -1;
                conn[k].error = TLS_ERROR_NETWORK_DOWN;
                conn[k].state = was_open ? CONN_CLOSED : CONN_FAILED;
                PUSH_EVENT(conn[k].owner, was_open ? TLS_EVENT_CLOSED : TLS_EVENT_CONNECT_FAILED, k);
              }
            }
            break;

          case XTCP_DNS_RESULT: {
            // id is an xtcp_error_code_t
            const int owner = dns_owner;
            dns_owner = DNS_NONE;
            uint8_t name[TLS_HOST_MAX_LEN + 1];
            int ok = (id == XTCP_SUCCESS);
            xtcp_host_t host;
            memset(name, 0, sizeof(name));
            if (owner == DNS_SNTP) {
              memcpy(name, TLS_SNTP_SERVER, strlen(TLS_SNTP_SERVER));
            } else if (owner >= 0 && conn[owner].state == CONN_DNS) {
              memcpy(name, conn[owner].host, conn[owner].host_len);
            } else {
              break;   // The connection has gone
            }
            if (ok) {
              host = i_xtcp.request_host_by_name(name, sizeof(name), dns_server);
              if (host.ipaddr[0] == 0) {
                // The result was for an earlier lookup (of a connection since
                // closed); this name's lookup is now in progress
                dns_owner = owner;
                dns_deadline = ticks + DNS_TIMEOUT_TICKS;
                break;
              }
            }
            if (owner == DNS_SNTP) {
              if (ok) {
                memcpy(sntp_ip, host.ipaddr, sizeof(xtcp_ipaddr_t));
                sntp_state = SNTP_WAIT_REPLY;
                sntp_next = ticks;   // Send now
              } else {
                debug_printf("TLS: cannot resolve %s\n", TLS_SNTP_SERVER);
                sntp_state = SNTP_DNS;
                sntp_next = ticks + SNTP_RETRY_TICKS;
              }
            } else if (ok) {
              memcpy(conn[owner].ipaddr, host.ipaddr, sizeof(xtcp_ipaddr_t));
              conn[owner].state = CONN_TCP;   // Socket opened below
              conn[owner].sock = -1;
            } else {
              debug_printf("TLS: cannot resolve %s\n", conn[owner].host);
              conn[owner].error = TLS_ERROR_DNS;
              conn[owner].state = CONN_FAILED;
              PUSH_EVENT(conn[owner].owner, TLS_EVENT_CONNECT_FAILED, owner);
            }
            break;
          }

          case XTCP_NEW_CONNECTION:
            if (c >= 0 && conn[c].state == CONN_TCP) {
              conn[c].state = CONN_TLS;
              if (tls_engine_open(c, conn[c].host, conn[c].host_len) != 0) {
                conn[c].error = tls_engine_error(c);
              }
            }
            break;

          case XTCP_RECV_DATA:
          case XTCP_RECV_FROM_DATA:
          case XTCP_SENT_DATA:
          case XTCP_RESEND_DATA:
            if (c >= 0) {
              conn[c].tx_blocked = 0;
            } else if (id == sntp_sock && sntp_sock >= 0 &&
                       (event == XTCP_RECV_DATA || event == XTCP_RECV_FROM_DATA)) {
              // lib_xtcp reports data on a connected UDP socket as XTCP_RECV_DATA
              uint8_t reply[NTP_PACKET_LEN + 16];
              const int32_t len = i_xtcp.recv(id, reply, sizeof(reply));
              const uint32_t now = len > 0 ? tls_sntp_parse(reply, len) : 0;
              if (now != 0) {
                tls_engine_set_time(now);
                debug_printf("TLS: time set by SNTP: %u\n", now);
                sntp_state = SNTP_DONE;
                sntp_next = ticks + SNTP_RESYNC_TICKS;
                i_xtcp.close(sntp_sock);
                sntp_sock = -1;
              }
            }
            break;

          case XTCP_TIMED_OUT:
          case XTCP_ABORTED:
          case XTCP_CLOSED:
            if (event == XTCP_CLOSED && c >= 0 && conn[c].state == CONN_OPEN) {
              // lib_xtcp keeps the data received before the close until the
              // socket is closed: keep reading it, and report the close when
              // the application has read everything (see below)
              conn[c].peer_closed = 1;
              break;
            }
            if (event == XTCP_CLOSED) {
              i_xtcp.close(id);
            }
            if (c >= 0) {
              conn[c].sock = -1;
              if (conn[c].state == CONN_OPEN) {
                // Decrypt what has arrived, then report the close below
                (void)tls_engine_run(c);
                tls_engine_close(c);
                conn[c].state = CONN_CLOSED;
                conn[c].error = TLS_ERROR_CLOSED;
                PUSH_EVENT(conn[c].owner, TLS_EVENT_CLOSED, c);
              } else if (conn[c].state == CONN_TCP || conn[c].state == CONN_TLS) {
                debug_printf("TLS: TCP connection to %s failed\n", conn[c].host);
                tls_engine_close(c);
                conn[c].state = CONN_FAILED;
                if (conn[c].error == 0) {
                  conn[c].error = TLS_ERROR_TCP;
                }
                PUSH_EVENT(conn[c].owner, TLS_EVENT_CONNECT_FAILED, c);
              }
            }
            break;

          default:
            break;
        }
        break;

      /*
       * Periodic tick: timeouts, retries and SNTP
       */
      case tmr when timerafter(tick_time) :> void:
        tick_time += TICK_PERIOD;
        ticks++;
        for (unsigned k = 0; k < TLS_MAX_CONNECTIONS; k++) {
          conn[k].tx_blocked = 0;   // Retry sends
          if ((conn[k].state == CONN_WAIT_TIME || conn[k].state == CONN_DNS ||
               conn[k].state == CONN_TCP || conn[k].state == CONN_TLS) &&
              (int)(ticks - conn[k].deadline) >= 0) {
            debug_printf("TLS: connection to %s timed out\n", conn[k].host);
            tls_engine_close(k);
            if (conn[k].sock >= 0) {
              i_xtcp.close(conn[k].sock);
              conn[k].sock = -1;
            }
            conn[k].error = (conn[k].state == CONN_WAIT_TIME) ? TLS_ERROR_NO_TIME : TLS_ERROR_TIMEOUT;
            conn[k].state = CONN_FAILED;
            PUSH_EVENT(conn[k].owner, TLS_EVENT_CONNECT_FAILED, k);
          }
        }
        if (dns_owner != DNS_NONE && (int)(ticks - dns_deadline) >= 0) {
          dns_owner = DNS_NONE;   // The DNS reply is lost
          if (sntp_state == SNTP_DNS) {
            sntp_next = ticks + SNTP_RETRY_TICKS;
          }
        }
        // SNTP: send a request, retry, or resynchronise
        if (network_up && (int)(ticks - sntp_next) >= 0) {
          if (sntp_state == SNTP_DONE) {
            sntp_state = SNTP_DNS;
          } else if (sntp_state == SNTP_WAIT_REPLY) {
            uint8_t request[NTP_PACKET_LEN];
            if (sntp_sock < 0) {
              sntp_sock = i_xtcp.socket(XTCP_PROTOCOL_UDP);
              if (sntp_sock >= 0 && i_xtcp.connect(sntp_sock, SNTP_PORT, sntp_ip) != XTCP_SUCCESS) {
                i_xtcp.close(sntp_sock);
                sntp_sock = -1;
              }
            }
            if (sntp_sock >= 0) {
              tls_sntp_request(request);
              print_ip("TLS: SNTP request to", sntp_ip);
              (void)i_xtcp.send(sntp_sock, request, sizeof(request));
            }
            sntp_next = ticks + SNTP_RETRY_TICKS;
          }
        }
        break;

      /*
       * tls_if
       */
      case i_tls[int i].get_event(int32_t &conn_num) -> tls_event_t result:
        result = TLS_EVENT_NONE;
        conn_num = -1;
        if (ev_count[i] > 0) {
          result = (tls_event_t)ev_type[i][ev_head[i]];
          conn_num = ev_conn[i][ev_head[i]];
          ev_head[i] = (ev_head[i] + 1) % EVENT_QUEUE_LEN;
          ev_count[i]--;
        }
        ev_notified[i] = 0;
        break;

      case i_tls[int i].connect(const char host[host_len], unsigned host_len, uint16_t tcp_port) -> int32_t result:
        int free_conn = -1;
        for (unsigned k = 0; k < TLS_MAX_CONNECTIONS; k++) {
          if (conn[k].state == CONN_FREE && free_conn < 0) {
            free_conn = (int)k;
          }
        }
        if (host_len == 0 || host_len > TLS_HOST_MAX_LEN) {
          result = TLS_ERROR_INVALID;
        } else if (!network_up) {
          result = TLS_ERROR_NETWORK_DOWN;
        } else if (free_conn < 0) {
          result = TLS_ERROR_NO_RESOURCES;
        } else {
          const int k = free_conn;
          memset(conn[k].host, 0, sizeof(conn[k].host));
          memcpy(conn[k].host, host, host_len);
          conn[k].host_len = host_len;
          conn[k].tcp_port = tcp_port;
          conn[k].owner = i;
          conn[k].sock = -1;
          conn[k].error = 0;
          conn[k].rx_notified = 0;
          conn[k].tx_wanted = 0;
          conn[k].tx_blocked = 0;
          conn[k].peer_closed = 0;
          conn[k].deadline = ticks + TLS_CONNECT_TIMEOUT_S * TICKS_PER_S;
          tmr :> conn[k].start_time;
          conn[k].state = (tls_engine_get_time() != 0) ? CONN_DNS : CONN_WAIT_TIME;
          debug_printf("TLS: connecting to %s port %d\n", conn[k].host, tcp_port);
          result = k;
        }
        break;

      case i_tls[int i].send(int32_t c, const uint8_t data[len], unsigned len) -> int32_t result:
        if (c < 0 || c >= TLS_MAX_CONNECTIONS || conn[c].owner != i || conn[c].state == CONN_FREE) {
          result = TLS_ERROR_INVALID;
        } else if (conn[c].state != CONN_OPEN) {
          result = TLS_ERROR_CLOSED;
        } else {
          uint8_t block[256];
          unsigned done = 0;
          while (done < len) {
            unsigned n = len - done;
            if (n > sizeof(block)) {
              n = sizeof(block);
            }
            memcpy(block, &data[done], n);
            const unsigned accepted = tls_engine_app_write(c, block, n);
            done += accepted;
            if (accepted < n) {
              break;
            }
          }
          if (done < len) {
            conn[c].tx_wanted = 1;
          }
          result = done;
        }
        break;

      case i_tls[int i].recv(int32_t c, uint8_t data[len], unsigned len) -> int32_t result:
        if (c < 0 || c >= TLS_MAX_CONNECTIONS || conn[c].owner != i || conn[c].state == CONN_FREE) {
          result = TLS_ERROR_INVALID;
        } else {
          uint8_t block[256];
          unsigned done = 0;
          while (done < len) {
            unsigned n = len - done;
            if (n > sizeof(block)) {
              n = sizeof(block);
            }
            const unsigned got = tls_engine_app_read(c, block, n);
            memcpy(&data[done], block, got);
            done += got;
            if (got < n) {
              break;
            }
          }
          conn[c].rx_notified = 0;
          if (done == 0 && (conn[c].state == CONN_CLOSED || conn[c].state == CONN_FAILED)) {
            result = conn[c].error != 0 ? conn[c].error : TLS_ERROR_CLOSED;
          } else {
            result = done;
          }
        }
        break;

      case i_tls[int i].close(int32_t c):
        if (c >= 0 && c < TLS_MAX_CONNECTIONS && conn[c].owner == i && conn[c].state != CONN_FREE) {
          if (dns_owner == c) {
            dns_owner = DNS_NONE;
          }
          // Drop events still queued for this connection
          unsigned kept = 0;
          for (unsigned e = 0; e < ev_count[i]; e++) {
            const unsigned from = (ev_head[i] + e) % EVENT_QUEUE_LEN;
            if (ev_conn[i][from] != c) {
              const unsigned to = (ev_head[i] + kept) % EVENT_QUEUE_LEN;
              ev_type[i][to] = ev_type[i][from];
              ev_conn[i][to] = ev_conn[i][from];
              kept++;
            }
          }
          ev_count[i] = kept;
          tls_engine_close(c);   // Queues a close_notify alert if open
          if (conn[c].sock >= 0) {
            const unsigned n = tls_engine_net_tx_peek(c, net_buf, TCP_CHUNK);
            if (n > 0) {
              (void)i_xtcp.send(conn[c].sock, net_buf, n);
            }
            i_xtcp.close(conn[c].sock);
            conn[c].sock = -1;
          }
          conn[c].state = CONN_FREE;
        }
        break;

      case i_tls[int i].get_error(int32_t c) -> int32_t result:
        result = (c >= 0 && c < TLS_MAX_CONNECTIONS) ? conn[c].error : TLS_ERROR_INVALID;
        break;

      case i_tls[int i].get_status(tls_status_t &status):
        status.network_up = network_up;
        status.unix_time = tls_engine_get_time();
        status.time_set = (status.unix_time != 0);
        status.heap_peak = tls_engine_heap_peak();
        break;
    }

    /*
     * After each event: move work forward
     */

    // Start the next DNS lookup (SNTP first)
    if (network_up && dns_owner == DNS_NONE) {
      int next = DNS_NONE;
      if (sntp_state == SNTP_DNS && (int)(ticks - sntp_next) >= 0) {
        next = DNS_SNTP;
      } else {
        for (unsigned k = 0; k < TLS_MAX_CONNECTIONS; k++) {
          if (conn[k].state == CONN_DNS && next == DNS_NONE) {
            next = (int)k;
          }
        }
      }
      if (next != DNS_NONE) {
        uint8_t name[TLS_HOST_MAX_LEN + 1];
        memset(name, 0, sizeof(name));
        if (next == DNS_SNTP) {
          memcpy(name, TLS_SNTP_SERVER, strlen(TLS_SNTP_SERVER));
        } else {
          memcpy(name, conn[next].host, conn[next].host_len);
        }
        const xtcp_host_t host = i_xtcp.request_host_by_name(name, sizeof(name), dns_server);
        if (host.ipaddr[0] != 0) {
          // Already known (cached, or a numeric address)
          if (next == DNS_SNTP) {
            memcpy(sntp_ip, host.ipaddr, sizeof(xtcp_ipaddr_t));
            sntp_state = SNTP_WAIT_REPLY;
            sntp_next = ticks;
          } else {
            memcpy(conn[next].ipaddr, host.ipaddr, sizeof(xtcp_ipaddr_t));
            conn[next].state = CONN_TCP;
            conn[next].sock = -1;
          }
        } else {
          dns_owner = next;
          dns_deadline = ticks + DNS_TIMEOUT_TICKS;
        }
      }
    }

    // Connections waiting for the time of day
    if (tls_engine_get_time() != 0) {
      for (unsigned k = 0; k < TLS_MAX_CONNECTIONS; k++) {
        if (conn[k].state == CONN_WAIT_TIME) {
          conn[k].state = CONN_DNS;
        }
      }
    }

    for (unsigned k = 0; k < TLS_MAX_CONNECTIONS; k++) {
      // Open the TCP connection once the address is known
      if (conn[k].state == CONN_TCP && conn[k].sock < 0) {
        print_ip("TLS: TCP connect to", conn[k].ipaddr);
        conn[k].sock = i_xtcp.socket(XTCP_PROTOCOL_TCP);
        if (TLS_TRACE) {
          debug_printf("TLS trace: socket %d\n", conn[k].sock);
        }
        if (conn[k].sock < 0 ||
            i_xtcp.connect(conn[k].sock, conn[k].tcp_port, conn[k].ipaddr) != XTCP_SUCCESS) {
          if (conn[k].sock >= 0) {
            i_xtcp.close(conn[k].sock);
          }
          conn[k].sock = -1;
          conn[k].error = TLS_ERROR_NO_RESOURCES;
          conn[k].state = CONN_FAILED;
          PUSH_EVENT(conn[k].owner, TLS_EVENT_CONNECT_FAILED, k);
        }
      }

      // Move data between xtcp, the engine and the application
      if ((conn[k].state == CONN_TLS || conn[k].state == CONN_OPEN) && conn[k].sock >= 0) {
        int net_empty = 0;    // xtcp had no more data
        for (unsigned pass = 0; pass < 8; pass++) {
          unsigned moved = 0;

          // Network -> engine
          while (tls_engine_net_rx_space(k) >= TLS_ENGINE_NET_CHUNK) {
            const int32_t n = i_xtcp.recv(conn[k].sock, net_buf, sizeof(net_buf));
            if (n <= 0) {
              net_empty = 1;
              break;
            }
            if (TLS_TRACE) {
              debug_printf("TLS trace: %d bytes received\n", n);
            }
            tls_engine_net_rx_push(k, net_buf, n);
            moved += n;
          }

          const conn_state_t before = conn[k].state;
          const int st = tls_engine_run(k);

          // Engine -> network
          while (!conn[k].tx_blocked && tls_engine_net_tx_count(k) > 0) {
            const unsigned n = tls_engine_net_tx_peek(k, net_buf, TCP_CHUNK);
            const int32_t sent = i_xtcp.send(conn[k].sock, net_buf, n);
            if (TLS_TRACE) {
              debug_printf("TLS trace: send %d bytes: %d\n", n, sent);
            }
            if (sent < 0) {
              conn[k].tx_blocked = 1;   // Retried after XTCP_SENT_DATA or the next tick
              break;
            }
            tls_engine_net_tx_consume(k, n);
            moved += n;
          }

          if (before == CONN_TLS && st == TLS_ENGINE_OPEN) {
            unsigned now;
            tmr :> now;
            conn[k].state = CONN_OPEN;
            debug_printf("TLS: %s handshake took %d ms, memory pool peak %d bytes\n",
                         conn[k].host, (now - conn[k].start_time) / (XS1_TIMER_HZ / 1000),
                         tls_engine_heap_peak());
            PUSH_EVENT(conn[k].owner, TLS_EVENT_CONNECTED, k);
          } else if (st == TLS_ENGINE_ERROR || st == TLS_ENGINE_CLOSED) {
            const int was_open = (conn[k].state == CONN_OPEN);
            if (st == TLS_ENGINE_ERROR) {
              conn[k].error = tls_engine_verify_failed(k) ? TLS_ERROR_CERTIFICATE : tls_engine_error(k);
            } else {
              conn[k].error = TLS_ERROR_CLOSED;
            }
            tls_engine_close(k);
            i_xtcp.close(conn[k].sock);
            conn[k].sock = -1;
            conn[k].state = was_open ? CONN_CLOSED : CONN_FAILED;
            PUSH_EVENT(conn[k].owner, was_open ? TLS_EVENT_CLOSED : TLS_EVENT_CONNECT_FAILED, k);
            break;
          }
          if (moved == 0) {
            break;
          }
        }

        // The server closed the connection and everything it sent has been
        // decrypted and read: report the close
        if (conn[k].state == CONN_OPEN && conn[k].peer_closed && net_empty &&
            tls_engine_net_rx_count(k) == 0 && tls_engine_app_rx_count(k) == 0) {
          tls_engine_close(k);
          i_xtcp.close(conn[k].sock);
          conn[k].sock = -1;
          conn[k].state = CONN_CLOSED;
          conn[k].error = TLS_ERROR_CLOSED;
          PUSH_EVENT(conn[k].owner, TLS_EVENT_CLOSED, k);
        }
      }

      // Application notifications
      if (conn[k].state != CONN_FREE) {
        const unsigned o = conn[k].owner;
        if (tls_engine_app_rx_count(k) > 0 && !conn[k].rx_notified) {
          conn[k].rx_notified = 1;
          PUSH_EVENT(o, TLS_EVENT_RECV_DATA, k);
        }
        if (conn[k].tx_wanted && conn[k].state == CONN_OPEN && tls_engine_app_tx_space(k) > 0) {
          conn[k].tx_wanted = 0;
          PUSH_EVENT(o, TLS_EVENT_SEND_READY, k);
        }
      }
    }

    for (unsigned i = 0; i < n_tls; i++) {
      if (ev_count[i] > 0 && !ev_notified[i]) {
        ev_notified[i] = 1;
        i_tls[i].event_ready();
      }
    }
  }
}
