// Copyright 2026 XMOS LIMITED.
// This Software is subject to the terms of the XMOS Public Licence: Version 1.

/*
 * TLS engine: runs Mbed TLS for each connection in non-blocking mode, with
 * in-memory I/O between byte queues. See tls_engine.h.
 */

#include <string.h>
#include <time.h>

#include "mbedtls/ssl.h"
#include "mbedtls/x509_crt.h"
#include "mbedtls/error.h"
#include "mbedtls/platform_time.h"
#include "psa/crypto.h"

#include "mbedtls_xcore.h"
#include "tls.h"
#include "tls_engine.h"

#define DEBUG_UNIT LIB_TLS
#include "debug_print.h"

/* Mbed TLS calls through function pointers, so the compiler cannot
 * calculate the stack use of the functions which call it. Each of them is
 * given 4096 words (16 KB) of stack with '#pragma stackfunction'. */

#define NET_RX_SIZE             (4096)
#define NET_TX_SIZE             (6144)
#define APP_RX_SIZE             (2048)
#define APP_TX_SIZE             (2048)

/* Largest application block written at once, and the room it needs in
 * net_tx so that the record always fits (record header and AEAD tag). */
#define WRITE_CHUNK             (1024)
#define RECORD_OVERHEAD         (64)

typedef struct {
  uint8_t *buf;
  unsigned size;
  unsigned head;
  unsigned count;
} queue_t;

typedef struct {
  int in_use;
  int state;
  int error;
  int verify_failed;
  mbedtls_ssl_context ssl;
  queue_t net_rx, net_tx, app_rx, app_tx;
  uint8_t net_rx_buf[NET_RX_SIZE];
  uint8_t net_tx_buf[NET_TX_SIZE];
  uint8_t app_rx_buf[APP_RX_SIZE];
  uint8_t app_tx_buf[APP_TX_SIZE];
} connection_t;

static connection_t conns[TLS_MAX_CONNECTIONS];
static mbedtls_ssl_config conf;
static mbedtls_x509_crt ca_chain;

/* Key exchange groups, fastest first on xcore (see lib_mbedtls). */
static const uint16_t groups[] = {
  MBEDTLS_SSL_IANA_TLS_GROUP_SECP256R1,
  MBEDTLS_SSL_IANA_TLS_GROUP_X25519,
  MBEDTLS_SSL_IANA_TLS_GROUP_SECP384R1,
  MBEDTLS_SSL_IANA_TLS_GROUP_NONE
};

static const char *alpn_list[] = { "http/1.1", NULL };

/*
 * Byte queues
 */
static void queue_init(queue_t *q, uint8_t *buf, unsigned size)
{
  q->buf = buf;
  q->size = size;
  q->head = 0;
  q->count = 0;
}

static unsigned queue_push(queue_t *q, const uint8_t *data, unsigned len)
{
  const unsigned space = q->size - q->count;
  if (len > space) {
    len = space;
  }
  for (unsigned i = 0; i < len; i++) {
    q->buf[(q->head + q->count + i) % q->size] = data[i];
  }
  q->count += len;
  return len;
}

static unsigned queue_peek(const queue_t *q, uint8_t *data, unsigned len)
{
  if (len > q->count) {
    len = q->count;
  }
  for (unsigned i = 0; i < len; i++) {
    data[i] = q->buf[(q->head + i) % q->size];
  }
  return len;
}

static void queue_consume(queue_t *q, unsigned len)
{
  if (len > q->count) {
    len = q->count;
  }
  q->head = (q->head + len) % q->size;
  q->count -= len;
}

static unsigned queue_pop(queue_t *q, uint8_t *data, unsigned len)
{
  len = queue_peek(q, data, len);
  queue_consume(q, len);
  return len;
}

/*
 * Mbed TLS I/O callbacks
 */
static int bio_send(void *ctx, const unsigned char *buf, size_t len)
{
  connection_t *conn = (connection_t *)ctx;
  const unsigned n = queue_push(&conn->net_tx, buf, (unsigned)len);
  return n == 0 ? MBEDTLS_ERR_SSL_WANT_WRITE : (int)n;
}

static int bio_recv(void *ctx, unsigned char *buf, size_t len)
{
  connection_t *conn = (connection_t *)ctx;
  const unsigned n = queue_pop(&conn->net_rx, buf, (unsigned)len);
  return n == 0 ? MBEDTLS_ERR_SSL_WANT_READ : (int)n;
}

static void print_error(const char *what, int ret)
{
  char text[100];
  mbedtls_strerror(ret, text, sizeof(text));
  debug_printf("TLS: %s: -0x%x %s\n", what, -ret, text);
}

/*
 * Engine
 */
#pragma stackfunction 4096
int tls_engine_init(const char ca_pem[], unsigned ca_len)
{
  int ret = mbedtls_xcore_init();
  if (ret != 0) {
    debug_printf("TLS: mbedtls_xcore_init() failed: %d\n", ret);
    return ret;
  }

  mbedtls_x509_crt_init(&ca_chain);
  ret = mbedtls_x509_crt_parse(&ca_chain, (const unsigned char *)ca_pem, ca_len);
  if (ret < 0) {
    print_error("cannot parse the root certificates", ret);
    return ret;
  }
  if (ret > 0) {
    debug_printf("TLS: %d root certificates could not be parsed\n", ret);
  }

  mbedtls_ssl_config_init(&conf);
  ret = mbedtls_ssl_config_defaults(&conf, MBEDTLS_SSL_IS_CLIENT,
                                    MBEDTLS_SSL_TRANSPORT_STREAM, MBEDTLS_SSL_PRESET_DEFAULT);
  if (ret != 0) {
    print_error("mbedtls_ssl_config_defaults", ret);
    return ret;
  }
  mbedtls_ssl_conf_authmode(&conf, MBEDTLS_SSL_VERIFY_REQUIRED);
  mbedtls_ssl_conf_ca_chain(&conf, &ca_chain, NULL);
  mbedtls_ssl_conf_groups(&conf, groups);
  ret = mbedtls_ssl_conf_alpn_protocols(&conf, alpn_list);
  if (ret != 0) {
    print_error("mbedtls_ssl_conf_alpn_protocols", ret);
    return ret;
  }
  return 0;
}

#pragma stackfunction 4096
int tls_engine_open(unsigned c, const char host[], unsigned host_len)
{
  char hostname[TLS_HOST_MAX_LEN + 1];
  connection_t *conn = &conns[c];

  if (c >= TLS_MAX_CONNECTIONS || host_len > TLS_HOST_MAX_LEN) {
    return TLS_ERROR_INVALID;
  }
  if (conn->in_use) {
    tls_engine_close(c);
  }

  memset(conn, 0, sizeof(*conn));
  queue_init(&conn->net_rx, conn->net_rx_buf, NET_RX_SIZE);
  queue_init(&conn->net_tx, conn->net_tx_buf, NET_TX_SIZE);
  queue_init(&conn->app_rx, conn->app_rx_buf, APP_RX_SIZE);
  queue_init(&conn->app_tx, conn->app_tx_buf, APP_TX_SIZE);
  conn->in_use = 1;
  conn->state = TLS_ENGINE_HANDSHAKE;

  memcpy(hostname, host, host_len);
  hostname[host_len] = '\0';

  mbedtls_ssl_init(&conn->ssl);
  int ret = mbedtls_ssl_setup(&conn->ssl, &conf);
  if (ret == 0) {
    // The name sent as SNI and checked against the certificate
    ret = mbedtls_ssl_set_hostname(&conn->ssl, hostname);
  }
  if (ret != 0) {
    print_error("cannot set up the connection", ret);
    conn->state = TLS_ENGINE_ERROR;
    conn->error = ret;
    return ret;
  }
  mbedtls_ssl_set_bio(&conn->ssl, conn, bio_send, bio_recv, NULL);
  return 0;
}

static void report_verify_failure(connection_t *conn)
{
  char text[256];
  const uint32_t flags = mbedtls_ssl_get_verify_result(&conn->ssl);
  if (flags != 0) {
    conn->verify_failed = 1;
    mbedtls_x509_crt_verify_info(text, sizeof(text), "  ", flags);
    debug_printf("TLS: certificate verification failed:\n%s", text);
  }
}

static int run_handshake(connection_t *conn)
{
  const int ret = mbedtls_ssl_handshake(&conn->ssl);
  if (ret == 0) {
    conn->state = TLS_ENGINE_OPEN;
    debug_printf("TLS: connected, %s, %s\n", mbedtls_ssl_get_version(&conn->ssl),
                 mbedtls_ssl_get_ciphersuite(&conn->ssl));
  } else if (ret != MBEDTLS_ERR_SSL_WANT_READ && ret != MBEDTLS_ERR_SSL_WANT_WRITE) {
    print_error("handshake failed", ret);
    report_verify_failure(conn);
    conn->state = TLS_ENGINE_ERROR;
    conn->error = ret;
  }
  return conn->state;
}

static int run_open(connection_t *conn)
{
  uint8_t block[WRITE_CHUNK];
  int ret;

  // Encrypt application data while the record will fit in net_tx
  while (conn->app_tx.count > 0 &&
         conn->net_tx.size - conn->net_tx.count >= WRITE_CHUNK + RECORD_OVERHEAD) {
    const unsigned len = queue_peek(&conn->app_tx, block, sizeof(block));
    ret = mbedtls_ssl_write(&conn->ssl, block, len);
    if (ret > 0) {
      queue_consume(&conn->app_tx, (unsigned)ret);
    } else if (ret == MBEDTLS_ERR_SSL_WANT_READ || ret == MBEDTLS_ERR_SSL_WANT_WRITE) {
      break;
    } else {
      print_error("write failed", ret);
      conn->state = TLS_ENGINE_ERROR;
      conn->error = ret;
      return conn->state;
    }
  }

  // Decrypt received data while there is room for it
  while (conn->app_rx.size - conn->app_rx.count > 0) {
    unsigned space = conn->app_rx.size - conn->app_rx.count;
    if (space > sizeof(block)) {
      space = sizeof(block);
    }
    ret = mbedtls_ssl_read(&conn->ssl, block, space);
    if (ret > 0) {
      queue_push(&conn->app_rx, block, (unsigned)ret);
    } else if (ret == MBEDTLS_ERR_SSL_WANT_READ || ret == MBEDTLS_ERR_SSL_WANT_WRITE) {
      break;
#if defined(MBEDTLS_ERR_SSL_RECEIVED_NEW_SESSION_TICKET)
    } else if (ret == MBEDTLS_ERR_SSL_RECEIVED_NEW_SESSION_TICKET) {
      continue;   // TLS 1.3 session tickets are not used
#endif
    } else if (ret == 0 || ret == MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY) {
      conn->state = TLS_ENGINE_CLOSED;
      break;
    } else {
      print_error("read failed", ret);
      conn->state = TLS_ENGINE_ERROR;
      conn->error = ret;
      break;
    }
  }
  return conn->state;
}

#pragma stackfunction 4096
int tls_engine_run(unsigned c)
{
  connection_t *conn = &conns[c];
  if (c >= TLS_MAX_CONNECTIONS || !conn->in_use) {
    return TLS_ENGINE_ERROR;
  }
  if (conn->state == TLS_ENGINE_HANDSHAKE) {
    run_handshake(conn);
  }
  if (conn->state == TLS_ENGINE_OPEN) {
    run_open(conn);
  }
  return conn->state;
}

#pragma stackfunction 4096
void tls_engine_close(unsigned c)
{
  connection_t *conn = &conns[c];
  if (c >= TLS_MAX_CONNECTIONS || !conn->in_use) {
    return;
  }
  if (conn->state == TLS_ENGINE_OPEN) {
    (void)mbedtls_ssl_close_notify(&conn->ssl);
  }
  mbedtls_ssl_free(&conn->ssl);
  conn->in_use = 0;
}

int tls_engine_error(unsigned c)
{
  return c < TLS_MAX_CONNECTIONS ? conns[c].error : 0;
}

int tls_engine_verify_failed(unsigned c)
{
  return c < TLS_MAX_CONNECTIONS ? conns[c].verify_failed : 0;
}

unsigned tls_engine_net_rx_space(unsigned c)
{
  return conns[c].net_rx.size - conns[c].net_rx.count;
}

void tls_engine_net_rx_push(unsigned c, const uint8_t data[], unsigned len)
{
  (void)queue_push(&conns[c].net_rx, data, len);
}

unsigned tls_engine_net_tx_count(unsigned c)
{
  return conns[c].net_tx.count;
}

unsigned tls_engine_net_tx_peek(unsigned c, uint8_t data[], unsigned max_len)
{
  return queue_peek(&conns[c].net_tx, data, max_len);
}

void tls_engine_net_tx_consume(unsigned c, unsigned len)
{
  queue_consume(&conns[c].net_tx, len);
}

unsigned tls_engine_app_write(unsigned c, const uint8_t data[], unsigned len)
{
  return queue_push(&conns[c].app_tx, data, len);
}

unsigned tls_engine_app_read(unsigned c, uint8_t data[], unsigned len)
{
  return queue_pop(&conns[c].app_rx, data, len);
}

unsigned tls_engine_net_rx_count(unsigned c)
{
  return conns[c].net_rx.count;
}

unsigned tls_engine_app_rx_count(unsigned c)
{
  return conns[c].app_rx.count;
}

unsigned tls_engine_app_tx_space(unsigned c)
{
  return conns[c].app_tx.size - conns[c].app_tx.count;
}

unsigned tls_engine_heap_peak(void)
{
  size_t current, peak;
  mbedtls_xcore_heap_usage(&current, &peak);
  return (unsigned)peak;
}

void tls_engine_set_time(uint32_t unix_seconds)
{
  mbedtls_xcore_set_time(unix_seconds);
}

// mbedtls_time is a function pointer, so its stack use is given here
#pragma stackfunction 256
uint32_t tls_engine_get_time(void)
{
  if (!mbedtls_xcore_time_is_set()) {
    return 0;
  }
  return (uint32_t)mbedtls_time(NULL);
}

/*
 * SNTP (RFC 4330)
 */
#define NTP_PACKET_LEN      (48)
#define NTP_UNIX_OFFSET     (2208988800u)   // Seconds from 1900 to 1970

void tls_sntp_request(uint8_t data[])
{
  memset(data, 0, NTP_PACKET_LEN);
  data[0] = (0 << 6) | (4 << 3) | 3;   // No leap warning, version 4, client
}

uint32_t tls_sntp_parse(const uint8_t data[], unsigned len)
{
  if (len < NTP_PACKET_LEN) {
    return 0;
  }
  const unsigned mode = data[0] & 7;
  const unsigned stratum = data[1];
  if (mode != 4 || stratum == 0 || stratum > 15) {
    return 0;   // Not a server reply, or a kiss-of-death
  }
  // Transmit timestamp, seconds part
  const uint32_t ntp = ((uint32_t)data[40] << 24) | ((uint32_t)data[41] << 16) |
                       ((uint32_t)data[42] << 8) | data[43];
  if (ntp < NTP_UNIX_OFFSET) {
    return 0;
  }
  return ntp - NTP_UNIX_OFFSET;
}
