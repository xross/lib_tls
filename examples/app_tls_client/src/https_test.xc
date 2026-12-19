// Copyright 2026 XMOS LIMITED.
// This Software is subject to the terms of the XMOS Public Licence: Version 1.

/*
 * HTTPS tests: for each server in https_tests.c, connect, send an HTTP GET
 * and print the start of the response. Tests of bad certificates expect the
 * connection to fail.
 */

#include <xs1.h>
#include <string.h>

#include "tls.h"
#include "https_tests.h"

#define DEBUG_UNIT APP
#include "debug_print.h"

#define POLL_TICKS          (XS1_TIMER_HZ / 2)
#define TEST_TIMEOUT_S      (45)    // Counted in seconds: timerafter() handles under 21 s
#define SHOW_BYTES          (600)   // Bytes of each response printed

void https_test(client tls_if i_tls)
{
  timer tmr;
  unsigned t;
  tls_status_t status;
  unsigned passed = 0;
  const unsigned n_tests = https_test_count();

  // Wait for the network and the time of day
  do {
    tmr :> t;
    tmr when timerafter(t + POLL_TICKS) :> void;
    i_tls.get_status(status);
  } while (!status.network_up || !status.time_set);
  debug_printf("Tests: network up, time %u. Running %d tests\n", status.unix_time, n_tests);

  for (unsigned test = 0; test < n_tests; test++) {
    char name[TEST_NAME_MAX];
    char host[TEST_HOST_MAX];
    uint8_t request[256];
    uint8_t data[256];
    unsigned tcp_port;
    int expect_connect;
    unsigned host_len = https_test_get(test, name, host, tcp_port, expect_connect);
    int connected = 0, done = 0, failed_error = 0;
    unsigned received = 0, shown = 0;
    unsigned start, next_second, elapsed_s = 0;

    debug_printf("\n=== Test %d: %s (%s:%d)\n", test + 1, name, host, tcp_port);
    tmr :> start;
    next_second = start + XS1_TIMER_HZ;

    const int32_t conn = i_tls.connect(host, host_len, tcp_port);
    if (conn < 0) {
      debug_printf("connect() failed: ");
      https_print_error(conn);
      continue;
    }

    while (!done) {
      select {
        case i_tls.event_ready():
          int32_t c;
          const tls_event_t event = i_tls.get_event(c);
          if (c != conn) {
            break;
          }
          switch (event) {
            case TLS_EVENT_CONNECTED: {
              unsigned now;
              tmr :> now;
              connected = 1;
              debug_printf("Connected after %d ms\n", (now - start) / (XS1_TIMER_HZ / 1000));
              const unsigned len = https_test_request(test, request, sizeof(request));
              const int32_t sent = i_tls.send(conn, request, len);
              if (sent != len) {
                debug_printf("send() returned %d of %d\n", sent, len);
              }
              break;
            }
            case TLS_EVENT_CONNECT_FAILED:
              failed_error = i_tls.get_error(conn);
              debug_printf("Connection failed: ");
              https_print_error(failed_error);
              done = 1;
              break;
            case TLS_EVENT_RECV_DATA:
            case TLS_EVENT_CLOSED: {
              int32_t n;
              while ((n = i_tls.recv(conn, data, sizeof(data))) > 0) {
                received += n;
                if (shown < SHOW_BYTES) {
                  unsigned show = n;
                  if (show > SHOW_BYTES - shown) {
                    show = SHOW_BYTES - shown;
                  }
                  https_print_text(data, show);
                  shown += show;
                }
              }
              if (event == TLS_EVENT_CLOSED || n < 0) {
                unsigned now;
                tmr :> now;
                debug_printf("\n--- Closed after %d ms, %d bytes received\n",
                             (now - start) / (XS1_TIMER_HZ / 1000), received);
                done = 1;
              }
              break;
            }
            default:
              break;
          }
          break;

        case tmr when timerafter(next_second) :> void:
          next_second += XS1_TIMER_HZ;
          if (++elapsed_s >= TEST_TIMEOUT_S) {
            debug_printf("Test timed out\n");
            done = 1;
          }
          break;
      }
    }
    i_tls.close(conn);

    // Bad certificates must be rejected in certificate verification, not fail otherwise
    const int ok = expect_connect ? (connected && received > 0)
                                  : (!connected && failed_error == TLS_ERROR_CERTIFICATE);
    if (ok) {
      passed++;
    }
    debug_printf("=== Test %d: %s\n", test + 1, ok ? "PASS" : "FAIL");
  }

  i_tls.get_status(status);
  debug_printf("\n%s: %d of %d tests passed. Mbed TLS memory pool peak %d bytes\n",
               passed == n_tests ? "PASS" : "FAIL", passed, n_tests, status.heap_peak);
  while (1) {
    tmr :> t;
    tmr when timerafter(t + XS1_TIMER_HZ) :> void;
  }
}
