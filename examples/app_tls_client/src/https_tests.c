// Copyright 2026 XMOS LIMITED.
// This Software is subject to the terms of the XMOS Public Licence: Version 1.

/* The HTTPS tests run by https_test.xc. */

#include <stdio.h>
#include <string.h>
#include <xccompat.h>
#include "https_tests.h"
#include "tls.h"

#define DEBUG_UNIT APP
#include "debug_print.h"

typedef struct {
  const char *name;
  const char *host;
  uint16_t tcp_port;
  const char *path;
  int expect_connect;
} https_test_t;

static const https_test_t tests[] = {
#if defined(TLS_TEST_HOST)
  // openssl s_server on a host, see tools/run_test_servers.sh
  { "local: valid certificate",          TLS_TEST_HOST, 4433, "/", 1 },
  { "local: certificate for other host", TLS_TEST_HOST, 4434, "/", 0 },
  { "local: expired certificate",        TLS_TEST_HOST, 4435, "/", 0 },
  { "local: untrusted issuer",           TLS_TEST_HOST, 4436, "/", 0 },
#endif
  // Expect HTTP 401: no access token is given
  { "Spotify Web API (RSA)",             "api.spotify.com",      443, "/v1/me", 1 },
  { "Spotify accounts (RSA)",            "accounts.spotify.com", 443, "/",      1 },
  { "Spotify images (CDN)",              "i.scdn.co",            443, "/",      1 },
};

unsigned https_test_count(void)
{
  return sizeof(tests) / sizeof(tests[0]);
}

unsigned https_test_get(unsigned i, char name[], char host[],
                        unsigned *tcp_port, int *expect_connect)
{
  strcpy(name, tests[i].name);
  strcpy(host, tests[i].host);
  *tcp_port = tests[i].tcp_port;
  *expect_connect = tests[i].expect_connect;
  return (unsigned)strlen(host);
}

unsigned https_test_request(unsigned i, uint8_t request[], unsigned max_len)
{
  const int n = snprintf((char *)request, max_len,
                         "GET %s HTTP/1.1\r\n"
                         "Host: %s\r\n"
                         "User-Agent: lib_tls/0.1.0 (xcore)\r\n"
                         "Accept: */*\r\n"
                         "Connection: close\r\n"
                         "\r\n",
                         tests[i].path, tests[i].host);
  return (n > 0 && (unsigned)n < max_len) ? (unsigned)n : 0;
}

void https_print_text(const uint8_t data[], unsigned len)
{
  // Printed in short pieces: debug_printf() truncates long strings
  char text[33];
  while (len > 0) {
    unsigned n = len < sizeof(text) - 1 ? len : sizeof(text) - 1;
    memcpy(text, data, n);
    text[n] = '\0';
    debug_printf("%s", text);
    data += n;
    len -= n;
  }
}

void https_print_error(int32_t error)
{
  const char *name;
  switch (error) {
    case TLS_ERROR_INVALID:       name = "invalid parameter"; break;
    case TLS_ERROR_NO_RESOURCES:  name = "no free connection"; break;
    case TLS_ERROR_NETWORK_DOWN:  name = "network down"; break;
    case TLS_ERROR_DNS:           name = "DNS lookup failed"; break;
    case TLS_ERROR_TCP:           name = "TCP connection failed"; break;
    case TLS_ERROR_TIMEOUT:       name = "timed out"; break;
    case TLS_ERROR_NO_TIME:       name = "time of day not known"; break;
    case TLS_ERROR_CLOSED:        name = "closed"; break;
    case TLS_ERROR_CERTIFICATE:   name = "certificate verification failed"; break;
    default:                      name = "Mbed TLS error"; break;
  }
  debug_printf("%d (%s)\n", (int)error, name);
}
