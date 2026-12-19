// Copyright 2026 XMOS LIMITED.
// This Software is subject to the terms of the XMOS Public Licence: Version 1.
#ifndef HTTPS_TESTS_H_
#define HTTPS_TESTS_H_

#include <stdint.h>
#include <xccompat.h>

#define TEST_NAME_MAX   (48)
#define TEST_HOST_MAX   (64)

unsigned https_test_count(void);

/** Get test i. Returns the length of the host name. */
unsigned https_test_get(unsigned i, char name[], char host[],
                        REFERENCE_PARAM(unsigned, tcp_port),
                        REFERENCE_PARAM(int, expect_connect));

/** Write the HTTP request for test i. Returns its length. */
unsigned https_test_request(unsigned i, uint8_t request[], unsigned max_len);

/** Print len bytes of text. */
void https_print_text(const uint8_t data[], unsigned len);

/** Print a tls_error_t or Mbed TLS error code with its meaning. */
void https_print_error(int32_t error);

#endif // HTTPS_TESTS_H_
