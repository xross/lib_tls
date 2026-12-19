// Copyright 2026 XMOS LIMITED.
// This Software is subject to the terms of the XMOS Public Licence: Version 1.
#ifndef TLS_ENGINE_H_
#define TLS_ENGINE_H_

/*
 * TLS engine: the Mbed TLS side of the TLS client (tls_engine.c).
 *
 * Each connection has four byte queues. The xC task (tls_client.xc) moves
 * bytes between the network queues and lib_xtcp, and between the
 * application queues and tls_if. tls_engine_run() runs Mbed TLS between
 * them, without blocking. All functions must be called from one thread.
 *
 *   network -> net_rx -> Mbed TLS -> app_rx -> application
 *   network <- net_tx <- Mbed TLS <- app_tx <- application
 */

#include <stdint.h>
#include <xccompat.h>

/* Connection states returned by tls_engine_run() */
#define TLS_ENGINE_HANDSHAKE   1
#define TLS_ENGINE_OPEN        2
#define TLS_ENGINE_CLOSED      3   // Closed by the server (close_notify)
#define TLS_ENGINE_ERROR       4

/* Largest data block lib_xtcp hands over in one recv() */
#define TLS_ENGINE_NET_CHUNK   2048

/** Initialise Mbed TLS and parse the trusted root certificates.
 *  Returns 0, or an Mbed TLS or PSA error code. */
int tls_engine_init(const char ca_pem[], unsigned ca_len);

/** Prepare connection c for a handshake with the given host. */
int tls_engine_open(unsigned c, const char host[], unsigned host_len);

/** Run the handshake, or move data between Mbed TLS and the queues.
 *  Returns a TLS_ENGINE_ state. */
int tls_engine_run(unsigned c);

/** Send a close_notify alert (if open) and free the connection. */
void tls_engine_close(unsigned c);

/** The Mbed TLS error which ended the connection, or 0. */
int tls_engine_error(unsigned c);

/** Non-zero if the handshake failed in certificate verification. */
int tls_engine_verify_failed(unsigned c);

/* Network queues */
unsigned tls_engine_net_rx_space(unsigned c);

/** Received bytes not yet given to Mbed TLS. */
unsigned tls_engine_net_rx_count(unsigned c);
void tls_engine_net_rx_push(unsigned c, const uint8_t data[], unsigned len);
unsigned tls_engine_net_tx_count(unsigned c);
unsigned tls_engine_net_tx_peek(unsigned c, uint8_t data[], unsigned max_len);
void tls_engine_net_tx_consume(unsigned c, unsigned len);

/* Application queues */
unsigned tls_engine_app_write(unsigned c, const uint8_t data[], unsigned len);
unsigned tls_engine_app_read(unsigned c, uint8_t data[], unsigned len);
unsigned tls_engine_app_rx_count(unsigned c);
unsigned tls_engine_app_tx_space(unsigned c);

/** Peak use of the Mbed TLS memory pool, in bytes. */
unsigned tls_engine_heap_peak(void);

/** Set the time of day (seconds since 1970) for certificate checks. */
void tls_engine_set_time(uint32_t unix_seconds);

/** The time of day, or 0 if not set. */
uint32_t tls_engine_get_time(void);

/* SNTP: build a request into data[48]; parse a reply, returning the time in
 * seconds since 1970 or 0 if the reply is not valid. */
void tls_sntp_request(uint8_t data[]);
uint32_t tls_sntp_parse(const uint8_t data[], unsigned len);

#endif // TLS_ENGINE_H_
