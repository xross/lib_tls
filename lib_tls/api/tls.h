// Copyright 2026 XMOS LIMITED.
// This Software is subject to the terms of the XMOS Public Licence: Version 1.
#ifndef TLS_H_
#define TLS_H_

/**
 * \file tls.h
 * \brief TLS client over lib_xtcp, using Mbed TLS (lib_mbedtls).
 *
 * The tls_client() task makes TLS 1.2 and TLS 1.3 connections to servers,
 * verifies their certificates against a set of trusted root certificates,
 * and gets the time of day by SNTP so that certificate dates can be checked.
 * Applications use it through tls_if.
 */

#include <stdint.h>
#include <stddef.h>
#include <xccompat.h>
#include "xtcp.h"

#ifdef __tls_conf_h_exists__
#include "tls_conf.h"
#endif

#ifndef TLS_MAX_CONNECTIONS
/** Maximum number of simultaneous TLS connections. Each uses about 40 KB:
 *  14 KB of buffers in the task and about 25 KB of the Mbed TLS memory pool. */
#define TLS_MAX_CONNECTIONS     (2)
#endif

#ifndef TLS_MAX_CLIENTS
/** Maximum number of tls_if clients. */
#define TLS_MAX_CLIENTS         (2)
#endif

#ifndef TLS_HOST_MAX_LEN
/** Maximum length of a server host name. */
#define TLS_HOST_MAX_LEN        (63)
#endif

#ifndef TLS_CONNECT_TIMEOUT_S
/** Time allowed for DNS, TCP connection and TLS handshake, in seconds. */
#define TLS_CONNECT_TIMEOUT_S   (30)
#endif

#ifndef TLS_SNTP_SERVER
/** SNTP server for the time of day. */
#define TLS_SNTP_SERVER         "pool.ntp.org"
#endif

/** Event reported to a tls_if client. */
typedef enum tls_event_t {
  TLS_EVENT_NONE = 0,         /**< No event. */
  TLS_EVENT_CONNECTED,        /**< The connection is established and the server verified. */
  TLS_EVENT_CONNECT_FAILED,   /**< The connection failed. See get_error(). */
  TLS_EVENT_RECV_DATA,        /**< Data is available to recv(). */
  TLS_EVENT_SEND_READY,       /**< send() can accept more data after accepting less than asked. */
  TLS_EVENT_CLOSED            /**< The server closed the connection, or it failed. Data
                                   already received can still be read with recv(); then
                                   call close(). See get_error(). */
} tls_event_t;

/** Errors returned by tls_if functions and get_error(). Errors from Mbed TLS
 *  (negative values below -0x1000) are passed on as they are. */
typedef enum tls_error_t {
  TLS_OK                  = 0,
  TLS_ERROR_INVALID       = -1,   /**< A parameter is not valid. */
  TLS_ERROR_NO_RESOURCES  = -2,   /**< No free connection. */
  TLS_ERROR_NETWORK_DOWN  = -3,   /**< The network interface is down. */
  TLS_ERROR_DNS           = -4,   /**< The host name could not be resolved. */
  TLS_ERROR_TCP           = -5,   /**< The TCP connection failed, timed out or was reset. */
  TLS_ERROR_TIMEOUT       = -6,   /**< The connection was not established in time. */
  TLS_ERROR_NO_TIME       = -7,   /**< The time of day is not known, so certificates cannot be checked. */
  TLS_ERROR_CLOSED        = -8,   /**< The connection is closed. */
  TLS_ERROR_CERTIFICATE   = -9    /**< The server certificate failed verification. */
} tls_error_t;

/** Status of the TLS client. */
typedef struct tls_status_t {
  int      network_up;      /**< Non-zero when the network interface is up. */
  int      time_set;        /**< Non-zero when the time of day is known. */
  uint32_t unix_time;       /**< Time of day, seconds since 1970, when time_set. */
  unsigned heap_peak;       /**< Peak use of the Mbed TLS memory pool, in bytes. */
} tls_status_t;

#if defined(__XC__) || defined(__DOXYGEN__)

/** Interface to the TLS client.
 *
 *  Connections are identified by a connection number returned by connect().
 *  Functions return straight away; the outcome of connect() and the arrival
 *  of data are reported by events.
 */
typedef interface tls_if {
  /** Notification that one or more events are waiting. */
  [[notification]] slave void event_ready(void);

  /** Read the next event. Clears the notification.
   *  \param conn  Set to the connection number of the event. */
  [[clears_notification]] tls_event_t get_event(int32_t &conn);

  /** Start a connection to a server. TLS_EVENT_CONNECTED or
   *  TLS_EVENT_CONNECT_FAILED follows. The server certificate must be issued
   *  for the host name and chain to one of the trusted root certificates.
   *
   *  \param host      Host name or IPv4 address of the server, not NUL terminated.
   *  \param host_len  Length of the host name.
   *  \param tcp_port      TCP port, normally 443.
   *  \returns         The connection number, or a negative tls_error_t.
   */
  int32_t connect(const char host[host_len], unsigned host_len, uint16_t tcp_port);

  /** Send data. Returns the number of bytes accepted, which may be fewer than
   *  len; TLS_EVENT_SEND_READY follows when more can be accepted. Returns a
   *  negative tls_error_t if the connection is not open. */
  int32_t send(int32_t conn, const uint8_t data[len], unsigned len);

  /** Receive data. Returns the number of bytes copied, 0 if none is
   *  waiting, or a negative tls_error_t once the connection is closed and
   *  all data has been read. */
  int32_t recv(int32_t conn, uint8_t data[len], unsigned len);

  /** Close a connection and free it. Sends a TLS close_notify alert if the
   *  connection is open. No event follows. */
  void close(int32_t conn);

  /** Get the error which ended or failed a connection: a tls_error_t or an
   *  Mbed TLS error code. */
  int32_t get_error(int32_t conn);

  /** Get the status of the TLS client. */
  void get_status(tls_status_t &status);
} tls_if;

/** TLS client task.
 *
 *  Run it on its own thread, on a tile with about 300 KB of free memory. The
 *  compiler calculates its stack: lib_mbedtls puts the function pointers of
 *  Mbed TLS in function pointer groups.
 *
 *  The trusted root certificates are given as a NUL-terminated string of one
 *  or more PEM certificates.
 *
 *  \param i_tls     The tls_if interfaces served.
 *  \param n_tls     Number of tls_if interfaces, at most TLS_MAX_CLIENTS.
 *  \param i_xtcp    Connection to the lib_xtcp task.
 *  \param ca_pem    Trusted root certificates, PEM, NUL terminated.
 *  \param ca_len    Length of ca_pem in bytes, including the NUL.
 */
void tls_client(server tls_if i_tls[n_tls], static const unsigned n_tls,
                client xtcp_if i_xtcp,
                const char ca_pem[ca_len], unsigned ca_len);

#endif // __XC__ || __DOXYGEN__

#endif // TLS_H_
