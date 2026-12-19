###################
lib_tls: TLS client
###################

************
Introduction
************

``lib_tls`` makes TLS 1.2 and TLS 1.3 client connections over ``lib_xtcp``, using Mbed TLS from
``lib_mbedtls``.

*****
Usage
*****

Tasks
=====

``tls_client()`` is a task with a ``client xtcp_if`` connection to ``xtcp_lwip()``, serving
``tls_if`` to the application. It uses about 300 KB of memory with Mbed TLS: run it on a tile
with room, which need not be the tile of ``xtcp_lwip()``.

.. code-block:: c

    xtcp_if i_xtcp[1];
    tls_if i_tls[1];

    par {
      on tile[0]: tls_client(i_tls, 1, i_xtcp[0], ca_bundle, sizeof(ca_bundle));
      on tile[1]: xtcp_lwip(i_xtcp, 1, null, i_cfg[0], i_rx, i_tx[0], ipconfig);
      on tile[1]: app(i_tls[0]);
    }

Trusted root certificates
=========================

``ca_bundle`` is a NUL-terminated string of PEM root certificates. A server's certificate chain
must end at one of them. Servers behind content delivery networks may present different chains
from different addresses, so include the roots of each certificate authority they use.
``tools/make_ca_header.py`` turns PEM files into a C header; on macOS, roots can be exported from
the system store with ``security find-certificate -a -c "<name>" -p
/System/Library/Keychains/SystemRootCertificates.keychain``. It skips, with a warning, any
certificate signed with SHA-1 or MD5: ``lib_mbedtls`` is built without them and cannot parse
such a certificate, even as a trusted root. Use the authority's newer root instead.

The example trusts 10 widely used roots: DigiCert Global Root G2 and G3, Starfield G2,
GlobalSign Root R46, ISRG Root X1 and X2, GTS Root R1 and R4, and Amazon Root CA 1 and 3.

Connections
===========

#. Wait until ``get_status()`` reports the network up and the time set (by SNTP).
#. ``connect(host, len, 443)`` returns a connection number. ``TLS_EVENT_CONNECTED`` or
   ``TLS_EVENT_CONNECT_FAILED`` follows; ``get_error()`` gives the reason for a failure, for
   example ``TLS_ERROR_CERTIFICATE``.
#. ``send()`` returns the number of bytes accepted; ``TLS_EVENT_SEND_READY`` follows if it
   accepted fewer than given.
#. ``TLS_EVENT_RECV_DATA`` reports data to read with ``recv()``.
#. ``TLS_EVENT_CLOSED`` reports that the server closed the connection. Read the remaining data,
   then call ``close()``, which frees the connection.

Configuration
=============

Defines in an optional ``tls_conf.h``:

.. list-table::
   :header-rows: 1

   * - Define
     - Default
     - Meaning
   * - ``TLS_MAX_CONNECTIONS``
     - 2
     - Simultaneous connections, about 40 KB each.
   * - ``TLS_MAX_CLIENTS``
     - 2
     - ``tls_if`` clients.
   * - ``TLS_CONNECT_TIMEOUT_S``
     - 30
     - Time allowed for DNS, TCP and the handshake.
   * - ``TLS_SNTP_SERVER``
     - ``pool.ntp.org``
     - SNTP server.
   * - ``TLS_TRACE``
     - 0
     - Print ``lib_xtcp`` events and data moved.

*******
Example
*******

``examples/app_tls_client`` runs on the XK-EVK-XU316 with ``lib_wifi``. It connects to WiFi,
waits for SNTP, then connects to each test server, sends an HTTP GET and prints the start of the
response. Copy ``src/wifi_credentials.h.example`` to ``src/wifi_credentials.h`` first.

To include tests against ``openssl s_server`` on a host (OpenSSL 3.4 or later):

.. code-block:: sh

    tools/make_test_certs.sh 192.168.1.10
    tools/run_test_servers.sh
    cd examples
    cmake -G "Unix Makefiles" -B build -DTLS_TEST_HOST=192.168.1.10
    xmake -C build

Results on XK-EVK-XU316 over WiFi, all TLS 1.3 with ChaCha20-Poly1305:

.. list-table::
   :header-rows: 1

   * - Test
     - Result
     - Handshake
   * - ``openssl s_server``, valid certificate (ECDSA P-256)
     - HTTP 200
     - 646 ms
   * - Certificate for another host name
     - Rejected
     -
   * - Expired certificate
     - Rejected
     -
   * - Certificate from an untrusted issuer
     - Rejected
     -
   * - ``api.spotify.com`` (RSA)
     - HTTP 401
     - 417 ms
   * - ``accounts.spotify.com`` (RSA)
     - HTTP 307
     - 356 ms
   * - ``i.scdn.co`` (RSA, through Fastly)
     - HTTP 403
     - 580 ms

The Mbed TLS memory pool peaked at 63 KB, including the root certificates.

*************
API reference
*************

.. doxygenfile:: tls.h
