:orphan:

####################
lib_tls: TLS client
####################

:vendor: xross
:version: 0.1.0
:scope: Experimental
:description: TLS 1.2 / 1.3 client over lib_xtcp, using Mbed TLS
:category: Networking
:keywords: TLS, HTTPS, SNTP, Mbed TLS, xtcp
:devices: xcore.ai

*******
Summary
*******

``lib_tls`` makes TLS connections from an XCORE device to servers on the internet, for example
for HTTPS. The ``tls_client()`` task runs Mbed TLS (``lib_mbedtls``) over TCP connections from
``lib_xtcp``, verifies each server's certificate against a set of trusted root certificates, and
gets the time of day by SNTP so that certificate dates can be checked.

Applications use the ``tls_if`` interface: ``connect()`` to a host name and port, then ``send()``
and ``recv()``, with events for connection, data and closing. TLS runs in its own thread, so the
cryptography of a handshake does not hold up the TCP/IP stack.

********
Features
********

* TLS 1.2 and TLS 1.3 client
* Server certificate verification against trusted root certificates given by the application,
  including the host name (SNI is sent) and validity dates
* Time of day by SNTP
* Host names resolved by DNS
* Up to ``TLS_MAX_CONNECTIONS`` simultaneous connections (default 2)
* Example for the XK-EVK-XU316 over WiFi (``lib_wifi``), with tests against Spotify's servers
  and against ``openssl s_server`` with valid and invalid certificates

************
Known issues
************

* **Needs a fix to lib_xtcp 7.0.1.** ``lib_xtcp`` does not set the lwIP callback argument of a
  TCP socket created for ``connect()``, so its events go to socket 0 and the connection never
  completes (unless it happens to be socket 0). Until the fix
  (`xmos/lib_xtcp#74 <https://github.com/xmos/lib_xtcp/pull/74>`_) is released, ``lib_tls``
  depends on the ``fix/tcp-client-socket-arg`` branch of ``xross/lib_xtcp``.
* TLS session resumption is not supported: each connection performs a full handshake
  (about 0.4 s to an RSA server).
* Client certificates are not supported.
* Certificate revocation (CRL, OCSP) is not checked.
* The DNS server is taken to be the gateway.
* IPv4 only.

****************
Development repo
****************

* `lib_tls <https://www.github.com/xross/lib_tls>`_ (https://www.github.com/xross/lib_tls)

**************
Required tools
**************

* XMOS XTC Tools: 15.3.1

*********************************
Required libraries (dependencies)
*********************************

* `lib_mbedtls <https://www.github.com/xross/lib_mbedtls>`_ (https://www.github.com/xross/lib_mbedtls)
* `lib_xtcp <https://www.xmos.com/libraries/lib_xtcp>`_ (https://www.xmos.com/libraries/lib_xtcp)
* `lib_logging <https://www.xmos.com/libraries/lib_logging>`_ (https://www.xmos.com/libraries/lib_logging)
* `lib_xassert <https://www.xmos.com/libraries/lib_xassert>`_ (https://www.xmos.com/libraries/lib_xassert)

*************************
Related application notes
*************************

* None

*******
Support
*******

This package is provided as is and is not supported by XMOS Ltd.
