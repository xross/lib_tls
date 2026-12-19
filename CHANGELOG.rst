lib_tls change log
==================

0.1.0
-----

  * ADDED: tls_client() task: TLS 1.2 / 1.3 client over lib_xtcp with server
    certificate verification, SNI and SNTP, served through tls_if
  * ADDED: Example app_tls_client for XK-EVK-XU316 over WiFi
  * ADDED: tools/make_ca_header.py, make_test_certs.sh and run_test_servers.sh

  * Changes to dependencies:

    - lib_logging: Added dependency 3.4.0

    - lib_mbedtls: Added dependency 0.1.0

    - lib_xassert: Added dependency 4.3.2

    - lib_xtcp: Added dependency 7.0.1
