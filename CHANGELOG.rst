lib_tls change log
==================

UNRELEASED
----------

  * CHANGED: The compiler calculates the stack of tls_client(), with the
    function pointer groups of lib_mbedtls. The 16 KB set by hand with
    #pragma stackfunction is removed: the example needs 6.9 KB

0.1.0
-----

  * ADDED: tls_client() task: TLS 1.2 / 1.3 client over lib_xtcp with server
    certificate verification, SNI and SNTP, served through tls_if
  * ADDED: Example app_tls_client for XK-EVK-XU316 over WiFi
  * ADDED: tools/make_ca_header.py, make_test_certs.sh and run_test_servers.sh
  * ADDED: tools/make_ca_header.py skips certificates signed with SHA-1 or MD5,
    which lib_mbedtls cannot parse
  * FIXED: When the server closed the connection straight after a response,
    data not yet read by the application was lost: the close is now reported
    after everything received has been decrypted and read

  * Changes to dependencies:

    - lib_logging: Added dependency 3.4.0

    - lib_mbedtls: Added dependency 0.1.0

    - lib_xassert: Added dependency 4.3.2

    - lib_xtcp: Added dependency 7.0.1
