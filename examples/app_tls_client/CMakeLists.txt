cmake_minimum_required(VERSION 3.21)
include($ENV{XMOS_CMAKE_PATH}/xcommon.cmake)
project(app_tls_client)

set(APP_HW_TARGET           XK-EVK-XU316)

# LwIP options needed for the lib_xtcp build
set(LWIP_OPTS_PATH          "../lwip/contrib/ports/xmos/lib/standard")

include(${CMAKE_CURRENT_LIST_DIR}/../deps.cmake)

# The network name and passphrase are kept out of git in src/wifi_credentials.h
if(NOT EXISTS ${CMAKE_CURRENT_LIST_DIR}/src/wifi_credentials.h)
    message(FATAL_ERROR "app_tls_client: copy src/wifi_credentials.h.example to "
                        "src/wifi_credentials.h and set your network's SSID and passphrase. "
                        "wifi_credentials.h is ignored by git; never commit it.")
endif()

# Local tests against openssl s_server on a host (see the README):
#   cmake -B build -DTLS_TEST_HOST=192.168.1.10
if(DEFINED TLS_TEST_HOST)
    if(NOT EXISTS ${CMAKE_CURRENT_LIST_DIR}/src/test_ca.h)
        message(FATAL_ERROR "app_tls_client: run tools/make_test_certs.sh ${TLS_TEST_HOST} first")
    endif()
    set(TLS_TEST_FLAGS -DTLS_TEST_HOST=\"${TLS_TEST_HOST}\")
endif()

if(NOT DEFINED TLS_TRACE)
    set(TLS_TRACE 0)
endif()

set(APP_COMPILER_FLAGS      -O2
                            -g
                            -report
                            -lquadflash
                            ${TLS_TEST_FLAGS}
                            -DTLS_TRACE=${TLS_TRACE}
                            -DDEBUG_PRINT_ENABLE_APP=1
                            -DDEBUG_PRINT_ENABLE_LIB_TLS=1
                            -DDEBUG_PRINT_ENABLE_LIB_WIFI=1
                            -DXASSERT_ENABLE_ASSERTIONS=1
                            -DXASSERT_ENABLE_DEBUG=1)

set(APP_XSCOPE_SRCS         src/config.xscope)

set(XMOS_SANDBOX_DIR        ${CMAKE_CURRENT_LIST_DIR}/../../..)

XMOS_REGISTER_APP()
