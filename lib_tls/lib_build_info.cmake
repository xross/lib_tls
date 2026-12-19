set(LIB_NAME                lib_tls)

set(LIB_VERSION             0.1.0)

set(LIB_INCLUDES            api
                            src)

set(LIB_DEPENDENT_MODULES   "lib_mbedtls(0.1.0)"
                            "lib_xtcp(7.0.1)"
                            "lib_logging(3.4.0)"
                            "lib_xassert(4.3.2)")

set(LIB_COMPILER_FLAGS      -g
                            -O2
                            -Wall)

set(LIB_OPTIONAL_HEADERS    tls_conf.h)

XMOS_REGISTER_MODULE()
