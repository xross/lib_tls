set(LIB_NAME                lib_tls)

set(LIB_VERSION             0.1.0)

set(LIB_INCLUDES            api
                            src)

# lib_mbedtls is in xross; lib_xtcp needs the client socket fix of
# xmos/lib_xtcp pull request #74 until it is released.
set(LIB_DEPENDENT_MODULES   "xross/lib_mbedtls(develop)"
                            "xross/lib_xtcp(fix/tcp-client-socket-arg)"
                            "lib_logging(3.4.0)"
                            "lib_xassert(4.3.2)")

set(LIB_COMPILER_FLAGS      -g
                            -O2
                            -Wall)

set(LIB_OPTIONAL_HEADERS    tls_conf.h)

XMOS_REGISTER_MODULE()
