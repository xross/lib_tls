#!/bin/bash
# Copyright 2026 XMOS LIMITED.
# This Software is subject to the terms of the XMOS Public Licence: Version 1.
#
# Run openssl s_server with each test certificate (see make_test_certs.sh).
# Each answers an HTTP GET with a status page (-www).
#
#   port 4433  good.pem       port 4434  wronghost.pem
#   port 4435  expired.pem    port 4436  untrusted.pem
#
# Stop them with: pkill -f "openssl s_server -accept 443[3-6]"

set -e
CERTS="$(cd "$(dirname "$0")/.." && pwd)/test_certs"
port=4433
for c in good wronghost expired untrusted; do
  openssl s_server -accept $port -cert "$CERTS/$c.pem" -key "$CERTS/$c.key" -www -quiet \
    > "$CERTS/s_server_$port.log" 2>&1 &
  echo "s_server on port $port with $c.pem (pid $!)"
  port=$((port + 1))
done
