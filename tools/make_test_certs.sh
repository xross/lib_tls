#!/bin/bash
# Copyright 2026 XMOS LIMITED.
# This Software is subject to the terms of the XMOS Public Licence: Version 1.
#
# Make certificates for testing the TLS client against openssl s_server on a
# host. Needs OpenSSL 3.4 or later (for -not_before / -not_after).
#
#   tools/make_test_certs.sh <host IPv4 address>
#
# Writes test_certs/ (keys and certificates, ignored by git) and
# examples/app_tls_client/src/test_ca.h (the test CA, ignored by git):
#
#   good.pem       issued by the test CA for the host address    -> accepted
#   wronghost.pem  issued by the test CA for wrong.example       -> rejected
#   expired.pem    issued by the test CA, expired in 2021        -> rejected
#   untrusted.pem  issued by another CA, for the host address    -> rejected

set -e
IP="$1"
if [ -z "$IP" ]; then
  echo "usage: $0 <host IPv4 address>" >&2
  exit 1
fi

REPO=$(cd "$(dirname "$0")/.." && pwd)
OUT="$REPO/test_certs"
mkdir -p "$OUT"
cd "$OUT"

ec_key() { openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$1" 2>/dev/null; }

# Test CA, and an untrusted CA
for ca in ca other_ca; do
  ec_key $ca.key
  openssl req -x509 -new -key $ca.key -sha256 -days 3650 -subj "/CN=lib_tls $ca" \
    -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" \
    -out $ca.pem
done

server_cert() {   # name, issuer, SAN, extra x509 options
  local name=$1 issuer=$2 san=$3; shift 3
  ec_key $name.key
  openssl req -new -key $name.key -subj "/CN=lib_tls $name" -out $name.csr
  printf "subjectAltName=%s\nextendedKeyUsage=serverAuth\n" "$san" > $name.ext
  openssl x509 -req -in $name.csr -CA $issuer.pem -CAkey $issuer.key -sha256 \
    -extfile $name.ext "$@" -out $name.pem 2>/dev/null
  rm $name.csr $name.ext
}

server_cert good      ca       "IP:$IP"              -days 365
server_cert wronghost ca       "DNS:wrong.example"   -days 365
server_cert expired   ca       "IP:$IP"              -not_before 20200101000000Z -not_after 20210101000000Z
server_cert untrusted other_ca "IP:$IP"              -days 365

python3 -I "$REPO/tools/make_ca_header.py" --name test_ca \
  --output "$REPO/examples/app_tls_client/src/test_ca.h" ca.pem

for c in good wronghost expired untrusted; do
  printf "%-10s " $c
  openssl x509 -in $c.pem -noout -enddate -ext subjectAltName | tr '\n' ' '
  echo
done
