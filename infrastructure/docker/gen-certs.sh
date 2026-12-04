#!/usr/bin/env bash
# Generates a throwaway CA and a server certificate for the local test
# PostgreSQL containers so the collector's TLS verification (verify-full)
# can be exercised against a real server. Test material only.
set -euo pipefail
DIR="$(cd "$(dirname "$0")" && pwd)/certs"
mkdir -p "$DIR"
cd "$DIR"
if [[ -f server.crt && -f ca.crt ]]; then echo "certs already exist in $DIR"; exit 0; fi
openssl req -x509 -newkey rsa:2048 -nodes -days 3650 -subj "/CN=querywake-test-ca" \
  -keyout ca.key -out ca.crt >/dev/null 2>&1
openssl req -newkey rsa:2048 -nodes -subj "/CN=localhost" \
  -keyout server.key -out server.csr >/dev/null 2>&1
cat > san.ext <<EXT
basicConstraints=CA:FALSE
keyUsage=digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=DNS:localhost,IP:127.0.0.1
EXT
openssl x509 -req -in server.csr -CA ca.crt -CAkey ca.key -CAcreateserial -days 3650 \
  -extfile san.ext -out server.crt >/dev/null 2>&1
# A second CA that did NOT sign the server cert, for negative verification tests.
openssl req -x509 -newkey rsa:2048 -nodes -days 3650 -subj "/CN=querywake-wrong-ca" \
  -keyout wrong-ca.key -out wrong-ca.crt >/dev/null 2>&1
rm -f server.csr san.ext ca.srl
chmod 644 ./*.crt ./*.key
echo "generated test certificates in $DIR"
