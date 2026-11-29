#!/bin/sh
# Regenerates the local certificate fixtures used by the loopback integration
# tests. The committed fixtures were produced with OpenSSL 4.1.0; regenerating
# is only needed when fixtures expire or the identity matrix changes.
#
# The test CA and server key are test-only material. Never use them outside
# the loopback test suite, and never install the CA in a real trust store.
set -eu

cd "$(dirname "$0")" || exit 1
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
mkdir -p "$work/newcerts"
touch "$work/index.txt"
echo 1000 > "$work/serial"

cat > "$work/ca.cnf" <<EOF
[ ca ]
default_ca = CA_default
[ CA_default ]
database = $work/index.txt
serial = $work/serial
new_certs_dir = $work/newcerts
certificate = $work/test-ca.pem
private_key = $work/test-ca.key
default_md = sha256
policy = policy_any
default_days = 3650
[ policy_any ]
commonName = supplied
EOF

# Root CA: "Test Root CA"
openssl req -x509 -newkey rsa:2048 -nodes -keyout "$work/test-ca.key" \
    -out "$work/test-ca.pem" -days 7300 -subj "/CN=Test Root CA" \
    -addext "basicConstraints=critical,CA:TRUE" \
    -addext "keyUsage=critical,keyCertSign,cRLSign"

openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$work/server.key"

# Leaf used for success cases: multiple DNS SANs, a wildcard, and an IP SAN.
openssl req -new -key "$work/server.key" -subj "/CN=localhost" -out "$work/csr-valid.pem"
printf "subjectAltName=DNS:localhost,DNS:example.test,DNS:*.example.test,IP:127.0.0.1\n" \
    > "$work/ext-valid.cnf"
openssl x509 -req -in "$work/csr-valid.pem" -CA "$work/test-ca.pem" -CAkey "$work/test-ca.key" \
    -CAcreateserial -days 3650 -sha256 -extfile "$work/ext-valid.cnf" -out "$work/server-valid.pem"

# Leaf for hostname-mismatch cases: valid dates, wrong DNS SAN.
openssl req -new -key "$work/server.key" -subj "/CN=other.test" -out "$work/csr-wronghost.pem"
printf "subjectAltName=DNS:other.test\n" > "$work/ext-wronghost.cnf"
openssl x509 -req -in "$work/csr-wronghost.pem" -CA "$work/test-ca.pem" -CAkey "$work/test-ca.key" \
    -days 3650 -sha256 -extfile "$work/ext-wronghost.cnf" -out "$work/server-wronghost.pem"

# Legacy leaf: common name only, no SAN extension.
openssl req -new -key "$work/server.key" -subj "/CN=localhost" -out "$work/csr-cnonly.pem"
openssl x509 -req -in "$work/csr-cnonly.pem" -CA "$work/test-ca.pem" -CAkey "$work/test-ca.key" \
    -days 3650 -sha256 -out "$work/server-cn-only.pem"

# Expired leaf: signed 2020, expired 2021.
openssl ca -config "$work/ca.cnf" -in "$work/csr-cnonly.pem" -notext -batch \
    -startdate 20200101000000Z -enddate 20210101000000Z -out "$work/server-expired.pem"

cp "$work/test-ca.pem" "$work/server.key" "$work/server-valid.pem" \
   "$work/server-wronghost.pem" "$work/server-cn-only.pem" "$work/server-expired.pem" .
echo "fixtures regenerated"
