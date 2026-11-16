#!/bin/sh
# Test PKI for the EAP lab: CA, server, client, and a revoked client in a CRL.
set -e
D=${1:-/lab/config/pki}
rm -rf "$D" && mkdir -p "$D/db" && cd "$D"
touch db/index.txt && echo 1000 > db/serial && echo 1000 > db/crlnumber
cat > ca.cnf <<'X'
[ca]
default_ca = lab
[lab]
dir = .
database = db/index.txt
serial = db/serial
crlnumber = db/crlnumber
new_certs_dir = db
certificate = ca.pem
private_key = ca.key
default_md = sha256
default_days = 30
default_crl_days = 30
policy = any
copy_extensions = copy
[any]
commonName = supplied
[server]
extendedKeyUsage = serverAuth
[client]
extendedKeyUsage = clientAuth
X
q() { "$@" >/dev/null 2>&1; }
q openssl req -x509 -newkey rsa:2048 -nodes -keyout ca.key -out ca.pem -days 30 -subj "/CN=xradius lab CA"
for n in server client revoked; do
  # RadSec peers verify the server by its subjectAltName.
  san=$([ $n = server ] && echo "-addext subjectAltName=DNS:server.lab" || true)
  q openssl req -newkey rsa:2048 -nodes -keyout $n.key -out $n.csr -subj "/CN=$n.lab" $san
  ext=$([ $n = server ] && echo server || echo client)
  q openssl ca -batch -config ca.cnf -extensions $ext -in $n.csr -out $n.pem
done
q openssl ca -config ca.cnf -revoke revoked.pem
q openssl ca -config ca.cnf -gencrl -out crl.pem
chmod 644 *.key
echo "PKI in $D"
