#!/bin/bash
# Proxy and RadSec suite; runs in the nas container. The edge (10.213.77.21) routes by
# realm; radsecproxy here is a third-party RadSec server (for the edge) and client
# (UDP on 127.0.0.1:11812, forwarded over TLS to xradiusd).
set -u
SECRET=$(cat /lab/config/secrets/switches)
PKI=/lab/config/pki
EDGE=10.213.77.21
T=$(mktemp -d)
pass=0; fail=0

check() { # name, expected regex, output
  if grep -Eq "$2" <<<"$3"; then pass=$((pass+1)); echo "ok   $1"
  else fail=$((fail+1)); echo "FAIL $1"; echo "     expected /$2/ in:"; sed 's/^/       /' <<<"$3" | tail -20; fi
}
rad() { # address, type, attributes...
  local to=$1 type=$2; shift 2
  printf '%s\n' "$@" | radclient -x -r 1 -t 5 "$to" "$type" "$SECRET" 2>&1
}
eap() { # name, network block lines...
  local name=$1; shift
  { echo "network={"; echo "  key_mgmt=IEEE8021X"; printf '  %s\n' "$@"; echo "}"; } > "$T/c.conf"
  local out; out=$(eapol_test -c "$T/c.conf" -a $EDGE -p 1812 -s "$SECRET" -r0 -t 15 2>&1)
  check "$name" "MPPE keys OK: 1  mismatch: 0" "$out"
  check "$name: SUCCESS" "^SUCCESS$" "$(tail -1 <<<"$out")"
}

cat > "$T/rsp.conf" <<X
ListenUDP 127.0.0.1:11812
ListenTLS 0.0.0.0:2083
LogLevel 3
LogDestination file:///lab/out/radsecproxy.log
tls srv {
    CACertificateFile $PKI/ca.pem
    CertificateFile $PKI/server.pem
    CertificateKeyFile $PKI/server.key
}
tls cli {
    CACertificateFile $PKI/ca.pem
    CertificateFile $PKI/client.pem
    CertificateKeyFile $PKI/client.key
}
client local {
    host 127.0.0.1
    type udp
    secret $SECRET
}
client edge {
    host 10.213.77.21
    type tls
    tls srv
    CertificateNameCheck off
}
server xradius-tls {
    host 10.213.77.20
    port 2083
    type tls
    tls cli
    secret $SECRET
    CertificateNameCheck off
    StatusServer on
}
server xradius-udp {
    host 10.213.77.20
    port 1830
    type udp
    secret $SECRET
}
realm rsp.example.net {
    server xradius-udp
    accountingServer xradius-udp
}
realm * {
    server xradius-tls
    accountingServer xradius-tls
}
X
radsecproxy -c "$T/rsp.conf" -i "$T/rsp.pid"
sleep 1

# Edge: EAP through the proxy; MPPE keys re-encrypted with the edge's secret must match.
eap "edge PEAP-MSCHAPv2 over UDP (fails over past a dead server)" 'eap=PEAP' 'identity="alice"' \
  'anonymous_identity="anon@example.net"' 'password="wonderland"' 'phase2="auth=MSCHAPV2"' "ca_cert=\"$PKI/ca.pem\""
eap "edge TTLS-PAP over RadSec, realm stripped" 'eap=TTLS' 'identity="bob"' \
  'anonymous_identity="anon@tls.example.net"' 'password="builder"' 'phase2="auth=PAP"' "ca_cert=\"$PKI/ca.pem\""
eap "edge EAP-TLS over RadSec" 'eap=TLS' 'identity="client.lab@tls.example.net"' "ca_cert=\"$PKI/ca.pem\"" \
  "client_cert=\"$PKI/client.pem\"" "private_key=\"$PKI/client.key\""

out=$(rad $EDGE:1812 auth 'User-Name = "alice@example.net"' 'User-Password = "wonderland"' 'Message-Authenticator = 0x00')
check "edge PAP over UDP: accept" "Received Access-Accept" "$out"
out=$(rad $EDGE:1812 auth 'User-Name = "alice@example.net"' 'User-Password = "nope"' 'Message-Authenticator = 0x00')
check "edge PAP wrong password: reject" "Received Access-Reject" "$out"
out=$(rad $EDGE:1812 auth 'User-Name = "alice@nowhere.test"' 'User-Password = "wonderland"' 'Message-Authenticator = 0x00')
check "edge unknown realm: reject" "Received Access-Reject" "$out"
out=$(rad $EDGE:1812 auth 'User-Name = "alice@rsp.example.net"' 'User-Password = "wonderland"' 'Message-Authenticator = 0x00')
check "edge to radsecproxy (RadSec client): accept" "Received Access-Accept" "$out"
out=$(rad $EDGE:1812 auth 'User-Name = "alice@rsp.example.net"' 'User-Password = "nope"' 'Message-Authenticator = 0x00')
check "edge to radsecproxy: wrong password rejected" "Received Access-Reject" "$out"

ACCT=('User-Name = "alice@example.net"' 'Acct-Session-Id = "proxy-acct-1"' 'NAS-IP-Address = 10.213.77.30'
  'NAS-Port = 7' 'Framed-IP-Address = 100.64.9.9' 'Calling-Station-Id = "aa-bb-cc-00-09-09"')
out=$(rad $EDGE:1813 acct 'Acct-Status-Type = Start' "${ACCT[@]}")
check "edge accounting with a copy to the SQL listener" "Received Accounting-Response" "$out"
out=$(rad $EDGE:1813 acct 'Acct-Status-Type = Start' 'User-Name = "x@tls.example.net"' \
  'Acct-Session-Id = "proxy-acct-2"' 'NAS-IP-Address = 10.213.77.30')
check "edge accounting over RadSec" "Received Accounting-Response" "$out"

# radsecproxy as RadSec client of xradiusd.
out=$(rad 127.0.0.1:11812 auth 'User-Name = "alice@local.test"' 'User-Password = "wonderland"' 'Message-Authenticator = 0x00')
check "radsecproxy to the xradius RadSec listener: accept" "Received Access-Accept" "$out"
out=$(rad 127.0.0.1:11812 auth 'User-Name = "alice@local.test"' 'User-Password = "nope"' 'Message-Authenticator = 0x00')
check "radsecproxy to the RadSec listener: reject" "Received Access-Reject" "$out"
out=$(rad 127.0.0.1:11812 acct 'Acct-Status-Type = Start' 'User-Name = "alice@local.test"' \
  'Acct-Session-Id = "rsp-1"' 'NAS-IP-Address = 10.213.77.30')
check "radsecproxy accounting over RadSec" "Received Accounting-Response" "$out"

kill "$(cat "$T/rsp.pid")" 2>/dev/null
echo "Proxy: $pass passed, $fail failed"
rm -rf "$T"
[ "$fail" -eq 0 ]
