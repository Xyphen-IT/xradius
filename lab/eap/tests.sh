#!/bin/bash
# EAP suite with eapol_test (wpa_supplicant); runs in the nas container.
set -u
SECRET=$(cat /lab/config/secrets/switches)
PKI=/lab/config/pki
T=$(mktemp -d)
pass=0; fail=0

run() { # name, expect (SUCCESS|FAILURE), network block lines...
  local name=$1 expect=$2; shift 2
  { echo "network={"; echo "  key_mgmt=IEEE8021X"; printf '  %s\n' "$@"; echo "}"; } > "$T/c.conf"
  # -n: methods without keying material (MD5) produce no MPPE keys to compare.
  local nokeys=""; grep -q "eap=MD5" "$T/c.conf" && nokeys="-n"
  local out; out=$(eapol_test -c "$T/c.conf" -a 10.213.77.20 -p "${PORT:-1830}" -s "$SECRET" -r0 -t 10 $nokeys 2>&1)
  local got; got=$(tail -1 <<<"$out")
  local ok=1
  [ "$got" = "$expect" ] || ok=0
  # On success the MPPE keys from RADIUS must match what the supplicant derived.
  if [ "$expect" = SUCCESS ] && [ "$ok" = 1 ] && grep -q "eap=\(PEAP\|TTLS\|TLS\)" "$T/c.conf"; then
    grep -q "MPPE keys OK: 1  mismatch: 0" <<<"$out" || ok=0
  fi
  if [ -n "${VLAN:-}" ] && [ "$ok" = 1 ]; then
    grep -q "Attribute 81 (Tunnel-Private-Group-Id) length=5" <<<"$out" || ok=0
  fi
  if [ $ok = 1 ]; then pass=$((pass+1)); echo "ok   EAP $name ($expect)"
  else fail=$((fail+1)); echo "FAIL EAP $name: expected $expect, got $got"; grep -E "MPPE|Attribute 81|EAP: |CTRL-EVENT|TLS: " <<<"$out" | tail -15 | sed 's/^/       /'; fi
}

run "MD5" SUCCESS 'eap=MD5' 'identity="alice"' 'password="wonderland"'
run "MD5 wrong password" FAILURE 'eap=MD5' 'identity="alice"' 'password="nope"'
VLAN=1 run "PEAP-MSCHAPv2 (VLAN from the inner policy)" SUCCESS 'eap=PEAP' 'identity="alice"' \
  'anonymous_identity="anonymous"' 'password="wonderland"' 'phase2="auth=MSCHAPV2"' "ca_cert=\"$PKI/ca.pem\""
run "PEAP-MSCHAPv2 wrong password" FAILURE 'eap=PEAP' 'identity="alice"' 'anonymous_identity="anonymous"' \
  'password="nope"' 'phase2="auth=MSCHAPV2"' "ca_cert=\"$PKI/ca.pem\""
run "PEAP unknown user" FAILURE 'eap=PEAP' 'identity="mallory"' 'anonymous_identity="anonymous"' \
  'password="x"' 'phase2="auth=MSCHAPV2"' "ca_cert=\"$PKI/ca.pem\""
VLAN=1 run "TTLS-PAP" SUCCESS 'eap=TTLS' 'identity="bob"' 'anonymous_identity="anonymous"' \
  'password="builder"' 'phase2="auth=PAP"' "ca_cert=\"$PKI/ca.pem\""
VLAN=1 run "TTLS-PAP against LDAP (bind as the user)" SUCCESS 'eap=TTLS' 'identity="carol"' \
  'anonymous_identity="anonymous"' 'password="ldap-carol-pw"' 'phase2="auth=PAP"' "ca_cert=\"$PKI/ca.pem\""
run "TTLS-PAP against LDAP, wrong password" FAILURE 'eap=TTLS' 'identity="carol"' \
  'anonymous_identity="anonymous"' 'password="nope"' 'phase2="auth=PAP"' "ca_cert=\"$PKI/ca.pem\""
run "TTLS-PAP wrong password" FAILURE 'eap=TTLS' 'identity="bob"' 'anonymous_identity="anonymous"' \
  'password="nope"' 'phase2="auth=PAP"' "ca_cert=\"$PKI/ca.pem\""
VLAN=1 run "TTLS-MSCHAPv2" SUCCESS 'eap=TTLS' 'identity="alice"' 'anonymous_identity="anonymous"' \
  'password="wonderland"' 'phase2="auth=MSCHAPV2"' "ca_cert=\"$PKI/ca.pem\""
# The MAB listener hands EAP to the eap policy (eap_policy), as a switch port doing
# both 802.1X and MAB needs.
PORT=1812 VLAN=1 run "PEAP-MSCHAPv2 on the MAB listener" SUCCESS 'eap=PEAP' 'identity="alice"' \
  'anonymous_identity="anonymous"' 'password="wonderland"' 'phase2="auth=MSCHAPV2"' "ca_cert=\"$PKI/ca.pem\""
run "EAP-TLS" SUCCESS 'eap=TLS' 'identity="client.lab"' "ca_cert=\"$PKI/ca.pem\"" \
  "client_cert=\"$PKI/client.pem\"" "private_key=\"$PKI/client.key\""
run "EAP-TLS revoked certificate (CRL)" FAILURE 'eap=TLS' 'identity="revoked.lab"' "ca_cert=\"$PKI/ca.pem\"" \
  "client_cert=\"$PKI/revoked.pem\"" "private_key=\"$PKI/revoked.key\""
run "PEAP with a server certificate from another CA" FAILURE 'eap=PEAP' 'identity="alice"' \
  'password="wonderland"' 'phase2="auth=MSCHAPV2"' "ca_cert=\"/etc/ssl/certs/ca-certificates.crt\""

echo "EAP: $pass passed, $fail failed"
rm -rf "$T"
[ "$fail" -eq 0 ]
