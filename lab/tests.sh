#!/bin/bash
# radclient interop suite; runs inside the nas container (see run.sh).
set -u
SECRET=$(cat /lab/config/secrets/switches)
CONTROL=$(cat /lab/config/secrets/control)
SRV=10.213.77.20
OUT=/lab/out
pass=0; fail=0

check() { # name, expected regex, output
  if grep -Eq "$2" <<<"$3"; then pass=$((pass+1)); echo "ok   $1"
  else fail=$((fail+1)); echo "FAIL $1"; echo "     expected /$2/ in:"; sed 's/^/       /' <<<"$3"; fi
}
rad() { # port, type, attributes...; prints radclient output
  local port=$1 type=$2; shift 2
  printf '%s\n' "$@" | radclient -x -r 1 -t 2 "$SRV:$port" "$type" "${SECRET_OVERRIDE:-$SECRET}" 2>&1
}
api() { curl -s -H "Authorization: Bearer $CONTROL" "$@"; }

MAB_KNOWN=('User-Name = "aabbccddee01"' 'User-Password = "aabbccddee01"'
  'Calling-Station-Id = "AA-BB-CC-DD-EE-01"' 'NAS-Port-Id = "GigabitEthernet0/0/7"'
  'Service-Type = Call-Check' 'Message-Authenticator = 0x00')

out=$(rad 1812 status 'Message-Authenticator = 0x00')
check "Status-Server answered" "Received Access-Accept" "$out"

out=$(rad 1812 auth "${MAB_KNOWN[@]}")
check "MAB known MAC: accept" "Received Access-Accept" "$out"
check "MAB known MAC: VLAN 120" 'Tunnel-Private-Group-Id(:0)? = "120"' "$out"
check "MAB known MAC: Tunnel-Type VLAN" "Tunnel-Type(:0)? = VLAN" "$out"
check "reply carries Message-Authenticator" "Message-Authenticator = 0x" "$out"

out=$(rad 1812 auth 'User-Name = "aabbccddee99"' 'User-Password = "aabbccddee99"' \
  'Calling-Station-Id = "aa:bb:cc:dd:ee:99"' 'Message-Authenticator = 0x00')
check "MAB unknown MAC: reject" "Received Access-Reject" "$out"

out=$(rad 1812 auth 'User-Name = "aabbccddee02"' 'User-Password = "aabbccddee02"' \
  'Calling-Station-Id = "aabb.ccdd.ee02"' 'Message-Authenticator = 0x00')
check "MAB offline device: reject" "Received Access-Reject" "$out"

out=$(rad 1812 auth 'User-Name = "aabbccddee01"' 'CHAP-Password = "aabbccddee01"' \
  'Calling-Station-Id = "AA-BB-CC-DD-EE-01"' 'Message-Authenticator = 0x00')
check "MAB over CHAP: accept" "Received Access-Accept" "$out"

out=$(python3 -I /lab/raw-request.py "$SRV" 1812 /lab/config/secrets/switches aabbccddee01)
check "without Message-Authenticator once the client sent one: dropped" "^no reply$" "$out"

out=$(SECRET_OVERRIDE=wrong-secret rad 1812 auth 'User-Name = "wrong-secret-probe"' \
  'User-Password = "x"' 'Message-Authenticator = 0x00')
check "wrong secret: dropped" "No reply from server" "$out"

out=$(rad 1812 auth "${MAB_KNOWN[@]}" 'Cisco-AVPair = "audit-session-id=1"' 'Huawei-Connect-ID = 7')
check "vendor attributes from the FreeRADIUS dictionaries are accepted" "Received Access-Accept" "$out"

out=$(rad 1814 auth 'User-Name = "aabbcc000001"' 'User-Password = "aabbcc000001"' 'Message-Authenticator = 0x00')
check "static-mab: listed MAC gets VLAN 300" 'Tunnel-Private-Group-Id(:0)? = "300"' "$out"
out=$(rad 1814 auth 'User-Name = "aabbcc000002"' 'User-Password = "aabbcc000002"' 'Message-Authenticator = 0x00')
check "static-mab: false rejects" "Received Access-Reject" "$out"

ACCT=('User-Name = "aabbccddee01"' 'Calling-Station-Id = "AA-BB-CC-DD-EE-01"' 'Acct-Session-Id = "lab-1"'
  'NAS-IP-Address = 10.213.77.30')
out=$(rad 1813 acct 'Acct-Status-Type = Start' "${ACCT[@]}")
check "Accounting Start acknowledged" "Received Accounting-Response" "$out"
out=$(rad 1813 acct 'Acct-Status-Type = Interim-Update' "${ACCT[@]}" 'Acct-Input-Octets = 100' \
  'Acct-Input-Gigawords = 1' 'Framed-IP-Address = 192.0.2.7')
check "Accounting Interim acknowledged" "Received Accounting-Response" "$out"
out=$(api "http://$SRV:9813/v1/endpoints/aa:bb:cc:dd:ee:01")
check "session store: active session with 64-bit counters" '"input_octets":4294967396' "$out"
check "session store: framed IP" '"framed_ip":"192.0.2.7"' "$out"

out=$(api -X POST "http://$SRV:9813/v1/endpoints/aa:bb:cc:dd:ee:01/reauth")
check "reauth: Disconnect-ACK" '"result":"ack"' "$out"
sleep 0.5
dm=$(cat $OUT/dm.log 2>/dev/null)
check "Disconnect-Request: valid authenticators" "request_authenticator=ok message_authenticator=True" "$dm"
check "Disconnect-Request: identifies the session" "Calling-Station-Id=AA-BB-CC-DD-EE-01.*Acct-Session-Id=lab-1" "$dm"

out=$(rad 1813 acct 'Acct-Status-Type = Stop' "${ACCT[@]}")
check "Accounting Stop acknowledged" "Received Accounting-Response" "$out"
out=$(api "http://$SRV:9813/v1/endpoints/aa:bb:cc:dd:ee:01")
check "session store: session ended" '"session":null' "$out"

out=$(curl -s -o /dev/null -w '%{http_code}' "http://$SRV:9813/v1/stats")
check "control API refuses requests without token" "^401$" "$out"
out=$(curl -s "http://$SRV:9812/metrics")
check "metrics endpoint" "xradius_accepted_total [1-9]" "$out"
check "metrics: NetBox lookups" 'netbox_requests_total\{result="ok"\}' "$out"

echo "$pass passed, $fail failed"
[ "$fail" -eq 0 ]
