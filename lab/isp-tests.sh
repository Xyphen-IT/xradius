#!/bin/bash
# PPPoE/IPoE radclient suite for one NAS profile; runs in nas-<vendor> (see run.sh).
# Usage: isp-tests.sh <vendor>
set -u
VENDOR=$1
SECRET=$(cat /lab/config/secrets/switches)
SRV=10.213.77.20
pass=0; fail=0

check() {
  if grep -Eq -- "$2" <<<"$3"; then pass=$((pass+1)); echo "ok   [$VENDOR] $1"
  else fail=$((fail+1)); echo "FAIL [$VENDOR] $1"; echo "     expected /$2/ in:"; sed 's/^/       /' <<<"$3"; fi
}
rad() { local port=$1 type=$2; shift 2; printf '%s\n' "$@" | radclient -x -r 1 -t 2 "$SRV:$port" "$type" "$SECRET" 2>&1; }
ME=$(hostname -i | awk '{print $1}')
ACCT=('User-Name = "sub1"' "Acct-Session-Id = \"$VENDOR-1\"" "NAS-IP-Address = $ME")

declare -A EXPECT=(
  [mikrotik]='Mikrotik-Rate-Limit = "20000k/100000k"'
  [juniper]='ERX-Ingress-Policy-Name = "SILVER-IN"'
  [cisco]='Cisco-AVPair = "ip:sub-qos-policy-in=SILVER-IN"'
  [nokia]='Alc-SLA-Prof-Str = "sla-100m"'
  [huawei]='Huawei-Input-Average-Rate = 20000000'
  [accel-ppp]='Filter-Id = "100000/20000"'
)
declare -A EXPECT2=(
  [mikrotik]='Mikrotik-Address-List = "customers"'
  [juniper]='ERX-Service-Activate(:1)? = "svc-100m\(100000,20000\)"'
  [cisco]='Cisco-AVPair = "ip:sub-qos-policy-out=SILVER-OUT"'
  [nokia]='Alc-Subsc-Prof-Str = "residential"'
  [huawei]='Huawei-Output-Average-Rate = 100000000'
  [accel-ppp]='Framed-IP-Address = 100\.64\.0\.'
)

out=$(rad 1822 auth 'User-Name = "sub1"' 'User-Password = "p1"' 'Framed-Protocol = PPP')
check "PPPoE PAP: accept" "Received Access-Accept" "$out"
check "PPPoE: address from the server-side pool" "Framed-IP-Address = 100\.64\.0\.[0-9]+" "$out"
check "PPPoE: ${EXPECT[$VENDOR]}" "${EXPECT[$VENDOR]}" "$out"
check "PPPoE: ${EXPECT2[$VENDOR]}" "${EXPECT2[$VENDOR]}" "$out"
first_ip=$(grep -Eo "Framed-IP-Address = [0-9.]+" <<<"$out" | head -1)

out=$(rad 1822 auth 'User-Name = "sub1"' 'CHAP-Password = "p1"')
check "PPPoE CHAP: accept, same address (sticky)" "$first_ip" "$out"
out=$(rad 1822 auth 'User-Name = "sub1"' 'User-Password = "wrong"')
check "PPPoE wrong password: reject" "Received Access-Reject" "$out"
out=$(rad 1822 auth 'User-Name = "sub2"' 'User-Password = "p2"')
check "PPPoE suspended: walled garden on the NAS" 'Framed-Pool = "walled"' "$out"

out=$(rad 1823 acct 'Acct-Status-Type = Start' "${ACCT[@]}")
check "Accounting Start" "Received Accounting-Response" "$out"
out=$(rad 1822 auth 'User-Name = "sub1"' 'User-Password = "p1"')
check "Simultaneous-Use: second session refused" "Received Access-Reject" "$out"
check "Simultaneous-Use: Reply-Message" 'Reply-Message = "Already logged in"' "$out"
out=$(rad 1823 acct 'Acct-Status-Type = Stop' "${ACCT[@]}" 'Acct-Session-Time = 30' 'Acct-Terminate-Cause = User-Request')
check "Accounting Stop" "Received Accounting-Response" "$out"
out=$(rad 1822 auth 'User-Name = "sub1"' 'User-Password = "p1"')
check "after Stop: accepted again" "Received Access-Accept" "$out"

out=$(rad 1824 auth 'ADSL-Agent-Circuit-Id = "olt1 eth 1/1/1:100"' 'ADSL-Agent-Remote-Id = "ont-0001"' \
  'User-Name = "aa:bb:cc:00:10:01"')
check "IPoE Option 82: fixed address" "Framed-IP-Address = 198\.51\.100\.7" "$out"
out=$(rad 1824 auth 'ADSL-Agent-Circuit-Id = "unknown-line"' 'User-Name = "aa:bb:cc:00:10:02"')
check "IPoE unknown line: walled garden" 'Framed-Pool = "unregistered"' "$out"

rad 1823 acct 'Acct-Status-Type = Stop' "${ACCT[@]}" >/dev/null

if [ "$VENDOR" = mikrotik ]; then
  out=$(rad 1820 auth 'User-Name = "alice"' 'User-Password = "wonderland"')
  check "freeradius-sql: accept with radreply and group replies" 'Session-Timeout = 3600' "$out"
  check "freeradius-sql: '=' keeps the user's own Framed-IP-Address" 'Framed-IP-Address = 192\.0\.2\.10' "$out"
  check "freeradius-sql: vendor attribute from radreply" 'Mikrotik-Rate-Limit = "10M/10M"' "$out"
  out=$(rad 1820 auth 'User-Name = "carol"' 'User-Password = "x"')
  check "freeradius-sql: Auth-Type Reject" "Received Access-Reject" "$out"
  out=$(rad 1820 auth 'User-Name = "bob"' 'CHAP-Password = "builder"')
  check "freeradius-sql: CHAP and Pool-Name" "Framed-IP-Address = 100\.64\.0\." "$out"
  SQLACCT=('User-Name = "alice"' 'Acct-Session-Id = "sql-1"' "NAS-IP-Address = $ME")
  out=$(rad 1821 acct 'Acct-Status-Type = Start' "${SQLACCT[@]}")
  check "freeradius-sql: radacct Start" "Received Accounting-Response" "$out"
  out=$(rad 1820 auth 'User-Name = "alice"' 'User-Password = "wonderland"')
  check "freeradius-sql: Simultaneous-Use from radacct" "Received Access-Reject" "$out"
  rad 1821 acct 'Acct-Status-Type = Stop' "${SQLACCT[@]}" >/dev/null
fi

echo "[$VENDOR] $pass passed, $fail failed"
[ "$fail" -eq 0 ]
