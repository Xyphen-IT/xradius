#!/bin/bash
# Builds xradiusd for Linux, starts the lab, runs the radclient suite with a packet
# capture, checks the capture with Wireshark's dissector, and tears everything down.
set -eu
cd "$(dirname "$0")"
mkdir -p out && rm -f out/*
dc() { docker compose -f compose.yml "$@"; }
trap 'dc logs xradiusd > out/xradiusd.log 2>&1; dc logs netbox > out/netbox.log 2>&1; dc down -t 1 >/dev/null 2>&1' EXIT

dc up -d --build
dc exec -T xradiusd xradiusd -c /etc/xradius/xradius.toml check
dc exec -d nas python3 -I /lab/dm-responder.py /lab/config/secrets/switches /lab/out/dm.log
dc exec -d nas tshark -q -i eth0 -f "udp port 1812 or udp port 1813 or udp port 1814 or udp port 3799" -w /lab/out/lab.pcap
sleep 2

status=0
dc exec -T nas bash /lab/tests.sh || status=$?
sleep 1
dc exec -T nas pkill -INT tshark || true
sleep 1

ts() {
  dc exec -T nas tshark -r /lab/out/lab.pcap -o "radius.shared_secret:$(cat config/secrets/switches)" \
    -o radius.validate_authenticator:TRUE "$@" 2>/dev/null
}
# Wireshark 4.4 computes Message-Authenticator of Disconnect/CoA requests (40, 43) without
# zeroing the authenticator field, so it flags FreeRADIUS' own radclient as well; the
# responder (dm-responder.py) checks those. The wrong-secret probe is invalid on purpose.
invalid='radius.authenticator.invalid == 1 || (radius.Message_Authenticator.invalid == 1 && !(radius.code in {40 43}))'
total=$(ts | wc -l | tr -d ' ')
bad=$(ts -Y "(_ws.malformed || _ws.expert.severity >= warning || $invalid) && !(radius.User_Name == \"wrong-secret-probe\")" | wc -l | tr -d ' ')
verified=$(ts -Y 'radius.authenticator.valid == 1' | wc -l | tr -d ' ')
ma=$(ts -Y 'radius.Message_Authenticator.valid == 1' | wc -l | tr -d ' ')
echo "--- Wireshark: $total packets; $verified response authenticators and $ma Message-Authenticators verified; $bad malformed or invalid"
[ "$bad" -eq 0 ] && [ "$verified" -gt 0 ] && [ "$ma" -gt 0 ] || status=1
exit $status
