#!/bin/bash
# Builds xradiusd for Linux, starts the lab, runs the radclient suite with a packet
# capture, checks the capture with Wireshark's dissector, and tears everything down.
set -eu
cd "$(dirname "$0")"
mkdir -p out && rm -f out/*
# tshark writes the capture as an unprivileged user inside its container; the exit
# trap makes it readable again for the CI artifact upload.
chmod 0777 out
dc() { docker compose -f compose.yml "$@"; }
trap 'dc logs xradiusd > out/xradiusd.log 2>&1; dc logs edge > out/edge.log 2>&1; dc logs netbox > out/netbox.log 2>&1; dc logs postgres > out/postgres.log 2>&1; dc logs capture > out/capture.log 2>&1; dc exec -T nas chmod -R a+rX /lab/out >/dev/null 2>&1; dc down -v -t 1 >/dev/null 2>&1' EXIT

dc build -q nas >/dev/null
dc run --rm --no-deps -T nas sh /lab/eap/mkpki.sh /lab/config/pki
dc up -d --build
# The classic builder keeps each build stage as a dangling image; remove ours.
docker image prune -f --filter label=xradius.build-stage=1 >/dev/null
dc exec -T xradiusd xradiusd -c /etc/xradius/xradius.toml check
dc exec -T edge xradiusd -c /etc/xradius/xradius.toml check
dc exec -d nas python3 -I /lab/dm-responder.py /lab/config/secrets/switches /lab/out/dm.log
sleep 2

status=0
dc exec -T nas bash /lab/tests.sh || status=$?
dc exec -T nas bash /lab/eap/tests.sh || status=1
dc exec -T nas bash /lab/proxy/tests.sh || status=1
# The accounting copy reached the SQL listener; the dead upstream was noticed.
n=$(dc exec -T postgres psql -U postgres -d radius -tAc "SELECT count(*) FROM radacct WHERE acctsessionid = 'proxy-acct-1'")
[ "$n" = 1 ] && echo "ok   accounting copy stored in radacct" || { echo "FAIL accounting copy: $n rows"; status=1; }
dc logs edge 2>&1 | grep -q "upstream marked dead" && echo "ok   edge marked the dead upstream" \
  || { echo "FAIL edge did not mark the dead upstream"; status=1; }
for vendor in mikrotik juniper cisco nokia huawei accel-ppp; do
  dc exec -T "nas-$vendor" bash /lab/isp-tests.sh "$vendor" || status=1
done
sleep 1
if ! dc ps --status running --services | grep -qx capture; then
  echo "FAIL capture is not running:"; dc logs capture 2>&1 | tail -20; status=1
fi
dc exec -T capture pkill -INT tshark || true
sleep 1

ts() {
  dc exec -T nas tshark -r /lab/out/lab.pcap -o "radius.shared_secret:$(cat config/secrets/switches)" \
    -o radius.validate_authenticator:TRUE -d udp.port==1814,radius -d udp.port==1820,radius \
    -d udp.port==1821,radius -d udp.port==1822,radius -d udp.port==1823,radius -d udp.port==1824,radius -d udp.port==1830,radius \
    "$@" 2>/dev/null
}
# Wireshark 4.4 computes Message-Authenticator of Disconnect/CoA requests (40, 43) without
# zeroing the authenticator field, so it flags FreeRADIUS' own radclient as well; the
# responder (dm-responder.py) checks those. The wrong-secret probe is invalid on purpose.
invalid='radius.authenticator.invalid == 1 || (radius.Message_Authenticator.invalid == 1 && !(radius.code in {40 43}))'
# Frames that are only the first part of a fragmented IP datagram are not counted;
# Wireshark decodes the reassembled packet at its last fragment.
total=$(ts -Y '!(ip.flags.mf == 1)' | wc -l | tr -d ' ')
bad=$(ts -Y "(_ws.malformed || _ws.expert.severity >= warning || $invalid) && !(radius.User_Name == \"wrong-secret-probe\")" | wc -l | tr -d ' ')
verified=$(ts -Y 'radius.authenticator.valid == 1' | wc -l | tr -d ' ')
ma=$(ts -Y 'radius.Message_Authenticator.valid == 1' | wc -l | tr -d ' ')
radius=$(ts -Y radius | wc -l | tr -d ' ')
echo "--- Wireshark: $total packets, $radius decoded as RADIUS; $verified response authenticators and $ma Message-Authenticators verified; $bad malformed or invalid"
[ "$bad" -eq 0 ] && [ "$verified" -gt 0 ] && [ "$ma" -gt 0 ] && [ "$radius" -eq "$total" ] || status=1
exit $status
