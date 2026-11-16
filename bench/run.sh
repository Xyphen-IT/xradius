#!/bin/bash
# Same-machine benchmark: xradius vs FreeRADIUS 3.2 (default and minimal configs).
# Usage: bench/run.sh [concurrency] [seconds]
set -eu
cd "$(dirname "$0")"
C=${1:-64}; D=${2:-15}
dc() { docker compose -f compose.yml "$@"; }
trap 'dc down -v -t 1 >/dev/null 2>&1' EXIT
out="results-$(date +%Y%m%d-%H%M).md"

# The same 10,000 MACs (VLAN 120) for xradius (macs.csv) and FreeRADIUS (users file).
python3 -I - <<'PY'
base = 0xAABBCC000000
with open("macs.csv", "w") as c, open("freeradius/users", "w") as u:
    u.write('user\tCleartext-Password := "password"\n\n')
    for i in range(10000):
        m = (base + i).to_bytes(6, "big")
        bare = m.hex()
        c.write(":".join(f"{b:02x}" for b in m) + ", 120\n")
        u.write(f'{bare}\tCleartext-Password := "{bare}"\n\tTunnel-Type = VLAN,\n'
                '\tTunnel-Medium-Type = IEEE-802,\n\tTunnel-Private-Group-Id = "120"\n\n')
PY

dc build -q xradiusd
# The classic builder keeps each build stage as a dangling image; remove ours.
docker image prune -f --filter label=xradius.build-stage=1 >/dev/null
dc up -d --wait pg >/dev/null 2>&1; dc up -d load >/dev/null 2>&1
# FreeRADIUS' own PostgreSQL schema, read from its image (not copied into this repo).
docker run --rm --entrypoint cat freeradius/freeradius-server:latest-3.2 \
  /etc/freeradius/mods-config/sql/main/postgresql/schema.sql \
  | dc exec -T pg psql -q -v ON_ERROR_STOP=1 -U postgres -d radius >/dev/null
dc exec -T pg psql -q -U postgres -d radius >/dev/null <<'SQL'
INSERT INTO radcheck (username, attribute, op, value)
  SELECT 'user-' || n, 'Cleartext-Password', ':=', 'password' FROM generate_series(0, 9999) n;
INSERT INTO radusergroup (username, groupname, priority) SELECT 'user-' || n, 'plan', 1 FROM generate_series(0, 9999) n;
INSERT INTO radgroupreply (groupname, attribute, op, value) VALUES ('plan', 'Session-Timeout', '=', '3600'),
  ('plan', 'Idle-Timeout', '=', '600');
ANALYZE;
SQL

{
  echo "| Server | Config | Scenario | req/s | CPU µs/req | p50 ms | p99 ms | lost | non-OK |"
  echo "|---|---|---|---:|---:|---:|---:|---:|---:|"
} > "$out"

# CPU ticks (1/100 s) used so far by the server under test (PID 1 of its container).
ticks() { dc exec -T "$1" cat /proc/1/stat | awk '{print $14 + $15}'; }

run() { # server config scenario host port kind [args]
  local server=$1 config=$2 scenario=$3 host=$4 port=$5 kind=$6; shift 6
  local svc; svc=$([ "$server" = xradius ] && echo xradiusd || echo freeradius)
  [ "$kind" = acct ] && dc exec -T pg psql -q -U postgres -d radius -c "TRUNCATE radacct" >/dev/null
  local r t0 t1
  # Warm up (pools, caches) outside the measured window, so CPU per request is clean.
  dc exec -T load radbench --server "$host:$port" --secret bench-secret-123456 --kind "$kind" \
    --concurrency "$C" --sockets 8 --duration 3 --warmup 0 "$@" >/dev/null
  [ "$kind" = acct ] && dc exec -T pg psql -q -U postgres -d radius -c "TRUNCATE radacct" >/dev/null
  t0=$(ticks "$svc")
  r=$(dc exec -T load radbench --server "$host:$port" --secret bench-secret-123456 --kind "$kind" \
      --concurrency "$C" --sockets 8 --duration "$D" --warmup 0 "$@")
  t1=$(ticks "$svc")
  local rps p50 p99 lost ok expected
  rps=$(grep -o '([0-9]*/s)' <<<"$r" | tr -dc 0-9)
  p50=$(grep -o 'p50=[0-9.]*' <<<"$r" | cut -d= -f2)
  p99=$(grep -o 'p99=[0-9.]*' <<<"$r" | cut -d= -f2)
  lost=$(grep -o 'lost=[0-9]*' <<<"$r" | cut -d= -f2)
  expected=$([ "$kind" = acct ] && echo acct || echo accept)
  ok=$(grep -o "$expected=[0-9]*" <<<"$r" | cut -d= -f2)
  local answered; answered=$(grep -o 'answered=[0-9]*' <<<"$r" | cut -d= -f2)
  local cpu; cpu=$(awk -v d=$((t1 - t0)) -v n="$answered" 'BEGIN { printf "%.1f", d * 10000 / n }')
  printf '| %s | %s | %s | %s | %s | %s | %s | %s | %s |\n' "$server" "$config" "$scenario" "$rps" "$cpu" "$p50" \
    "$p99" "$lost" "$((answered - ok))" | tee -a "$out"
}

wait_fr() { for _ in $(seq 30); do dc logs freeradius 2>&1 | grep -q "Ready to process requests" && return; sleep 1; done
  dc logs freeradius | tail -20; exit 1; }

echo "== xradius"
dc up -d xradiusd >/dev/null; sleep 3
run xradius "static (Rust)" "PAP, 1 user" 10.214.0.20 1812 pap
run xradius "static-mab (Lua)" "MAB, 10k MACs + VLAN" 10.214.0.20 1814 mab --keys 10000
run xradius "freeradius-sql (Lua)" "SQL auth, 10k users" 10.214.0.20 1816 pap --keys 10000
run xradius "freeradius-sql (Lua)" "SQL accounting Start" 10.214.0.20 1817 acct --keys 10000
dc stop -t 1 xradiusd >/dev/null

for mode in default minimal-files minimal-sql; do
  echo "== FreeRADIUS $mode"
  FR_MODE=$mode dc up -d --force-recreate freeradius >/dev/null; wait_fr
  case $mode in
    default)
      run FreeRADIUS "default site" "PAP, 1 user" 10.214.0.30 1812 pap
      run FreeRADIUS "default site" "MAB, 10k MACs + VLAN" 10.214.0.30 1812 mab --keys 10000
      run FreeRADIUS "default site" "SQL auth, 10k users" 10.214.0.30 1812 pap --keys 10000
      run FreeRADIUS "default site" "SQL accounting Start" 10.214.0.30 1813 acct --keys 10000 ;;
    minimal-files)
      run FreeRADIUS "files + pap" "PAP, 1 user" 10.214.0.30 1812 pap
      run FreeRADIUS "files + pap" "MAB, 10k MACs + VLAN" 10.214.0.30 1812 mab --keys 10000 ;;
    minimal-sql)
      run FreeRADIUS "sql + pap" "SQL auth, 10k users" 10.214.0.30 1812 pap --keys 10000
      run FreeRADIUS "sql only" "SQL accounting Start" 10.214.0.30 1813 acct --keys 10000 ;;
  esac
  dc stop -t 1 freeradius >/dev/null
done
echo "results in bench/$out"
