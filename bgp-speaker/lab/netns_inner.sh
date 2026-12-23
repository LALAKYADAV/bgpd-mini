#!/usr/bin/env bash
# Runs inside the user+network namespace created by run_interop.sh. Don't run directly.
set -euo pipefail
ROOT=$(pwd)
GOBGP="$ROOT/.tools/gobgp"
LOG="$ROOT/results/interop.log"
TMP=$(mktemp -d)
: > "$LOG"
SPK_PID=""; GOB_NS_PID=""; CAP_PID=""

say() { echo "== $*" | tee -a "$LOG"; }
now() { date +%s.%N; }
elapsed_ms() { echo "($2 - $1) * 1000" | bc -l | xargs printf "%.0f"; }
# Run a command inside GoBGP's namespace.
inb() { nsenter -n -t "$GOB_NS_PID" "$@"; }
gob() { inb "$GOBGP/gobgp" "$@"; }
kernel_bgp_routes() { ip -4 route show proto bgp | wc -l; }
wait_until() {  # wait_until TIMEOUT_S CMD... ; returns 1 on timeout
    local deadline=$(( $(date +%s) + $1 )); shift
    until "$@"; do
        [ "$(date +%s)" -ge "$deadline" ] && return 1
        sleep 0.1
    done
}

cleanup() {
    [ -n "$CAP_PID" ] && kill "$CAP_PID" 2>/dev/null || true
    [ -n "$SPK_PID" ] && kill "$SPK_PID" 2>/dev/null || true
    [ -n "$GOB_NS_PID" ] && kill "$GOB_NS_PID" 2>/dev/null || true
    wait 2>/dev/null || true
    rm -rf "$TMP"
}
trap cleanup EXIT

# ---------------------------------------------------------------- topology
ip link set lo up
ip link add veth-a type veth peer name veth-b
# Namespace B: a shell that waits for its end of the cable, then runs gobgpd.
cat > "$TMP/gobgp.toml" <<'EOF'
[global.config]
  as = 65002
  router-id = "10.0.0.2"
  local-address-list = ["10.0.0.2"]
[[neighbors]]
  [neighbors.config]
    neighbor-address = "10.0.0.1"
    peer-as = 65001
  [neighbors.timers.config]
    hold-time = 9
    keepalive-interval = 3
  [neighbors.transport.config]
    passive-mode = true
EOF
unshare -n bash -c "
  until ip link show veth-b >/dev/null 2>&1; do sleep 0.05; done
  ip link set lo up
  ip addr add 10.0.0.2/30 dev veth-b
  ip link set veth-b up
  exec '$GOBGP/gobgpd' -f '$TMP/gobgp.toml' -p -l warn --pprof-disable
" > "$ROOT/results/interop_gobgpd.log" 2>&1 &
GOB_NS_PID=$!
sleep 0.3
ip link set veth-b netns "$GOB_NS_PID"
ip addr add 10.0.0.1/30 dev veth-a
ip link set veth-a up
say "topology: bgpd-mini 10.0.0.1/30 (AS65001) <-veth-> gobgpd 10.0.0.2/30 (AS65002)"

# Packet capture of the session (if dumpcap is usable here).
if command -v dumpcap >/dev/null; then
    dumpcap -q -i veth-a -f "tcp port 179" -c 400 -w "$ROOT/results/interop.pcapng" >/dev/null 2>&1 &
    CAP_PID=$!
fi
wait_until 10 gob global >/dev/null 2>&1 || { say "gobgpd did not start"; exit 1; }

# ---------------------------------------------------------------- 1. session
T0=$(now)
"$ROOT/build/bgpd-mini" --as 65001 --router-id 10.0.0.1 --peer 10.0.0.2:179:65002 \
    --hold 9 --announce 203.0.113.0/24 --announce 198.51.100.0/24 --fib --stats 5 \
    --expect-prefixes 1200000 --dump-rib "$ROOT/results/interop_rib.txt" \
    > "$ROOT/results/interop_speaker.log" 2>&1 &
SPK_PID=$!
session_up() { grep -q "OpenConfirm -> Established" "$ROOT/results/interop_speaker.log"; }
wait_until 30 session_up || { say "session did not come up"; cat "$ROOT/results/interop_speaker.log"; exit 1; }
T_UP=$(now)
say "1. session Established in $(elapsed_ms "$T0" "$T_UP") ms"
gob neighbor | tee -a "$LOG"

# ---------------------------------------------------------------- 2. our routes reach GoBGP
sleep 1
say "2. GoBGP's view of the prefixes WE announced (adj-in from 10.0.0.1):"
gob neighbor 10.0.0.1 adj-in -a ipv4 | tee -a "$LOG"

# ---------------------------------------------------------------- 3. GoBGP's routes reach our kernel
gob global rib add -a ipv4 192.168.30.0/24 community 65002:300 med 10
gob global rib add -a ipv4 10.200.0.0/16
has_route() { ip -4 route show proto bgp | grep -q "^$1 "; }
wait_until 10 has_route 192.168.30.0/24
say "3. kernel routing table in OUR namespace (proto bgp = installed by bgpd-mini):"
ip -4 route show proto bgp | tee -a "$LOG"

# ---------------------------------------------------------------- 4. withdraw
T_W=$(now)
gob global rib del -a ipv4 192.168.30.0/24
gone() { ! has_route 192.168.30.0/24; }
wait_until 10 gone
say "4. GoBGP withdrew 192.168.30.0/24 -> removed from our kernel in $(elapsed_ms "$T_W" "$(now)") ms"
ip -4 route show proto bgp | tee -a "$LOG"
[ -n "$CAP_PID" ] && { kill "$CAP_PID" 2>/dev/null || true; CAP_PID=""; }

# ---------------------------------------------------------------- 5. real table from GoBGP
MRT="$TMP/rrc16.mrt"
gunzip -c "$ROOT/data/raw-mrt/rrc16-bview.gz" > "$MRT"
say "5. GoBGP injects $N_REAL real prefixes (RIPE RIS rrc16, peer AS199524) and sends them to us"
T_I=$(now)
# --nexthop: the dump's original next hop (an IXP address) is unreachable in this
# lab, and the kernel would rightly refuse routes via it.
gob mrt inject global --only-best --peer-asn 199524 --no-ipv6 --nexthop 10.0.0.2 -q "$MRT" "$N_REAL" > /dev/null
T_I2=$(now)
# Wait until the kernel table stops growing (the dump has a few duplicate
# entries, so the exact count is a little under N_REAL).
prev=-1; stable=0; T_K=$T_I
while [ "$stable" -lt 20 ]; do
    cur=$(kernel_bgp_routes)
    if [ "$cur" -ne "$prev" ]; then stable=0; prev=$cur; T_K=$(now); else stable=$((stable+1)); fi
    sleep 0.1
done
say "   GoBGP inject took $(elapsed_ms "$T_I" "$T_I2") ms; $prev routes in our KERNEL after $(elapsed_ms "$T_I" "$T_K") ms"
sleep 5  # let a stats line print
grep "\[stats\]" "$ROOT/results/interop_speaker.log" | tail -1 | tee -a "$LOG"
say "   sample of kernel routes:"
ip -4 route show proto bgp | sed -n '1,5p' | tee -a "$LOG"

# ---------------------------------------------------------------- 6. silent failure -> hold timer
say "6. silent link failure: drop all packets on the link (no TCP FIN/RST reaches us)"
# Bringing the interface down would delete its routes and give it away; a
# filter that drops packets models a dead box or broken switch in the middle.
tc qdisc add dev veth-a root netem loss 100%
inb tc qdisc add dev veth-b root netem loss 100%
T_F=$(now)
dropped() { grep -q "hold timer expired" "$ROOT/results/interop_speaker.log"; }
if wait_until 30 dropped; then
    T_D=$(now)
    say "   hold timer (9 s) detected the failure after $(elapsed_ms "$T_F" "$T_D") ms"
else
    say "   failure not detected within 30 s"
fi
cleared() { [ "$(kernel_bgp_routes)" -eq 0 ]; }
wait_until 60 cleared && say "   all routes from the dead peer removed from the kernel ($(elapsed_ms "$T_F" "$(now)") ms after failure)"
grep -E "closing|removed" "$ROOT/results/interop_speaker.log" | tail -2 | tee -a "$LOG"
tc qdisc del dev veth-a root
inb tc qdisc del dev veth-b root

kill -INT "$SPK_PID"; wait "$SPK_PID" 2>/dev/null || true; SPK_PID=""
say "done. logs: results/interop.log, results/interop_speaker.log$( [ -s results/interop.pcapng ] && echo ", results/interop.pcapng")"
