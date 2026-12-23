#!/usr/bin/env bash
# Full-table burst over a real TCP BGP session (loopback):
#   feeder (AS 65100) --TCP--> bgpd-mini (AS 65001), hold time 3 s (keepalive every 1 s)
# The speaker writes a JSON report at exit; the feeder writes what it saw on
# the wire (KEEPALIVE gaps, any NOTIFICATION).
#
# usage: bench/run_burst.sh [ROUTES_FILE]
set -euo pipefail
cd "$(dirname "$0")/.."
ROUTES=${1:-data/routes.txt}
OUT=results/burst.jsonl
PORT=1179
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
: > "$OUT"

run() {  # $1 = label, $2 = runs, rest = extra speaker flags
    local label=$1 runs=$2; shift 2
    for i in $(seq 1 "$runs"); do
        ./build/bgpd-mini --as 65001 --router-id 10.0.0.1 --listen $PORT \
            --passive-peer 127.0.0.1:65100 --hold 3 --exit-on-eor --linger 2 "$@" \
            > "$TMP/speaker.json" 2> "$TMP/speaker.log" &
        local spk=$!
        sleep 0.2
        ./build/feeder "$ROUTES" --connect 127.0.0.1:$PORT --hold 3 --linger 60 \
            > "$TMP/feeder.json" 2> "$TMP/feeder.log" || true
        wait $spk || true
        echo "{\"label\": \"$label\", \"run\": $i, \"speaker\": $(cat "$TMP/speaker.json"), \"feeder\": $(cat "$TMP/feeder.json")}" | tee -a "$OUT"
    done
}

# 1. Pure software speed (no simulated hardware cost)
run "software,intern"            3
run "software,no-intern"         3 --no-intern
run "software,intern,presized"   3 --expect-prefixes 1200000
# 2. With 20 us/route simulated hardware FIB programming: does the session survive?
run "fib20us,unbounded"               1 --simulate-fib-us 20 --slice-us 0
run "fib20us,count-256-msgs"          1 --simulate-fib-us 20 --slice-us 0 --max-msgs 256
run "fib20us,time-5ms"                1 --simulate-fib-us 20
run "fib20us,time-5ms,presized"       1 --simulate-fib-us 20 --expect-prefixes 1200000
