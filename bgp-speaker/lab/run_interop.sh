#!/usr/bin/env bash
# Interop lab: bgpd-mini <-> GoBGP (an independent, widely used BGP
# implementation) over a virtual Ethernet link, with real kernel routing tables.
#
#   [ namespace A: bgpd-mini AS65001 ]  10.0.0.1/30 --veth-- 10.0.0.2/30  [ namespace B: gobgpd AS65002 ]
#
# Runs entirely without root: `unshare -rn` creates a user + network namespace
# where we have CAP_NET_ADMIN, and a nested `unshare -n` creates the second
# "router". Nothing touches the host's real network.
#
#   lab/run_interop.sh [PREFIXES_FROM_REAL_TABLE]     (default 100000)
set -euo pipefail
cd "$(dirname "$0")/.."
export N_REAL=${1:-100000}
mkdir -p results
exec unshare -rn bash lab/netns_inner.sh
