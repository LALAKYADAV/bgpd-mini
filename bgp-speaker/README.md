# bgpd-mini — a BGP-4 speaker in C++, measured on a real internet routing table

A from-scratch BGP speaker (RFC 4271 + 4-byte ASNs, RFC 6793) that:

* runs the full session state machine with hold and keepalive timers on a single-threaded **epoll** loop
* encodes and decodes OPEN / UPDATE / KEEPALIVE / NOTIFICATION, rejecting malformed input with the correct NOTIFICATION code
* keeps a RIB with **RFC 4271 best-path selection** and **path-attribute interning**
* installs best paths into the **Linux kernel routing table over Netlink** (`ip route show proto bgp`)
* **interoperates with GoBGP**, an independent BGP implementation, including receiving a real table from it

Every performance claim is measured on a **real full IPv4 table: 1,085,255 prefixes**, taken from a
RIPE RIS table dump (rrc16, peer AS199524). See **[RESULTS.md](RESULTS.md)**.

## Layout

```
src/
  bytes.hpp          bounds-checked big-endian reader/writer (every read is length-checked)
  message.*          wire format: encode/decode all 4 message types, RFC error codes
  framer.*           rebuilds whole messages from the TCP byte stream
  attr_pool.*        path-attribute interning (switchable, to measure it)
  rib.*              Loc-RIB + best-path selection
  event_loop.*       epoll + timers + deferred work; measures timer lateness and loop stalls
  session.*          the BGP FSM: Idle → Connect → OpenSent → OpenConfirm → Established
  fib.*              Netlink route installation
  routes_file.*      text format for routing tables (produced from MRT dumps)
  main.cpp           the bgpd-mini daemon
tests/test_main.cpp  unit tests (96 checks), also run under ASan+UBSan
bench/
  rib_bench.cpp      RIB memory/time: real table loaded directly into the RIB
  feeder.cpp         a BGP peer that sends a full table as fast as TCP allows
  run_burst.sh       full-table burst benchmarks over real TCP sessions
fuzz/                libFuzzer target (decoders + framer + round-trip property)
lab/run_interop.sh   bgpd-mini ↔ GoBGP over a veth link in network namespaces (no root)
tools/
  mrt_to_routes.py   MRT TABLE_DUMP_V2 (RFC 6396) → routes file
  python_rib.py      the same RIB in Python, for the language comparison
```

## Build and test

```bash
cmake -S . -B build && cmake --build build -j
./build/unit_tests

# The same tests under AddressSanitizer + UndefinedBehaviorSanitizer
cmake -S . -B build-asan -DCMAKE_BUILD_TYPE=Debug -DSANITIZE=ON && cmake --build build-asan -j
./build-asan/unit_tests
```

## Reproduce the results

```bash
# 1. Real routing table (34 MB download, ~17 s to convert)
mkdir -p data/raw-mrt
curl -L -o data/raw-mrt/rrc16-bview.gz https://data.ris.ripe.net/rrc16/latest-bview.gz
python3 -I tools/mrt_to_routes.py data/raw-mrt/rrc16-bview.gz data/routes.txt

# 2. RIB memory, interning on/off, C++ vs Python
./build/rib_bench data/routes.txt
./build/rib_bench data/routes.txt --no-intern
python3 -I tools/python_rib.py data/routes.txt

# 3. Full-table bursts over TCP (writes results/burst.jsonl)
bench/run_burst.sh

# 4. Fuzzing (needs clang)
fuzz/build_fuzzer.sh 300

# 5. Interop with GoBGP (download the gobgp release into .tools/gobgp first)
lab/run_interop.sh 100000
```

## Running it against a router

```bash
# Peer with 10.0.0.2 (AS 65002), announce a prefix, install learned routes in the kernel
sudo ./build/bgpd-mini --as 65001 --router-id 10.0.0.1 --peer 10.0.0.2:179:65002 \
     --announce 203.0.113.0/24 --fib --stats 10
```

`./build/bgpd-mini --help` lists all options.

## Known limitations (deliberate scope)

* IPv4 unicast only (no MP-BGP / IPv6), no route re-advertisement between peers (it is an
  end host / route collector, not a transit router), no policy language.
* Strict RFC 4271 error handling: a malformed UPDATE resets the session. RFC 7606
  "treat-as-withdraw" would be the production choice.
* Best path skips the IGP-cost-to-next-hop step (no IGP here); MED is compared only between
  paths from the same neighbor AS (the RFC default).
* Connection collisions are avoided (one side passive) rather than resolved by BGP ID comparison.
