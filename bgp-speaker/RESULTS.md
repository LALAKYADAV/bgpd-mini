# Results

All numbers in this file were measured on this machine. Raw data is in `results/*.jsonl` and `results/interop.log`.

**Setup:** AMD Ryzen 5 4600H (6 cores / 12 threads), 7 GB RAM, Ubuntu 22.04, Linux 6.8, g++ 11.4 `-O3`, Python 3.10.12.

**Data:** a real full IPv4 table. RIPE RIS collector **rrc16** table dump of **2026-12-23 00:00 UTC**, peer
198.32.243.133 (**AS199524**). It holds **1,085,255 prefixes** with **154,067 distinct path-attribute sets**,
so on average **7.04 prefixes share each attribute set**.

---

## 1. Path-attribute interning: memory (`bench/rib_bench.cpp`)

The real table is loaded directly into the RIB. Memory is malloc'd bytes in use (glibc `mallinfo2`); RSS growth agrees within 0.1 MB.

| Prefixes | Interning ON | Interning OFF | Saved |
|---:|---:|---:|---:|
| 100,000 | 13.1 MB (138 B/prefix) | 31.5 MB (331 B/prefix) | 58% |
| 500,000 | 65.6 MB (138 B/prefix) | 155.3 MB (326 B/prefix) | 58% |
| **1,085,255** | **137.4 MB (133 B/prefix)** | **335.4 MB (324 B/prefix)** | **59% (2.44×)** |

Insert time (estimated by subtracting the text-parse time): **565 ns/prefix with interning vs 698 ns without.**
Interning is *faster*: one hash lookup costs less than allocating and copying vectors for every route.

## 2. C++ vs Python, same design, same data (`tools/python_rib.py`)

The Python version uses the same structures (dict of lists, interned attribute objects) with `__slots__` everywhere, which is Python's best case.
Both languages are measured by RSS growth.

| Full table (1,085,255) | C++ | Python 3.10 | Ratio |
|---|---:|---:|---:|
| RIB memory, interning ON | **137.4 MB** | 318.1 MB | 2.3× |
| RIB memory, interning OFF | 335.4 MB | 789.2 MB | 2.4× |
| Parse + insert, interning ON | **1.27 s** | 7.96 s | 6.2× |
| Insert only (estimated) | 0.61 s | 3.56 s | 5.8× |

## 3. Full-table burst over a real TCP BGP session (`bench/run_burst.sh`)

`feeder` (AS65100) opens a BGP session to `bgpd-mini` and sends the whole table as fast as TCP allows:
**154,185 UPDATE messages, 13.66 MB**. Hold time is **3 s**, so a keepalive is due every 1,000 ms.

### 3a. Pure software speed (3 runs each)

| Configuration | Load time (first UPDATE → End-of-RIB) | Rate | Heap | Longest loop stall |
|---|---:|---:|---:|---:|
| interning | 1,251–1,304 ms | 832k–867k prefixes/s | 142–145 MB | 68–71 ms |
| no interning | 1,478–1,484 ms | 731k–734k prefixes/s | 343–344 MB | 83–89 ms |
| interning + pre-sized hash table | **1,068–1,103 ms** | **984k–1,016k prefixes/s** | 143 MB | **11–13 ms** |

**Finding (rehash stall):** the longest event-loop stall was always about 70 ms. Pre-sizing the RIB hash table
(`--expect-prefixes`) brought it down to about 12 ms. The cause was `std::unordered_map` rehashing about 1M nodes in a single
step as the table grew. I tested that hypothesis before accepting it.

### 3b. Does the session survive slow route programming?

On a real switch, each route also has to be written into the hardware forwarding table. `--simulate-fib-us 20`
models that as 20 µs per route, which turns the burst into about 25 s of work. That is far longer than the 3 s hold time.

| Work-slicing strategy | Worst keepalive gap seen on the wire | Worst timer lateness | Longest loop stall | Session |
|---|---:|---:|---:|---|
| Unbounded (process everything that arrived) | **25,010 ms** | 24,010 ms | 24,655 ms | ❌ peer's hold timer would expire |
| 256 messages per slice | 2,092 ms | 1,092 ms | 1,454 ms | ⚠️ survives, but 1.1 s late |
| 5 ms time budget per slice | 1,023 ms | 23 ms | 74 ms | ✅ |
| 5 ms time budget + pre-sized table | **1,009.5 ms** | **9.4 ms** | 49 ms | ✅ |

Other measured effects:

* In unbounded mode, all 13.66 MB was read into user-space buffers in 368 ms (heap 153.7 MB).
* In bounded modes, reading pauses above 4 MB buffered, so TCP flow control slowed the sender: the send took 15–18 s and the heap stayed at 144 MB.

### Two bugs found by these measurements (both fixed)

1. **Bounding by message count is wrong.** A real UPDATE carries anywhere from 1 to about 1,000 prefixes,
   so "256 messages" can mean 256 prefixes or 256,000. The worst timer was 1.1 s late.
   **Fix:** bound each slice by a 5 ms time budget.
2. **Continuations piled up.** `process_messages()` cleared its "continuation scheduled" flag on every call,
   including calls from the socket-read path. A new deferred task was queued on every read, and each loop iteration ran all of them back to back.
   It showed up as a 258 ms loop stall even though no single slice took longer than 28 ms. I found it by
   instrumenting the slowest slice (28 ms, 2 messages, 1,265 prefixes) next to the slowest loop iteration (258 ms).
   **Fix:** only the deferred task clears the flag. After the fix, timer lateness fell from 237 ms to 13.7 ms.

## 4. Interoperability with GoBGP 4.12.0 (`lab/run_interop.sh`, log in `results/interop.log`)

Two network namespaces joined by a veth pair, each with its own kernel routing table. No root needed.

| Test | Result |
|---|---|
| Session setup (TCP connect → Established) | **115 ms**, 4-byte AS negotiated |
| Our 2 announced prefixes in GoBGP's Adj-RIB-In | ✅ `203.0.113.0/24`, `198.51.100.0/24`, AS_PATH `65001`, next hop 10.0.0.1 |
| GoBGP route → our kernel (`ip route show proto bgp`) | ✅ `192.168.30.0/24 via 10.0.0.2 dev veth-a` |
| GoBGP withdraw → route gone from our kernel | **21 ms** |
| GoBGP sends real routes (`mrt inject`, AS199524 only) | **99,538 routes in our kernel 4.45 s** after injection started; GoBGP's own injection took 4.24 s |
| Silent link failure (100% packet loss in both directions) | hold timer (9 s) fired after **8.2 s** (the last keepalive had arrived about 0.8 s earlier), sent NOTIFICATION 4/0, and all 99,538 routes were removed from the kernel at **8.8 s** |

Netlink note: 4 `ENOBUFS` ack overflows during the 99,540-route install. The kernel still applied every route
(verified by counting them in `ip route`); only the acknowledgements were dropped.

## 5. Robustness

| Check | Result |
|---|---|
| Unit tests | **96 checks pass**, with and without ASan + UBSan |
| Live 200k-prefix TCP session under ASan + UBSan + LeakSanitizer | 0 reports |
| libFuzzer: UPDATE/OPEN decoders, framer, encode→decode round-trip property, 300 s | **19.6M inputs (65k/s), 612 coverage edges, 0 crashes, 0 sanitizer reports, 0 property violations** |

The fuzzer found nothing in this run. That is evidence the parser is solid, not proof that it is bug-free.

---

## Interview talking points, with these numbers

**"Why C++ and not Python?"**
> "Three requirements from BGP itself, and I measured each one. **Memory:** on a real 1.08M-prefix table, my
> C++ RIB uses 137 MB; the same design in Python uses 318 MB. **Speed:** loading the table takes 1.3 s in C++ and 8 s in
> Python. **Wire format:** BGP is exact binary layouts, so a C++ parser works directly on the receive buffer. The cost is that the
> parser is dangerous, because one unchecked length field is an out-of-bounds read. So every read goes through a bounds-checked
> reader, and I fuzzed it for 19.6M inputs under AddressSanitizer. For the test tooling I used Python and bash, because there, developer time
> matters more than memory."

**"Tell me about attribute interning."**
> "In the real table, 1.08M prefixes share only 154k distinct attribute sets, about 7 per set. Storing each set once
> with a reference count cut RIB memory from 335 MB to 137 MB, which is 59%. It was also faster, 565 ns vs 698 ns per insert, because one hash
> lookup is cheaper than allocating a copy for every route."

**"What was the hardest bug?"**
> "Keeping the session alive during a full-table burst. I simulated 20 µs per route of hardware programming, which turns the burst
> into 25 s of work against a 3 s hold time. Processing everything at once starved the keepalives for 25 s, and the peer would have
> dropped the session. I split the work into slices with a 256-message cap, but the timers were still 1.1 s late. The reason is that UPDATEs carry 1 to
> 1,000 prefixes, so a message count is not a time bound. I switched to a 5 ms time budget. That was better, but I still saw a
> 258 ms stall. I instrumented the slowest slice (28 ms) against the slowest loop iteration (258 ms) and found that deferred
> continuations were piling up because a flag was cleared in the wrong place. After fixing that and pre-sizing the hash table to remove a
> 70 ms rehash, the worst keepalive gap was 1,009 ms against an ideal of 1,000."

**"How do you know it works with real routers?"**
> "I ran it against GoBGP in two network namespaces. The session comes up in 115 ms, routes go both ways, and 99.5k
> real routes went into the Linux kernel through Netlink in 4.4 s. When I silently cut the link, the hold timer caught it in 8.2 s,
> and every route was withdrawn from the kernel."
