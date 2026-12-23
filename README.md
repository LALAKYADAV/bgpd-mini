# BGP: from Packet Tracer to a measured C++ implementation

| Part | What | Where |
|---|---|---|
| **A** | Multi-AS BGP network in Cisco Packet Tracer (eBGP, iBGP + OSPF, failover experiment) | [`packet-tracer/`](packet-tracer/) |
| **B** | `bgpd-mini`: a BGP-4 speaker written from scratch in C++, measured on a real 1.08M-prefix internet table and tested against GoBGP | [`bgp-speaker/`](bgp-speaker/) |

Part A shows *how BGP behaves*. Part B shows *how it is built*, and what it costs in memory and time.

Headline numbers (details and methodology in [`bgp-speaker/RESULTS.md`](bgp-speaker/RESULTS.md)):

* Full real table (1,085,255 prefixes) loaded over a TCP BGP session in **~1.1 s (~1M prefixes/s)**
* Path-attribute interning: **137 MB vs 335 MB** RIB memory (−59%)
* C++ vs the same design in Python: **2.3× less memory, 6.2× faster** load
* Session survives a 25-second burst with a 3 s hold time: worst keepalive gap **1,009 ms** (ideal 1,000)
* Interop with GoBGP: 99.5k real routes in the Linux kernel in 4.4 s; a silent link failure is detected by the hold timer in 8.2 s
* 96 unit checks, ASan/UBSan clean, 19.6M fuzz inputs with 0 findings
