#!/usr/bin/env python3
"""The same RIB as src/rib.cpp, written idiomatically in Python, to measure
what the language choice costs on the same real data.

    python3 -I tools/python_rib.py data/routes.txt [--limit N] [--no-intern]

Same design as the C++ version: dict keyed by an integer prefix key, each
value a list of Path objects, each Path pointing to an attribute object that
is either interned (shared) or private. __slots__ is used everywhere to give
Python its best case. Prints one JSON line.
"""
import argparse
import gc
import json
import sys
import time


class Attrs:
    __slots__ = ("origin", "as_path", "next_hop", "med", "local_pref", "communities", "other")

    def __init__(self, origin, as_path, next_hop, med, local_pref, communities, other):
        self.origin = origin
        self.as_path = as_path            # tuple of (seg_type, tuple_of_asns)
        self.next_hop = next_hop          # int
        self.med = med                    # int or None
        self.local_pref = local_pref      # int or None
        self.communities = communities    # tuple of ints
        self.other = other                # tuple of (flags, type, bytes)


class Path:
    __slots__ = ("attrs", "peer_id")

    def __init__(self, attrs, peer_id):
        self.attrs = attrs
        self.peer_id = peer_id


def ip_to_int(s):
    a, b, c, d = s.split(".")
    return (int(a) << 24) | (int(b) << 16) | (int(c) << 8) | int(d)


def parse_line(line):
    f = line.rstrip("\n").split("|")
    addr, plen = f[0].split("/")
    key = (ip_to_int(addr) << 8) | int(plen)
    segs, seq = [], []
    for tok in f[2].split():
        if tok.startswith("{"):
            if seq:
                segs.append((2, tuple(seq)))
                seq = []
            segs.append((1, tuple(int(x) for x in tok[1:-1].split(","))))
        else:
            seq.append(int(tok))
    if seq:
        segs.append((2, tuple(seq)))
    comms = tuple((int(h) << 16) | int(l) for h, l in (c.split(":") for c in f[6].split()))
    other = tuple((int(fl, 16), int(t, 16), bytes.fromhex(v))
                  for fl, t, v in (o.split(":") for o in f[7].split(",") if o))
    fields = (int(f[1]), tuple(segs), ip_to_int(f[3]),
              None if f[4] == "-" else int(f[4]),
              None if f[5] == "-" else int(f[5]), comms, other)
    return key, fields


def rss_bytes():
    with open("/proc/self/statm") as fh:
        return int(fh.read().split()[1]) * 4096


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("routes")
    ap.add_argument("--limit", type=int, default=None)
    ap.add_argument("--no-intern", action="store_true")
    args = ap.parse_args()

    with open(args.routes) as fh:
        lines = []
        for line in fh:
            lines.append(line)
            if args.limit and len(lines) >= args.limit:
                break

    t0 = time.perf_counter()
    for line in lines:
        parse_line(line)
    parse_s = time.perf_counter() - t0

    gc.collect()
    rss_before = rss_bytes()
    table = {}
    pool = {}
    t0 = time.perf_counter()
    for line in lines:
        key, fields = parse_line(line)
        if args.no_intern:
            attrs = Attrs(*fields)
        else:
            attrs = pool.get(fields)
            if attrs is None:
                attrs = pool[fields] = Attrs(*fields)
        paths = table.get(key)
        if paths is None:
            table[key] = [Path(attrs, 0)]
        else:
            paths.append(Path(attrs, 0))
    total_s = time.perf_counter() - t0
    gc.collect()
    rss = rss_bytes() - rss_before

    n = len(table)
    print(json.dumps({
        "lang": "python", "python": sys.version.split()[0],
        "interning": not args.no_intern, "prefixes": n,
        "attr_sets": len(pool) if not args.no_intern else n,
        "rss_delta_mb": round(rss / 1048576, 2),
        "bytes_per_prefix": round(rss / n, 1),
        "parse_ms": round(parse_s * 1000, 1),
        "parse_insert_ms": round(total_s * 1000, 1),
        "insert_ms_est": round((total_s - parse_s) * 1000, 1),
        "ns_per_insert_est": round((total_s - parse_s) * 1e9 / n),
    }))


if __name__ == "__main__":
    main()
