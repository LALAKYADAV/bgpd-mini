#!/usr/bin/env python3
"""Convert a real BGP table dump (MRT TABLE_DUMP_V2, RFC 6396) into the routes
file format read by rib_bench and feeder (see src/routes_file.hpp).

A RIPE RIS / RouteViews "bview" holds the tables of many peers at once. A real
router learns a full table from one neighbor, so we pick ONE peer: by default
the one with the most IPv4 prefixes (a full-table peer).

    python3 -I tools/mrt_to_routes.py data/raw-mrt/rrc16-bview.gz data/routes.txt

Only the standard library is used. Pass 1 counts prefixes per peer, pass 2
writes the chosen peer's routes.
"""
import argparse
import gzip
import ipaddress
import struct
import sys

MRT_TABLE_DUMP_V2 = 13
PEER_INDEX_TABLE = 1
RIB_IPV4_UNICAST = 2

# Attributes the routes file has dedicated columns for.
ORIGIN, AS_PATH, NEXT_HOP, MED, LOCAL_PREF, ATOMIC_AGG, COMMUNITIES = 1, 2, 3, 4, 5, 6, 8
MP_REACH, MP_UNREACH, AS4_PATH, AS4_AGGREGATOR = 14, 15, 17, 18


def records(path):
    """Yield (type, subtype, body) for every MRT record in the file."""
    opener = gzip.open if path.endswith(".gz") else open
    with opener(path, "rb") as f:
        while True:
            hdr = f.read(12)
            if len(hdr) < 12:
                return
            _ts, mtype, subtype, length = struct.unpack("!IHHI", hdr)
            body = f.read(length)
            if len(body) < length:
                return
            yield mtype, subtype, body


def parse_peer_index(body):
    """Returns a list of (peer_ip_str, peer_as) indexed by peer index."""
    off = 4  # collector BGP ID
    (name_len,) = struct.unpack_from("!H", body, off)
    off += 2 + name_len
    (count,) = struct.unpack_from("!H", body, off)
    off += 2
    peers = []
    for _ in range(count):
        ptype = body[off]
        off += 1 + 4  # type + peer BGP ID
        if ptype & 1:  # IPv6 peer address
            ip = str(ipaddress.IPv6Address(body[off:off + 16]))
            off += 16
        else:
            ip = str(ipaddress.IPv4Address(body[off:off + 4]))
            off += 4
        if ptype & 2:  # 4-byte AS
            (asn,) = struct.unpack_from("!I", body, off)
            off += 4
        else:
            (asn,) = struct.unpack_from("!H", body, off)
            off += 2
        peers.append((ip, asn))
    return peers


def rib_entries(body):
    """Yields (prefix_str, peer_index, attr_bytes) for a RIB_IPV4_UNICAST record."""
    off = 4  # sequence number
    plen = body[off]
    off += 1
    nbytes = (plen + 7) // 8
    addr = body[off:off + nbytes] + b"\x00" * (4 - nbytes)
    off += nbytes
    prefix = f"{ipaddress.IPv4Address(addr)}/{plen}"
    (count,) = struct.unpack_from("!H", body, off)
    off += 2
    for _ in range(count):
        peer_idx, _orig_time, alen = struct.unpack_from("!HIH", body, off)
        off += 8
        yield prefix, peer_idx, body[off:off + alen]
        off += alen


def format_attrs(attrs):
    """Turns raw path attributes into the pipe-separated columns."""
    origin, as_path, next_hop, med, lp = "0", "", None, "-", "-"
    communities, other = [], []
    off = 0
    while off < len(attrs):
        flags, atype = attrs[off], attrs[off + 1]
        if flags & 0x10:
            (alen,) = struct.unpack_from("!H", attrs, off + 2)
            off += 4
        else:
            alen = attrs[off + 2]
            off += 3
        val = attrs[off:off + alen]
        off += alen
        if atype == ORIGIN:
            origin = str(val[0])
        elif atype == AS_PATH:
            # TABLE_DUMP_V2 always stores AS_PATH with 4-byte ASNs (RFC 6396 4.3.4).
            parts, i = [], 0
            while i < len(val):
                stype, cnt = val[i], val[i + 1]
                asns = struct.unpack_from(f"!{cnt}I", val, i + 2)
                i += 2 + 4 * cnt
                if stype == 1:
                    parts.append("{" + ",".join(map(str, asns)) + "}")
                elif stype == 2:
                    parts.extend(map(str, asns))
                # confederation segments (3, 4) are dropped
            as_path = " ".join(parts)
        elif atype == NEXT_HOP:
            next_hop = str(ipaddress.IPv4Address(val))
        elif atype == MED:
            med = str(struct.unpack("!I", val)[0])
        elif atype == LOCAL_PREF:
            lp = str(struct.unpack("!I", val)[0])
        elif atype == COMMUNITIES:
            for j in range(0, len(val) - 3, 4):
                hi, lo = struct.unpack_from("!HH", val, j)
                communities.append(f"{hi}:{lo}")
        elif atype in (MP_REACH, MP_UNREACH, AS4_PATH, AS4_AGGREGATOR):
            pass  # not meaningful for an IPv4 table with 4-byte ASNs
        else:
            # ATOMIC_AGGREGATE, AGGREGATOR, LARGE_COMMUNITY, ... kept verbatim
            other.append(f"{flags & ~0x10:02x}:{atype:02x}:{val.hex()}")
    return origin, as_path, next_hop, med, lp, " ".join(communities), ",".join(other)


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("mrt")
    ap.add_argument("out")
    ap.add_argument("--peer", help="peer IP to extract (default: largest IPv4 table)")
    args = ap.parse_args()

    peers, counts = [], {}
    for mtype, sub, body in records(args.mrt):
        if mtype != MRT_TABLE_DUMP_V2:
            continue
        if sub == PEER_INDEX_TABLE:
            peers = parse_peer_index(body)
        elif sub == RIB_IPV4_UNICAST:
            for _p, idx, _a in rib_entries(body):
                counts[idx] = counts.get(idx, 0) + 1

    ranked = sorted(counts.items(), key=lambda kv: -kv[1])
    print("IPv4 prefixes per peer (top 10):", file=sys.stderr)
    for idx, n in ranked[:10]:
        print(f"  {peers[idx][0]:>39} AS{peers[idx][1]:<10} {n:>8}", file=sys.stderr)

    if args.peer:
        chosen = next(i for i, (ip, _) in enumerate(peers) if ip == args.peer)
    else:
        chosen = ranked[0][0]
    print(f"using peer {peers[chosen][0]} AS{peers[chosen][1]} "
          f"({counts.get(chosen, 0)} prefixes)", file=sys.stderr)

    written = skipped = 0
    with open(args.out, "w") as out:
        for mtype, sub, body in records(args.mrt):
            if mtype != MRT_TABLE_DUMP_V2 or sub != RIB_IPV4_UNICAST:
                continue
            for prefix, idx, attrs in rib_entries(body):
                if idx != chosen:
                    continue
                origin, path, nh, med, lp, comms, other = format_attrs(attrs)
                if nh is None or not path:
                    skipped += 1
                    continue
                out.write(f"{prefix}|{origin}|{path}|{nh}|{med}|{lp}|{comms}|{other}\n")
                written += 1
    print(f"wrote {written} routes to {args.out} (skipped {skipped} without "
          f"NEXT_HOP/AS_PATH)", file=sys.stderr)


if __name__ == "__main__":
    main()
