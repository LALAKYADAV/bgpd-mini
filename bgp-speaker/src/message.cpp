#include "message.hpp"

#include <arpa/inet.h>

#include <algorithm>
#include <cstdio>

#include "bytes.hpp"

namespace bgp {

// ---------------------------------------------------------------- helpers

std::string ip_str(uint32_t a) {
    char buf[16];
    std::snprintf(buf, sizeof buf, "%u.%u.%u.%u", a >> 24, (a >> 16) & 255, (a >> 8) & 255,
                  a & 255);
    return buf;
}

std::optional<uint32_t> parse_ip(const std::string& s) {
    in_addr a{};
    if (inet_pton(AF_INET, s.c_str(), &a) != 1) return std::nullopt;
    return ntohl(a.s_addr);
}

static uint32_t mask_for(uint8_t len) { return len == 0 ? 0 : ~uint32_t(0) << (32 - len); }

std::string Prefix::str() const { return ip_str(addr) + "/" + std::to_string(len); }

std::optional<Prefix> Prefix::parse(const std::string& s) {
    auto slash = s.find('/');
    if (slash == std::string::npos) return std::nullopt;
    auto ip = parse_ip(s.substr(0, slash));
    if (!ip) return std::nullopt;
    int len = -1;
    try {
        len = std::stoi(s.substr(slash + 1));
    } catch (...) {
        return std::nullopt;
    }
    if (len < 0 || len > 32) return std::nullopt;
    return Prefix{*ip & mask_for(uint8_t(len)), uint8_t(len)};
}

static void write_header(Writer& w, MsgType type) {
    for (int i = 0; i < 16; ++i) w.u8(0xFF);
    w.u16(0);  // length, patched by finish()
    w.u8(static_cast<uint8_t>(type));
}

static void finish(std::vector<uint8_t>& msg) {
    Writer(msg).patch_u16(16, static_cast<uint16_t>(msg.size()));
}

// Prefix on the wire: 1 length byte, then only as many address bytes as the
// length needs (a /24 takes 3 bytes, a /8 takes 1).
static bool read_prefix(Reader& r, Prefix& p) {
    uint8_t len = r.u8();
    if (!r.ok() || len > 32) return false;
    uint8_t bytes[4] = {0, 0, 0, 0};
    if (!r.bytes(bytes, (len + 7) / 8)) return false;
    uint32_t addr = (uint32_t(bytes[0]) << 24) | (uint32_t(bytes[1]) << 16) |
                    (uint32_t(bytes[2]) << 8) | uint32_t(bytes[3]);
    p.addr = addr & mask_for(len);
    p.len = len;
    return true;
}

static void write_prefix(Writer& w, const Prefix& p) {
    w.u8(p.len);
    for (int i = 0; i < (p.len + 7) / 8; ++i) w.u8(uint8_t(p.addr >> (24 - 8 * i)));
}

static size_t prefix_wire_len(const Prefix& p) { return 1 + (p.len + 7) / 8; }

static bool read_prefixes(Reader r, std::vector<Prefix>& out) {
    while (!r.empty()) {
        Prefix p;
        if (!read_prefix(r, p)) return false;
        out.push_back(p);
    }
    return true;
}

// ---------------------------------------------------------------- PathAttrs

bool PathAttrs::operator==(const PathAttrs& o) const {
    return origin == o.origin && next_hop == o.next_hop && med == o.med &&
           local_pref == o.local_pref && atomic_aggregate == o.atomic_aggregate &&
           as_path == o.as_path && communities == o.communities && other == o.other;
}

static inline void mix(size_t& h, uint64_t v) {
    // splitmix64-style mixing: cheap and spreads bits well for hash tables.
    v += 0x9e3779b97f4a7c15ULL + h;
    v = (v ^ (v >> 30)) * 0xbf58476d1ce4e5b9ULL;
    v = (v ^ (v >> 27)) * 0x94d049bb133111ebULL;
    h = v ^ (v >> 31);
}

size_t PathAttrs::hash() const {
    size_t h = 0;
    mix(h, uint64_t(origin));
    mix(h, next_hop);
    mix(h, med ? (uint64_t(1) << 32) | *med : 0);
    mix(h, local_pref ? (uint64_t(1) << 32) | *local_pref : 0);
    mix(h, atomic_aggregate);
    for (const auto& seg : as_path) {
        mix(h, 0x100 | seg.type);
        for (uint32_t a : seg.asns) mix(h, a);
    }
    for (uint32_t c : communities) mix(h, c);
    for (const auto& ra : other) {
        mix(h, (uint64_t(ra.flags) << 8) | ra.type);
        for (uint8_t b : ra.value) mix(h, b);
    }
    return h;
}

size_t PathAttrs::as_path_length() const {
    size_t n = 0;
    for (const auto& seg : as_path) n += seg.type == AsPathSegment::kSet ? 1 : seg.asns.size();
    return n;
}

uint32_t PathAttrs::first_as() const {
    for (const auto& seg : as_path)
        if (seg.type == AsPathSegment::kSequence && !seg.asns.empty()) return seg.asns.front();
    return 0;
}

bool PathAttrs::contains_as(uint32_t asn) const {
    for (const auto& seg : as_path)
        if (std::find(seg.asns.begin(), seg.asns.end(), asn) != seg.asns.end()) return true;
    return false;
}

std::string PathAttrs::as_path_str() const {
    std::string s;
    for (const auto& seg : as_path) {
        if (!s.empty()) s += ' ';
        if (seg.type == AsPathSegment::kSet) s += '{';
        for (size_t i = 0; i < seg.asns.size(); ++i) {
            if (i) s += seg.type == AsPathSegment::kSet ? "," : " ";
            s += std::to_string(seg.asns[i]);
        }
        if (seg.type == AsPathSegment::kSet) s += '}';
    }
    return s;
}

// ---------------------------------------------------------------- OPEN

bool decode_open(const uint8_t* body, size_t len, OpenMsg& out, Error& e) {
    Reader r(body, len);
    out.version = r.u8();
    uint16_t as2 = r.u16();
    out.hold_time = r.u16();
    out.bgp_id = r.u32();
    uint8_t opt_len = r.u8();
    if (!r.ok()) {
        e = {err::kHeader, err::kBadLength, "OPEN too short"};
        return false;
    }
    if (out.version != 4) {
        e = {err::kOpen, err::kBadVersion, "unsupported BGP version " +
                                               std::to_string(out.version)};
        return false;
    }
    // Hold time must be 0 (no keepalives) or >= 3 seconds.
    if (out.hold_time == 1 || out.hold_time == 2) {
        e = {err::kOpen, err::kBadHoldTime, "hold time 1 or 2"};
        return false;
    }
    if (out.bgp_id == 0) {
        e = {err::kOpen, err::kBadBgpId, "BGP identifier is 0"};
        return false;
    }
    if (opt_len != r.remaining()) {
        e = {err::kOpen, 0, "optional parameter length mismatch"};
        return false;
    }
    out.my_as = as2;
    while (!r.empty()) {
        uint8_t ptype = r.u8();
        uint8_t plen = r.u8();
        Reader pr = r.sub(plen);
        if (!r.ok()) {
            e = {err::kOpen, 0, "truncated optional parameter"};
            return false;
        }
        if (ptype != 2) {  // 2 = Capabilities (RFC 5492); nothing else is in use
            e = {err::kOpen, err::kUnsupportedParam, "unsupported optional parameter"};
            return false;
        }
        while (!pr.empty()) {
            uint8_t code = pr.u8();
            uint8_t clen = pr.u8();
            Reader cr = pr.sub(clen);
            if (!pr.ok()) {
                e = {err::kOpen, 0, "truncated capability"};
                return false;
            }
            if (code == 65 && clen == 4) {  // 4-octet AS number
                out.cap_as4 = true;
                out.my_as = cr.u32();
            } else if (code == 1 && clen == 4) {  // Multiprotocol
                uint16_t afi = cr.u16();
                cr.u8();
                uint8_t safi = cr.u8();
                if (afi == 1 && safi == 1) out.cap_ipv4_unicast = true;
            }
            // Unknown capabilities are ignored, as RFC 5492 requires.
        }
    }
    return true;
}

std::vector<uint8_t> encode_open(const OpenMsg& m) {
    std::vector<uint8_t> msg;
    Writer w(msg);
    write_header(w, MsgType::Open);
    w.u8(m.version);
    w.u16(m.my_as > 0xFFFF ? kAsTrans : static_cast<uint16_t>(m.my_as));
    w.u16(m.hold_time);
    w.u32(m.bgp_id);
    // One Capabilities parameter holding: MP IPv4 unicast + 4-octet AS.
    w.u8(2 + 6 + 6);  // optional parameters length
    w.u8(2);          // param type: capabilities
    w.u8(6 + 6);      // param length
    w.u8(1); w.u8(4); w.u16(1); w.u8(0); w.u8(1);  // MP: AFI 1 (IPv4), SAFI 1 (unicast)
    w.u8(65); w.u8(4); w.u32(m.my_as);             // 4-octet AS
    finish(msg);
    return msg;
}

// ---------------------------------------------------------------- KEEPALIVE / NOTIFICATION

std::vector<uint8_t> encode_keepalive() {
    std::vector<uint8_t> msg;
    Writer w(msg);
    write_header(w, MsgType::Keepalive);
    finish(msg);
    return msg;
}

bool decode_notification(const uint8_t* body, size_t len, NotificationMsg& out, Error& e) {
    Reader r(body, len);
    out.code = r.u8();
    out.subcode = r.u8();
    if (!r.ok()) {
        e = {err::kHeader, err::kBadLength, "NOTIFICATION too short"};
        return false;
    }
    out.data.assign(r.pos(), r.pos() + r.remaining());
    return true;
}

std::vector<uint8_t> encode_notification(const NotificationMsg& m) {
    std::vector<uint8_t> msg;
    Writer w(msg);
    write_header(w, MsgType::Notification);
    w.u8(m.code);
    w.u8(m.subcode);
    w.bytes(m.data.data(), m.data.size());
    finish(msg);
    return msg;
}

// ---------------------------------------------------------------- UPDATE decode

// Expected (optional, transitive) bits for the attributes we understand.
static bool flags_ok(uint8_t type, uint8_t flags) {
    uint8_t ot = flags & (attr::kOptional | attr::kTransitive);
    switch (type) {
        case attr::kOrigin:
        case attr::kAsPath:
        case attr::kNextHop:
        case attr::kLocalPref:
        case attr::kAtomicAggregate:
            return ot == attr::kTransitive;  // well-known: optional=0, transitive=1
        case attr::kMed:
            return ot == attr::kOptional;  // optional non-transitive
        case attr::kAggregator:
        case attr::kCommunities:
            return ot == (attr::kOptional | attr::kTransitive);
        default:
            return true;
    }
}

static bool decode_as_path(Reader r, bool as4, std::vector<AsPathSegment>& out) {
    while (!r.empty()) {
        AsPathSegment seg;
        seg.type = r.u8();
        uint8_t count = r.u8();
        if (!r.ok() || count == 0) return false;
        if (seg.type != AsPathSegment::kSet && seg.type != AsPathSegment::kSequence)
            return false;  // confederation segments are not supported
        seg.asns.reserve(count);
        for (int i = 0; i < count; ++i) seg.asns.push_back(as4 ? r.u32() : r.u16());
        if (!r.ok()) return false;
        out.push_back(std::move(seg));
    }
    return true;
}

bool decode_update(const uint8_t* body, size_t len, bool as4, UpdateMsg& out, Error& e) {
    Reader r(body, len);
    uint16_t wlen = r.u16();
    Reader wr = r.sub(wlen);
    uint16_t alen = r.u16();
    Reader ar = r.sub(alen);
    if (!r.ok()) {
        e = {err::kUpdate, err::kMalformedAttrList, "withdrawn/attribute length exceeds message"};
        return false;
    }
    if (!read_prefixes(wr, out.withdrawn)) {
        e = {err::kUpdate, err::kInvalidNetwork, "bad withdrawn prefix"};
        return false;
    }
    out.has_attrs = alen > 0;

    bool seen[256] = {};
    PathAttrs& a = out.attrs;
    while (!ar.empty()) {
        uint8_t flags = ar.u8();
        uint8_t type = ar.u8();
        uint16_t vlen = (flags & attr::kExtLen) ? ar.u16() : ar.u8();
        Reader v = ar.sub(vlen);
        if (!ar.ok()) {
            e = {err::kUpdate, err::kAttrLength, "attribute overruns attribute list"};
            return false;
        }
        if (seen[type]) {
            e = {err::kUpdate, err::kMalformedAttrList,
                 "attribute " + std::to_string(type) + " appears twice"};
            return false;
        }
        seen[type] = true;
        if (!flags_ok(type, flags)) {
            e = {err::kUpdate, err::kAttrFlags, "bad flags for attribute " + std::to_string(type)};
            return false;
        }

        auto bad_len = [&](size_t want) {
            if (vlen == want) return false;
            e = {err::kUpdate, err::kAttrLength,
                 "attribute " + std::to_string(type) + " has length " + std::to_string(vlen)};
            return true;
        };

        switch (type) {
            case attr::kOrigin: {
                if (bad_len(1)) return false;
                uint8_t o = v.u8();
                if (o > 2) {
                    e = {err::kUpdate, err::kInvalidOrigin, "ORIGIN value " + std::to_string(o)};
                    return false;
                }
                a.origin = static_cast<Origin>(o);
                break;
            }
            case attr::kAsPath:
                if (!decode_as_path(v, as4, a.as_path)) {
                    e = {err::kUpdate, err::kMalformedAsPath, "malformed AS_PATH"};
                    return false;
                }
                break;
            case attr::kNextHop: {
                if (bad_len(4)) return false;
                uint32_t nh = v.u32();
                // 0.0.0.0, multicast/class E, and broadcast are never valid next hops.
                if (nh == 0 || nh >= 0xE0000000u) {
                    e = {err::kUpdate, err::kInvalidNextHop, "invalid NEXT_HOP " + ip_str(nh)};
                    return false;
                }
                a.next_hop = nh;
                break;
            }
            case attr::kMed:
                if (bad_len(4)) return false;
                a.med = v.u32();
                break;
            case attr::kLocalPref:
                if (bad_len(4)) return false;
                a.local_pref = v.u32();
                break;
            case attr::kAtomicAggregate:
                if (bad_len(0)) return false;
                a.atomic_aggregate = true;
                break;
            case attr::kCommunities:
                if (vlen % 4 != 0) {
                    e = {err::kUpdate, err::kOptionalAttr, "COMMUNITIES length not a multiple of 4"};
                    return false;
                }
                a.communities.reserve(vlen / 4);
                while (!v.empty()) a.communities.push_back(v.u32());
                break;
            case attr::kAggregator:
                if (bad_len(as4 ? 8 : 6)) return false;
                [[fallthrough]];
            default:
                if (!(flags & attr::kOptional)) {
                    e = {err::kUpdate, err::kUnrecognizedWellKnown,
                         "unrecognized well-known attribute " + std::to_string(type)};
                    return false;
                }
                // Optional non-transitive attributes we don't know are dropped;
                // optional transitive ones are kept and marked Partial.
                if (flags & attr::kTransitive) {
                    RawAttr ra;
                    ra.flags = uint8_t((flags & ~attr::kExtLen) |
                                       (type == attr::kAggregator ? 0 : attr::kPartial));
                    ra.type = type;
                    ra.value.assign(v.pos(), v.pos() + vlen);
                    a.other.push_back(std::move(ra));
                }
                break;
        }
    }
    std::sort(a.other.begin(), a.other.end(),
              [](const RawAttr& x, const RawAttr& y) { return x.type < y.type; });

    if (!read_prefixes(r.sub(r.remaining()), out.nlri)) {
        e = {err::kUpdate, err::kInvalidNetwork, "bad NLRI prefix"};
        return false;
    }
    if (!out.nlri.empty()) {
        for (uint8_t t : {attr::kOrigin, attr::kAsPath, attr::kNextHop}) {
            if (!seen[t]) {
                e = {err::kUpdate, err::kMissingWellKnown,
                     "missing well-known attribute " + std::to_string(t)};
                return false;
            }
        }
    }
    return true;
}

// ---------------------------------------------------------------- UPDATE encode

static void write_attr(Writer& w, uint8_t flags, uint8_t type, const std::vector<uint8_t>& v) {
    if (v.size() > 255) flags |= attr::kExtLen;
    else flags &= ~attr::kExtLen;
    w.u8(flags);
    w.u8(type);
    if (flags & attr::kExtLen) w.u16(static_cast<uint16_t>(v.size()));
    else w.u8(static_cast<uint8_t>(v.size()));
    w.bytes(v.data(), v.size());
}

static std::vector<uint8_t> encode_attrs(const PathAttrs& a, bool as4) {
    std::vector<uint8_t> out, v;
    Writer w(out);
    Writer vw(v);
    auto emit_raw_below = [&](int limit, size_t& i) {
        for (; i < a.other.size() && a.other[i].type < limit; ++i)
            write_attr(w, a.other[i].flags, a.other[i].type, a.other[i].value);
    };
    size_t oi = 0;

    v = {static_cast<uint8_t>(a.origin)};
    write_attr(w, attr::kTransitive, attr::kOrigin, v);

    v.clear();
    for (const auto& seg : a.as_path) {
        // A segment holds at most 255 ASNs; split longer ones.
        for (size_t start = 0; start < seg.asns.size(); start += 255) {
            size_t n = std::min<size_t>(255, seg.asns.size() - start);
            vw.u8(seg.type);
            vw.u8(static_cast<uint8_t>(n));
            for (size_t i = 0; i < n; ++i) {
                if (as4) vw.u32(seg.asns[start + i]);
                else vw.u16(seg.asns[start + i] > 0xFFFF ? kAsTrans
                                                         : uint16_t(seg.asns[start + i]));
            }
        }
    }
    write_attr(w, attr::kTransitive, attr::kAsPath, v);

    v.clear();
    vw.u32(a.next_hop);
    write_attr(w, attr::kTransitive, attr::kNextHop, v);

    if (a.med) {
        v.clear();
        vw.u32(*a.med);
        write_attr(w, attr::kOptional, attr::kMed, v);
    }
    if (a.local_pref) {
        v.clear();
        vw.u32(*a.local_pref);
        write_attr(w, attr::kTransitive, attr::kLocalPref, v);
    }
    if (a.atomic_aggregate) write_attr(w, attr::kTransitive, attr::kAtomicAggregate, {});
    emit_raw_below(attr::kCommunities, oi);  // e.g. AGGREGATOR (7)
    if (!a.communities.empty()) {
        v.clear();
        for (uint32_t c : a.communities) vw.u32(c);
        write_attr(w, attr::kOptional | attr::kTransitive, attr::kCommunities, v);
    }
    emit_raw_below(256, oi);
    return out;
}

std::vector<uint8_t> encode_update(const UpdateMsg& m, bool as4) {
    std::vector<uint8_t> msg;
    Writer w(msg);
    write_header(w, MsgType::Update);
    size_t wpos = w.size();
    w.u16(0);
    for (const auto& p : m.withdrawn) write_prefix(w, p);
    w.patch_u16(wpos, static_cast<uint16_t>(w.size() - wpos - 2));
    std::vector<uint8_t> attrs;
    if (m.has_attrs || !m.nlri.empty()) attrs = encode_attrs(m.attrs, as4);
    w.u16(static_cast<uint16_t>(attrs.size()));
    w.bytes(attrs.data(), attrs.size());
    for (const auto& p : m.nlri) write_prefix(w, p);
    if (msg.size() > kMaxMessageLen) return {};
    finish(msg);
    return msg;
}

std::vector<std::vector<uint8_t>> encode_announcements(const PathAttrs& attrs,
                                                       const std::vector<Prefix>& prefixes,
                                                       bool as4) {
    std::vector<std::vector<uint8_t>> out;
    const std::vector<uint8_t> ab = encode_attrs(attrs, as4);
    const size_t fixed = kHeaderLen + 2 + 2 + ab.size();
    if (fixed + 5 > kMaxMessageLen) return out;  // attributes alone don't fit
    size_t i = 0;
    while (i < prefixes.size()) {
        std::vector<uint8_t> msg;
        msg.reserve(kMaxMessageLen);
        Writer w(msg);
        write_header(w, MsgType::Update);
        w.u16(0);  // no withdrawn routes
        w.u16(static_cast<uint16_t>(ab.size()));
        w.bytes(ab.data(), ab.size());
        while (i < prefixes.size() && msg.size() + prefix_wire_len(prefixes[i]) <= kMaxMessageLen)
            write_prefix(w, prefixes[i++]);
        finish(msg);
        out.push_back(std::move(msg));
    }
    return out;
}

std::vector<uint8_t> encode_end_of_rib() { return encode_update(UpdateMsg{}, true); }

const char* notification_str(uint8_t code, uint8_t sub) {
    switch (code) {
        case err::kHeader:
            return sub == 1 ? "Header: connection not synchronized"
                 : sub == 2 ? "Header: bad message length"
                 : sub == 3 ? "Header: bad message type" : "Header error";
        case err::kOpen:
            return sub == 1 ? "OPEN: unsupported version"
                 : sub == 2 ? "OPEN: bad peer AS"
                 : sub == 3 ? "OPEN: bad BGP identifier"
                 : sub == 4 ? "OPEN: unsupported optional parameter"
                 : sub == 6 ? "OPEN: unacceptable hold time"
                 : sub == 7 ? "OPEN: unsupported capability" : "OPEN error";
        case err::kUpdate: return "UPDATE message error";
        case err::kHoldTimer: return "Hold timer expired";
        case err::kFsm: return "Finite state machine error";
        case err::kCease: return "Cease";
        default: return "Unknown error";
    }
}

}  // namespace bgp
