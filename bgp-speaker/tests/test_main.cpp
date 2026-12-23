// Unit tests. Deliberately dependency-free: a tiny CHECK macro instead of a
// test framework, so the project builds anywhere with just a compiler.
#include <cstdio>
#include <functional>
#include <string>
#include <vector>

#include "attr_pool.hpp"
#include "framer.hpp"
#include "message.hpp"
#include "rib.hpp"
#include "routes_file.hpp"

using namespace bgp;

static int g_failed = 0, g_checks = 0;
#define CHECK(cond)                                                                \
    do {                                                                           \
        ++g_checks;                                                                \
        if (!(cond)) {                                                             \
            ++g_failed;                                                            \
            std::printf("  FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);          \
        }                                                                          \
    } while (0)

static std::vector<std::pair<const char*, std::function<void()>>>& tests() {
    static std::vector<std::pair<const char*, std::function<void()>>> t;
    return t;
}
#define TEST(name)                                                       \
    static void name();                                                  \
    static bool name##_reg = (tests().emplace_back(#name, name), true);  \
    static void name()

static Prefix P(const char* s) { return *Prefix::parse(s); }

static PathAttrs sample_attrs() {
    PathAttrs a;
    a.origin = Origin::Igp;
    a.as_path = {{AsPathSegment::kSequence, {65001, 4200000000u, 3356}},
                 {AsPathSegment::kSet, {100, 200}}};
    a.next_hop = *parse_ip("192.0.2.1");
    a.med = 50;
    a.communities = {(65001u << 16) | 100};
    a.other.push_back({0xC0, 32, {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12}});  // LARGE_COMMUNITY
    return a;
}

// Body of an encoded message (skip the 19-byte header).
static std::vector<uint8_t> body(const std::vector<uint8_t>& msg) {
    return {msg.begin() + kHeaderLen, msg.end()};
}

// ------------------------------------------------------------------ prefixes

TEST(prefix_parse_masks_host_bits) {
    auto p = Prefix::parse("10.1.2.3/8");
    CHECK(p && p->addr == 0x0A000000 && p->len == 8);
    CHECK(!Prefix::parse("10.0.0.0/33"));
    CHECK(!Prefix::parse("10.0.0.0"));
    CHECK(Prefix::parse("0.0.0.0/0")->len == 0);
    CHECK(P("192.168.10.0/24").str() == "192.168.10.0/24");
}

// ------------------------------------------------------------------ OPEN

TEST(open_roundtrip_with_4byte_as) {
    OpenMsg o;
    o.my_as = 4200000001u;  // needs 4 bytes: the 2-byte field carries AS_TRANS
    o.hold_time = 9;
    o.bgp_id = *parse_ip("10.0.0.1");
    auto msg = encode_open(o);
    CHECK(msg.size() == 29 + 14);
    CHECK(msg[20] == (kAsTrans >> 8) && msg[21] == (kAsTrans & 0xFF));
    OpenMsg d;
    Error e;
    auto b = body(msg);
    CHECK(decode_open(b.data(), b.size(), d, e));
    CHECK(d.my_as == 4200000001u && d.hold_time == 9 && d.bgp_id == o.bgp_id);
    CHECK(d.cap_as4 && d.cap_ipv4_unicast);
}

TEST(open_rejects_bad_hold_time_and_version) {
    OpenMsg o;
    o.my_as = 65001;
    o.bgp_id = 1;
    o.hold_time = 2;
    auto b = body(encode_open(o));
    OpenMsg d;
    Error e;
    CHECK(!decode_open(b.data(), b.size(), d, e));
    CHECK(e.code == err::kOpen && e.subcode == err::kBadHoldTime);

    o.hold_time = 90;
    b = body(encode_open(o));
    b[0] = 3;  // version 3
    CHECK(!decode_open(b.data(), b.size(), d, e));
    CHECK(e.subcode == err::kBadVersion);
}

TEST(open_rejects_truncated_capability) {
    OpenMsg o;
    o.my_as = 65001;
    o.bgp_id = 1;
    auto b = body(encode_open(o));
    b[9] = static_cast<uint8_t>(b[9] + 5);  // claim more optional-parameter bytes than exist
    OpenMsg d;
    Error e;
    CHECK(!decode_open(b.data(), b.size(), d, e));
}

// ------------------------------------------------------------------ UPDATE

TEST(update_roundtrip) {
    UpdateMsg u;
    u.withdrawn = {P("10.9.0.0/16")};
    u.attrs = sample_attrs();
    u.has_attrs = true;
    u.nlri = {P("203.0.113.0/24"), P("198.51.100.0/22"), P("0.0.0.0/0"), P("8.8.8.8/32")};
    auto msg = encode_update(u, true);
    CHECK(!msg.empty());
    UpdateMsg d;
    Error e;
    auto b = body(msg);
    CHECK(decode_update(b.data(), b.size(), true, d, e));
    CHECK(d.withdrawn == u.withdrawn);
    CHECK(d.nlri == u.nlri);
    CHECK(d.attrs.as_path == u.attrs.as_path);
    CHECK(d.attrs.med == u.attrs.med && d.attrs.next_hop == u.attrs.next_hop);
    CHECK(d.attrs.communities == u.attrs.communities);
    CHECK(d.attrs.other.size() == 1 && d.attrs.other[0].value == u.attrs.other[0].value);
    CHECK(d.attrs.as_path_length() == 4);  // 3 in the sequence + 1 for the whole set
}

TEST(update_2byte_as_path) {
    UpdateMsg u;
    u.attrs = sample_attrs();
    u.attrs.other.clear();
    u.attrs.as_path = {{AsPathSegment::kSequence, {65001, 3356}}};
    u.nlri = {P("203.0.113.0/24")};
    auto b = body(encode_update(u, false));
    UpdateMsg d;
    Error e;
    CHECK(decode_update(b.data(), b.size(), false, d, e));
    CHECK(d.attrs.as_path == u.attrs.as_path);
}

TEST(end_of_rib) {
    auto b = body(encode_end_of_rib());
    CHECK(b.size() == 4);
    UpdateMsg d;
    Error e;
    CHECK(decode_update(b.data(), b.size(), true, d, e));
    CHECK(d.is_end_of_rib());
}

// Builds an UPDATE body by hand: no withdrawn routes, the given attribute bytes, NLRI.
static std::vector<uint8_t> raw_update(std::vector<uint8_t> attrs, std::vector<uint8_t> nlri) {
    std::vector<uint8_t> b = {0, 0, uint8_t(attrs.size() >> 8), uint8_t(attrs.size())};
    b.insert(b.end(), attrs.begin(), attrs.end());
    b.insert(b.end(), nlri.begin(), nlri.end());
    return b;
}
static const std::vector<uint8_t> kOrigin = {0x40, 1, 1, 0};
static const std::vector<uint8_t> kAsPath = {0x40, 2, 6, 2, 1, 0, 0, 0xFD, 0xE9};  // [65001]
static const std::vector<uint8_t> kNextHop = {0x40, 3, 4, 192, 0, 2, 1};
static std::vector<uint8_t> cat(std::initializer_list<std::vector<uint8_t>> parts) {
    std::vector<uint8_t> out;
    for (auto& p : parts) out.insert(out.end(), p.begin(), p.end());
    return out;
}
static Error decode_err(const std::vector<uint8_t>& b) {
    UpdateMsg d;
    Error e;
    bool ok = decode_update(b.data(), b.size(), true, d, e);
    if (ok) e = {0, 0, "ok"};
    return e;
}

TEST(update_valid_handmade) {
    auto e = decode_err(raw_update(cat({kOrigin, kAsPath, kNextHop}), {24, 203, 0, 113}));
    CHECK(e.code == 0);
}

TEST(update_malformed_inputs) {
    // Prefix length 33.
    CHECK(decode_err(raw_update(cat({kOrigin, kAsPath, kNextHop}), {33, 1, 2, 3, 4, 5})).subcode ==
          err::kInvalidNetwork);
    // /24 prefix with only 2 address bytes.
    CHECK(decode_err(raw_update(cat({kOrigin, kAsPath, kNextHop}), {24, 203, 0})).subcode ==
          err::kInvalidNetwork);
    // Missing NEXT_HOP while NLRI is present.
    CHECK(decode_err(raw_update(cat({kOrigin, kAsPath}), {24, 203, 0, 113})).subcode ==
          err::kMissingWellKnown);
    // ORIGIN appears twice.
    CHECK(decode_err(raw_update(cat({kOrigin, kOrigin, kAsPath, kNextHop}), {})).subcode ==
          err::kMalformedAttrList);
    // ORIGIN value 3.
    CHECK(decode_err(raw_update(cat({{0x40, 1, 1, 3}, kAsPath, kNextHop}), {})).subcode ==
          err::kInvalidOrigin);
    // ORIGIN with length 2.
    CHECK(decode_err(raw_update(cat({{0x40, 1, 2, 0, 0}, kAsPath, kNextHop}), {})).subcode ==
          err::kAttrLength);
    // Attribute length runs past the end of the attribute list.
    CHECK(decode_err(raw_update({0x40, 1, 50, 0}, {})).subcode == err::kAttrLength);
    // Extended-length flag with only one length byte available.
    CHECK(decode_err(raw_update({0x50, 1, 0}, {})).subcode == err::kAttrLength);
    // AS_PATH segment claims 3 ASNs but carries 1.
    CHECK(decode_err(raw_update(cat({kOrigin, {0x40, 2, 6, 2, 3, 0, 0, 0xFD, 0xE9}, kNextHop}),
                                {})).subcode == err::kMalformedAsPath);
    // AS_PATH segment type 7 (does not exist).
    CHECK(decode_err(raw_update(cat({kOrigin, {0x40, 2, 6, 7, 1, 0, 0, 0xFD, 0xE9}, kNextHop}),
                                {})).subcode == err::kMalformedAsPath);
    // NEXT_HOP 0.0.0.0 and multicast.
    CHECK(decode_err(raw_update(cat({kOrigin, kAsPath, {0x40, 3, 4, 0, 0, 0, 0}}), {})).subcode ==
          err::kInvalidNextHop);
    CHECK(decode_err(raw_update(cat({kOrigin, kAsPath, {0x40, 3, 4, 224, 0, 0, 5}}), {})).subcode ==
          err::kInvalidNextHop);
    // ORIGIN marked optional (wrong flags for a well-known attribute).
    CHECK(decode_err(raw_update(cat({{0xC0, 1, 1, 0}, kAsPath, kNextHop}), {})).subcode ==
          err::kAttrFlags);
    // Unknown well-known attribute type 99.
    CHECK(decode_err(raw_update({0x40, 99, 0}, {})).subcode == err::kUnrecognizedWellKnown);
    // COMMUNITIES with 3 bytes.
    CHECK(decode_err(raw_update({0xC0, 8, 3, 1, 2, 3}, {})).subcode == err::kOptionalAttr);
    // Withdrawn-routes length larger than the message.
    std::vector<uint8_t> b = {0x10, 0x00, 0, 0};
    CHECK(decode_err(b).subcode == err::kMalformedAttrList);
}

TEST(update_unknown_optional_attrs) {
    // Unknown optional transitive attribute: kept and marked Partial.
    // Unknown optional non-transitive attribute: silently dropped.
    auto b = raw_update(cat({kOrigin, kAsPath, kNextHop, {0xC0, 200, 2, 0xAB, 0xCD},
                             {0x80, 201, 1, 0x01}}),
                        {24, 203, 0, 113});
    UpdateMsg d;
    Error e;
    CHECK(decode_update(b.data(), b.size(), true, d, e));
    CHECK(d.attrs.other.size() == 1);
    CHECK(d.attrs.other[0].type == 200 && (d.attrs.other[0].flags & attr::kPartial));
}

TEST(announcements_split_at_4096_bytes) {
    std::vector<Prefix> many;
    for (uint32_t i = 0; i < 5000; ++i) many.push_back({0x0A000000u | (i << 8), 24});
    auto msgs = encode_announcements(sample_attrs(), many, true);
    CHECK(msgs.size() > 1);
    size_t total = 0;
    for (auto& m : msgs) {
        CHECK(m.size() <= kMaxMessageLen);
        UpdateMsg d;
        Error e;
        auto b = body(m);
        CHECK(decode_update(b.data(), b.size(), true, d, e));
        total += d.nlri.size();
    }
    CHECK(total == many.size());
}

// ------------------------------------------------------------------ framer

TEST(framer_reassembles_split_reads) {
    // Three messages, fed one byte at a time - the worst case for TCP framing.
    std::vector<uint8_t> stream;
    for (auto& m : {encode_keepalive(), encode_end_of_rib(), encode_keepalive()})
        stream.insert(stream.end(), m.begin(), m.end());
    Framer fr;
    std::vector<MsgType> got;
    for (uint8_t byte : stream) {
        fr.feed(&byte, 1);
        Frame f;
        Error e;
        while (fr.next(f, e) == Framer::Status::Ok) got.push_back(f.type);
    }
    CHECK(got.size() == 3);
    CHECK(got[1] == MsgType::Update);
    CHECK(fr.buffered() == 0);
}

TEST(framer_many_messages_in_one_read) {
    std::vector<uint8_t> stream;
    for (int i = 0; i < 100; ++i) {
        auto m = encode_keepalive();
        stream.insert(stream.end(), m.begin(), m.end());
    }
    stream.resize(stream.size() - 5);  // last one incomplete
    Framer fr;
    fr.feed(stream.data(), stream.size());
    Frame f;
    Error e;
    int n = 0;
    while (fr.next(f, e) == Framer::Status::Ok) ++n;
    CHECK(n == 99);
    CHECK(!fr.has_complete_message());
}

TEST(framer_errors) {
    Framer fr;
    auto m = encode_keepalive();
    m[3] = 0;  // broken marker
    fr.feed(m.data(), m.size());
    Frame f;
    Error e;
    CHECK(fr.next(f, e) == Framer::Status::Error && e.subcode == err::kNotSynced);

    Framer fr2;
    m = encode_keepalive();
    m[17] = 20;  // KEEPALIVE must be exactly 19 bytes
    fr2.feed(m.data(), m.size());
    CHECK(fr2.next(f, e) == Framer::Status::Error && e.subcode == err::kBadLength);

    Framer fr3;
    m = encode_keepalive();
    m[18] = 9;  // type 9 doesn't exist
    fr3.feed(m.data(), m.size());
    CHECK(fr3.next(f, e) == Framer::Status::Error && e.subcode == err::kBadType);
}

// ------------------------------------------------------------------ best path

static PeerInfo peer(uint32_t asn, uint32_t rid, bool ebgp = true) {
    PeerInfo p;
    p.asn = asn;
    p.router_id = rid;
    p.addr = rid;
    p.ebgp = ebgp;
    return p;
}
static PathAttrs path(std::vector<uint32_t> asns) {
    PathAttrs a;
    a.as_path = {{AsPathSegment::kSequence, std::move(asns)}};
    a.next_hop = 1;
    return a;
}

TEST(best_path_rules) {
    auto p1 = peer(100, 1), p2 = peer(200, 2);
    // Shorter AS_PATH wins (this is the Packet Tracer R2 decision: 300 over 200 300).
    CHECK(better_path(path({300}), p1, path({200, 300}), p2));
    // ...unless LOCAL_PREF says otherwise.
    auto lp = path({200, 300});
    lp.local_pref = 200;
    CHECK(better_path(lp, p2, path({300}), p1));
    // Lower ORIGIN wins at equal length.
    auto inc = path({300});
    inc.origin = Origin::Incomplete;
    CHECK(better_path(path({300}), p2, inc, p1));
    // MED compared only within the same neighbor AS.
    auto m10 = path({300, 1}), m20 = path({300, 2});
    m10.med = 10;
    m20.med = 20;
    CHECK(better_path(m10, p2, m20, p1));
    auto other_as = path({400, 2});
    other_as.med = 5;
    // Different neighbor AS: MED is skipped, falls to router ID (p1 = 1 wins).
    CHECK(better_path(m10, p1, other_as, p2));
    // eBGP over iBGP.
    CHECK(better_path(path({300}), peer(300, 9, true), path({300}), peer(100, 1, false)));
    // Lowest router ID as tie-breaker.
    CHECK(better_path(path({300}), p1, path({300}), p2));
}

TEST(rib_update_withdraw_and_callbacks) {
    Rib rib(true);
    uint32_t a = rib.add_peer(peer(200, 2));
    uint32_t b = rib.add_peer(peer(300, 3));
    int changes = 0;
    const Path* last = nullptr;
    rib.on_best_changed([&](const Prefix&, const Path* best) {
        ++changes;
        last = best;
    });
    auto pfx = P("192.168.30.0/24");
    rib.update(a, pfx, rib.pool().intern(path({200, 300})));
    CHECK(changes == 1 && rib.best(pfx)->peer_id == a);
    rib.update(b, pfx, rib.pool().intern(path({300})));  // shorter: becomes best
    CHECK(changes == 2 && rib.best(pfx)->peer_id == b);
    rib.update(a, pfx, rib.pool().intern(path({200, 300})));  // duplicate: no change
    CHECK(changes == 2);
    rib.withdraw(b, pfx);  // best withdrawn: fall back (the link-failure case)
    CHECK(changes == 3 && rib.best(pfx)->peer_id == a);
    CHECK(rib.drop_peer(a) == 1);
    CHECK(changes == 4 && last == nullptr && rib.prefix_count() == 0);
}

// ------------------------------------------------------------------ interning

TEST(interning_shares_and_frees) {
    AttrPool pool(true);
    {
        AttrRef x = pool.intern(sample_attrs());
        AttrRef y = pool.intern(sample_attrs());
        CHECK(x.same(y));
        CHECK(pool.live_sets() == 1);
        auto other = sample_attrs();
        other.med = 51;
        AttrRef z = pool.intern(other);
        CHECK(!z.same(x) && pool.live_sets() == 2);
    }
    CHECK(pool.live_sets() == 0);  // all refs gone -> sets freed

    AttrPool naive(false);
    AttrRef x = naive.intern(sample_attrs());
    AttrRef y = naive.intern(sample_attrs());
    CHECK(!x.same(y) && naive.live_sets() == 2);
}

TEST(routes_file_line) {
    Prefix p;
    PathAttrs a;
    CHECK(parse_route_line(
        "1.0.0.0/24|0|6939 13335 {64512,64513}|198.32.124.1|10|-|13335:10 65535:666|c0:20:"
        "000034170000000100000002",
        p, a));
    CHECK(p == P("1.0.0.0/24"));
    CHECK(a.as_path.size() == 2 && a.as_path[1].type == AsPathSegment::kSet);
    CHECK(a.as_path_length() == 3);
    CHECK(a.med == 10u && !a.local_pref);
    CHECK(a.communities.size() == 2 && a.communities[1] == 0xFFFF029Au);
    CHECK(a.other.size() == 1 && a.other[0].type == 0x20 && a.other[0].value.size() == 12);
    CHECK(!parse_route_line("garbage", p, a));
    CHECK(!parse_route_line("1.0.0.0/24|9|1|1.1.1.1|-|-||", p, a));
}

int main() {
    for (auto& [name, fn] : tests()) {
        int before = g_failed;
        fn();
        std::printf("%s %s\n", g_failed == before ? "PASS" : "FAIL", name);
    }
    std::printf("\n%d checks, %d failed\n", g_checks, g_failed);
    return g_failed ? 1 : 0;
}
