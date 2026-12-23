// BGP-4 message types and their wire encoding (RFC 4271, RFC 6793 for 4-byte ASNs).
#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace bgp {

constexpr size_t kHeaderLen = 19;      // 16-byte marker + 2-byte length + 1-byte type
constexpr size_t kMaxMessageLen = 4096;
constexpr uint16_t kAsTrans = 23456;   // RFC 6793: placeholder 2-byte AS for 4-byte ASNs

enum class MsgType : uint8_t { Open = 1, Update = 2, Notification = 3, Keepalive = 4 };

// NOTIFICATION error codes (RFC 4271 section 4.5).
namespace err {
constexpr uint8_t kHeader = 1, kOpen = 2, kUpdate = 3, kHoldTimer = 4, kFsm = 5, kCease = 6;
// Header subcodes
constexpr uint8_t kNotSynced = 1, kBadLength = 2, kBadType = 3;
// OPEN subcodes
constexpr uint8_t kBadVersion = 1, kBadPeerAs = 2, kBadBgpId = 3, kUnsupportedParam = 4,
                  kBadHoldTime = 6, kUnsupportedCapability = 7;
// UPDATE subcodes
constexpr uint8_t kMalformedAttrList = 1, kUnrecognizedWellKnown = 2, kMissingWellKnown = 3,
                  kAttrFlags = 4, kAttrLength = 5, kInvalidOrigin = 6, kInvalidNextHop = 8,
                  kOptionalAttr = 9, kInvalidNetwork = 10, kMalformedAsPath = 11;
}  // namespace err

// Why a decode failed, expressed as the NOTIFICATION we should send back.
struct Error {
    uint8_t code = 0;
    uint8_t subcode = 0;
    std::string what;
};

// An IPv4 prefix. addr is in host byte order with the host bits zeroed.
struct Prefix {
    uint32_t addr = 0;
    uint8_t len = 0;

    bool operator==(const Prefix& o) const { return addr == o.addr && len == o.len; }
    // Packs into one integer, used as the RIB hash key.
    uint64_t key() const { return (uint64_t(addr) << 8) | len; }
    std::string str() const;
    static std::optional<Prefix> parse(const std::string& s);  // "10.0.0.0/8"
};

std::string ip_str(uint32_t host_order_addr);
std::optional<uint32_t> parse_ip(const std::string& s);

// --- Path attributes -------------------------------------------------------

namespace attr {
constexpr uint8_t kOrigin = 1, kAsPath = 2, kNextHop = 3, kMed = 4, kLocalPref = 5,
                  kAtomicAggregate = 6, kAggregator = 7, kCommunities = 8;
// Flag bits in the attribute flags octet
constexpr uint8_t kOptional = 0x80, kTransitive = 0x40, kPartial = 0x20, kExtLen = 0x10;
}  // namespace attr

enum class Origin : uint8_t { Igp = 0, Egp = 1, Incomplete = 2 };

struct AsPathSegment {
    static constexpr uint8_t kSet = 1, kSequence = 2;
    uint8_t type = kSequence;
    std::vector<uint32_t> asns;
    bool operator==(const AsPathSegment& o) const { return type == o.type && asns == o.asns; }
};

// An attribute we do not interpret (e.g. LARGE_COMMUNITY, AGGREGATOR). Optional
// transitive attributes must be passed on unchanged, so we keep the raw bytes.
struct RawAttr {
    uint8_t flags = 0;
    uint8_t type = 0;
    std::vector<uint8_t> value;
    bool operator==(const RawAttr& o) const {
        return flags == o.flags && type == o.type && value == o.value;
    }
};

struct PathAttrs {
    Origin origin = Origin::Igp;
    std::vector<AsPathSegment> as_path;
    uint32_t next_hop = 0;  // host byte order
    std::optional<uint32_t> med;
    std::optional<uint32_t> local_pref;
    bool atomic_aggregate = false;
    std::vector<uint32_t> communities;
    std::vector<RawAttr> other;  // sorted by type, so equal sets compare equal

    bool operator==(const PathAttrs& o) const;
    size_t hash() const;
    // AS_PATH length for best-path selection: each AS in a SEQUENCE counts 1,
    // a whole AS_SET counts 1 (RFC 4271 9.1.2.2).
    size_t as_path_length() const;
    // First AS in the path = the neighbor AS that sent it (0 if path is empty).
    uint32_t first_as() const;
    bool contains_as(uint32_t asn) const;
    std::string as_path_str() const;
};

// --- Messages --------------------------------------------------------------

struct OpenMsg {
    uint8_t version = 4;
    uint32_t my_as = 0;       // the real (possibly 4-byte) AS
    uint16_t hold_time = 90;
    uint32_t bgp_id = 0;      // host byte order
    bool cap_as4 = false;     // peer advertised the 4-octet AS capability
    bool cap_ipv4_unicast = false;
};

struct UpdateMsg {
    std::vector<Prefix> withdrawn;
    PathAttrs attrs;
    std::vector<Prefix> nlri;

    // An UPDATE with no withdrawn routes, no attributes and no NLRI is the
    // IPv4-unicast End-of-RIB marker (RFC 4724).
    bool is_end_of_rib() const { return withdrawn.empty() && nlri.empty() && !has_attrs; }
    bool has_attrs = false;
};

struct NotificationMsg {
    uint8_t code = 0;
    uint8_t subcode = 0;
    std::vector<uint8_t> data;
};

// Decoders take the message *body* (after the 19-byte header, which the
// Framer has already validated). They return false and fill `e` on error.
bool decode_open(const uint8_t* body, size_t len, OpenMsg& out, Error& e);
// as4: whether 4-octet AS numbers were negotiated (affects AS_PATH encoding).
bool decode_update(const uint8_t* body, size_t len, bool as4, UpdateMsg& out, Error& e);
bool decode_notification(const uint8_t* body, size_t len, NotificationMsg& out, Error& e);

// Encoders return the full message including header.
std::vector<uint8_t> encode_open(const OpenMsg& m);
std::vector<uint8_t> encode_keepalive();
std::vector<uint8_t> encode_notification(const NotificationMsg& m);
// Fails (returns empty) if the message would exceed 4096 bytes.
std::vector<uint8_t> encode_update(const UpdateMsg& m, bool as4);
// Packs many prefixes sharing one attribute set into as few UPDATEs as fit
// in 4096 bytes each - this is what real routers do for a full table.
std::vector<std::vector<uint8_t>> encode_announcements(const PathAttrs& attrs,
                                                       const std::vector<Prefix>& prefixes,
                                                       bool as4);
std::vector<uint8_t> encode_end_of_rib();

const char* notification_str(uint8_t code, uint8_t subcode);

}  // namespace bgp
