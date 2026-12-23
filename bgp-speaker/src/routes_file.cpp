#include "routes_file.hpp"

#include <algorithm>
#include <charconv>
#include <string>
#include <vector>

namespace bgp {

namespace {

std::vector<std::string_view> split(std::string_view s, char c) {
    std::vector<std::string_view> out;
    size_t start = 0;
    for (size_t i = 0; i <= s.size(); ++i) {
        if (i == s.size() || s[i] == c) {
            out.push_back(s.substr(start, i - start));
            start = i + 1;
        }
    }
    return out;
}

template <typename T>
bool num(std::string_view s, T& out, int base = 10) {
    auto r = std::from_chars(s.data(), s.data() + s.size(), out, base);
    return r.ec == std::errc() && r.ptr == s.data() + s.size();
}

int hexval(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

}  // namespace

bool parse_route_line(std::string_view line, Prefix& prefix, PathAttrs& a) {
    a = PathAttrs{};
    auto f = split(line, '|');
    if (f.size() != 8) return false;

    auto p = Prefix::parse(std::string(f[0]));
    if (!p) return false;
    prefix = *p;

    unsigned origin;
    if (!num(f[1], origin) || origin > 2) return false;
    a.origin = static_cast<Origin>(origin);

    for (auto tok : split(f[2], ' ')) {
        if (tok.empty()) continue;
        if (tok.front() == '{') {
            if (tok.size() < 2 || tok.back() != '}') return false;
            AsPathSegment seg{AsPathSegment::kSet, {}};
            for (auto asn : split(tok.substr(1, tok.size() - 2), ',')) {
                uint32_t v;
                if (!num(asn, v)) return false;
                seg.asns.push_back(v);
            }
            a.as_path.push_back(std::move(seg));
        } else {
            uint32_t v;
            if (!num(tok, v)) return false;
            if (a.as_path.empty() || a.as_path.back().type != AsPathSegment::kSequence)
                a.as_path.push_back({AsPathSegment::kSequence, {}});
            a.as_path.back().asns.push_back(v);
        }
    }

    auto nh = parse_ip(std::string(f[3]));
    if (!nh) return false;
    a.next_hop = *nh;

    if (f[4] != "-") {
        uint32_t v;
        if (!num(f[4], v)) return false;
        a.med = v;
    }
    if (f[5] != "-") {
        uint32_t v;
        if (!num(f[5], v)) return false;
        a.local_pref = v;
    }

    for (auto tok : split(f[6], ' ')) {
        if (tok.empty()) continue;
        auto hl = split(tok, ':');
        uint32_t hi, lo;
        if (hl.size() != 2 || !num(hl[0], hi) || !num(hl[1], lo) || hi > 0xFFFF || lo > 0xFFFF)
            return false;
        a.communities.push_back((hi << 16) | lo);
    }

    for (auto tok : split(f[7], ',')) {
        if (tok.empty()) continue;
        auto parts = split(tok, ':');
        unsigned flags, type;
        if (parts.size() != 3 || !num(parts[0], flags, 16) || !num(parts[1], type, 16) ||
            parts[2].size() % 2 || flags > 255 || type > 255)
            return false;
        if (type == attr::kAtomicAggregate) {
            a.atomic_aggregate = true;
            continue;
        }
        RawAttr ra;
        ra.flags = static_cast<uint8_t>(flags & ~attr::kExtLen);
        ra.type = static_cast<uint8_t>(type);
        for (size_t i = 0; i < parts[2].size(); i += 2) {
            int h = hexval(parts[2][i]), l = hexval(parts[2][i + 1]);
            if (h < 0 || l < 0) return false;
            ra.value.push_back(static_cast<uint8_t>(h * 16 + l));
        }
        a.other.push_back(std::move(ra));
    }
    std::sort(a.other.begin(), a.other.end(),
              [](const RawAttr& x, const RawAttr& y) { return x.type < y.type; });
    return true;
}

}  // namespace bgp
