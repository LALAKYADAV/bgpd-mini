#include "rib.hpp"

#include <algorithm>

namespace bgp {

bool better_path(const PathAttrs& a, const PeerInfo& pa, const PathAttrs& b,
                 const PeerInfo& pb) {
    uint32_t lpa = a.local_pref.value_or(100), lpb = b.local_pref.value_or(100);
    if (lpa != lpb) return lpa > lpb;

    size_t la = a.as_path_length(), lb = b.as_path_length();
    if (la != lb) return la < lb;

    if (a.origin != b.origin) return a.origin < b.origin;

    // MED is only meaningful between routes from the same neighboring AS.
    // A missing MED is treated as 0 (RFC 4271 9.1.2.2(c)).
    if (a.first_as() == b.first_as()) {
        uint32_t ma = a.med.value_or(0), mb = b.med.value_or(0);
        if (ma != mb) return ma < mb;
    }

    if (pa.ebgp != pb.ebgp) return pa.ebgp;
    if (pa.router_id != pb.router_id) return pa.router_id < pb.router_id;
    return pa.addr < pb.addr;
}

uint32_t Rib::add_peer(const PeerInfo& p) {
    peers_.push_back(p);
    return static_cast<uint32_t>(peers_.size() - 1);
}

bool Rib::select_best(std::vector<Path>& paths) {
    // A linear scan, not std::sort: the MED rule makes this comparison
    // non-transitive, and std::sort requires a strict weak ordering.
    size_t best = 0;
    for (size_t i = 1; i < paths.size(); ++i) {
        if (better_path(*paths[i].attrs, peers_[paths[i].peer_id], *paths[best].attrs,
                        peers_[paths[best].peer_id]))
            best = i;
    }
    if (best == 0) return false;
    std::swap(paths[0], paths[best]);
    return true;
}

void Rib::update(uint32_t peer_id, const Prefix& p, const AttrRef& attrs) {
    auto& paths = table_[p.key()];
    auto it = std::find_if(paths.begin(), paths.end(),
                           [&](const Path& x) { return x.peer_id == peer_id; });
    bool was_best = it == paths.begin();
    if (it != paths.end()) {
        if (it->attrs.same(attrs)) return;  // duplicate announcement
        it->attrs = attrs;
    } else {
        paths.push_back(Path{attrs, peer_id});
        ++paths_;
        was_best = paths.size() == 1;
    }
    bool changed = select_best(paths) || was_best;
    if (changed && cb_) cb_(p, &paths.front());
}

void Rib::withdraw(uint32_t peer_id, const Prefix& p) {
    auto t = table_.find(p.key());
    if (t == table_.end()) return;
    auto& paths = t->second;
    auto it = std::find_if(paths.begin(), paths.end(),
                           [&](const Path& x) { return x.peer_id == peer_id; });
    if (it == paths.end()) return;
    bool was_best = it == paths.begin();
    paths.erase(it);
    --paths_;
    if (paths.empty()) {
        table_.erase(t);
        if (cb_) cb_(p, nullptr);
        return;
    }
    if (was_best) {
        select_best(paths);
        if (cb_) cb_(p, &paths.front());
    }
}

size_t Rib::drop_peer(uint32_t peer_id) {
    std::vector<Prefix> affected;
    for (const auto& [key, paths] : table_)
        for (const auto& path : paths)
            if (path.peer_id == peer_id) affected.push_back({uint32_t(key >> 8), uint8_t(key)});
    for (const auto& p : affected) withdraw(peer_id, p);
    return affected.size();
}

const Path* Rib::best(const Prefix& p) const {
    auto t = table_.find(p.key());
    return t == table_.end() ? nullptr : &t->second.front();
}

}  // namespace bgp
