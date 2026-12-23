// Loc-RIB: every path we have for every prefix, plus best-path selection.
#pragma once

#include <cstdint>
#include <functional>
#include <unordered_map>
#include <vector>

#include "attr_pool.hpp"

namespace bgp {

struct PeerInfo {
    uint32_t addr = 0;       // peer IP, host order
    uint32_t router_id = 0;  // BGP identifier from its OPEN
    uint32_t asn = 0;
    bool ebgp = true;
};

struct Path {
    AttrRef attrs;
    uint32_t peer_id;
};

// Returns true if path a (from peer pa) is preferred over b (from peer pb).
// Implements the RFC 4271 decision process (minus IGP cost to next hop):
//   1. highest LOCAL_PREF  2. shortest AS_PATH  3. lowest ORIGIN
//   4. lowest MED (only between paths from the same neighbor AS)
//   5. eBGP over iBGP      6. lowest router ID  7. lowest peer address
bool better_path(const PathAttrs& a, const PeerInfo& pa, const PathAttrs& b,
                 const PeerInfo& pb);

class Rib {
public:
    // Called when a prefix's best path changes. best == nullptr means the
    // prefix is gone (no paths left). Used to drive the kernel FIB.
    using BestChanged = std::function<void(const Prefix&, const Path* best)>;

    explicit Rib(bool interning) : pool_(interning) {}

    uint32_t add_peer(const PeerInfo& p);
    void set_peer(uint32_t peer_id, const PeerInfo& p) { peers_[peer_id] = p; }
    void on_best_changed(BestChanged cb) { cb_ = std::move(cb); }

    // Insert or replace the path from peer_id for this prefix.
    void update(uint32_t peer_id, const Prefix& p, const AttrRef& attrs);
    void withdraw(uint32_t peer_id, const Prefix& p);
    // Remove every path learned from a peer (its session went down).
    size_t drop_peer(uint32_t peer_id);

    const Path* best(const Prefix& p) const;
    size_t prefix_count() const { return table_.size(); }
    size_t path_count() const { return paths_; }
    AttrPool& pool() { return pool_; }
    void reserve(size_t n) { table_.reserve(n); }

    template <typename F>
    void for_each_best(F&& f) const {
        for (const auto& [key, paths] : table_) {
            Prefix p{uint32_t(key >> 8), uint8_t(key & 0xFF)};
            f(p, paths.front());
        }
    }

private:
    // Moves the best path to index 0. Returns true if the best path changed.
    bool select_best(std::vector<Path>& paths);

    AttrPool pool_;  // declared first so it outlives table_
    std::vector<PeerInfo> peers_;
    // Key = Prefix::key(). paths[0] is always the best path.
    std::unordered_map<uint64_t, std::vector<Path>> table_;
    size_t paths_ = 0;
    BestChanged cb_;
};

}  // namespace bgp
