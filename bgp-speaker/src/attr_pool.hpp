// Path-attribute interning.
//
// In a real routing table many prefixes share exactly the same attributes
// (same AS_PATH, next hop, communities...) because one origin AS announces
// many prefixes. Interning stores each distinct attribute set once and lets
// every route point at it, with a reference count so unused sets are freed.
//
// With interning disabled, every route gets its own private copy. That is the
// "naive" design, kept behind the same API so the two can be measured against
// each other with everything else identical.
#pragma once

#include <cstdint>
#include <unordered_map>

#include "message.hpp"

namespace bgp {

class AttrPool;

struct AttrEntry {
    PathAttrs attrs;
    size_t hash;
    uint32_t refs = 0;
    AttrPool* pool;  // owning pool, used on release
};

// A reference-counted handle to an attribute set: 8 bytes (one pointer), which
// matters when there are a million of them.
class AttrRef {
public:
    AttrRef() = default;
    explicit AttrRef(AttrEntry* e) : e_(e) { if (e_) ++e_->refs; }
    AttrRef(const AttrRef& o) : AttrRef(o.e_) {}
    AttrRef(AttrRef&& o) noexcept : e_(o.e_) { o.e_ = nullptr; }
    AttrRef& operator=(AttrRef o) noexcept { std::swap(e_, o.e_); return *this; }
    ~AttrRef() { release(); }

    const PathAttrs& operator*() const { return e_->attrs; }
    const PathAttrs* operator->() const { return &e_->attrs; }
    explicit operator bool() const { return e_ != nullptr; }
    bool same(const AttrRef& o) const { return e_ == o.e_; }

private:
    void release();
    AttrEntry* e_ = nullptr;
};

class AttrPool {
public:
    explicit AttrPool(bool interning) : interning_(interning) {}
    ~AttrPool();
    AttrPool(const AttrPool&) = delete;
    AttrPool& operator=(const AttrPool&) = delete;

    AttrRef intern(const PathAttrs& a);
    bool interning() const { return interning_; }
    // Number of attribute sets currently allocated.
    size_t live_sets() const { return live_; }

private:
    friend class AttrRef;
    void destroy(AttrEntry* e);

    // The key points at the attributes stored inside the entry, so a lookup
    // can probe with a pointer to a candidate without copying it.
    struct Key {
        const PathAttrs* attrs;
        size_t hash;
    };
    struct Hash {
        size_t operator()(const Key& k) const { return k.hash; }
    };
    struct Eq {
        bool operator()(const Key& a, const Key& b) const {
            return a.hash == b.hash && *a.attrs == *b.attrs;
        }
    };
    bool interning_;
    size_t live_ = 0;
    std::unordered_map<Key, AttrEntry*, Hash, Eq> set_;
};

}  // namespace bgp
