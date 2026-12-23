#include "attr_pool.hpp"

namespace bgp {

void AttrRef::release() {
    if (e_ && --e_->refs == 0) e_->pool->destroy(e_);
    e_ = nullptr;
}

AttrRef AttrPool::intern(const PathAttrs& a) {
    size_t h = a.hash();
    if (interning_) {
        auto it = set_.find(Key{&a, h});
        if (it != set_.end()) return AttrRef(it->second);
        auto* e = new AttrEntry{a, h, 0, this};
        set_.emplace(Key{&e->attrs, h}, e);
        ++live_;
        return AttrRef(e);
    }
    ++live_;
    return AttrRef(new AttrEntry{a, h, 0, this});
}

void AttrPool::destroy(AttrEntry* e) {
    if (interning_) set_.erase(Key{&e->attrs, e->hash});
    --live_;
    delete e;
}

AttrPool::~AttrPool() {
    // Routes must be destroyed before the pool; anything left is a leak we
    // clean up here so tools that exit early stay ASan-clean.
    for (auto& kv : set_) delete kv.second;
}

}  // namespace bgp
