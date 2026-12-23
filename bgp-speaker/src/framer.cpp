#include "framer.hpp"

#include <algorithm>

namespace bgp {

void Framer::feed(const uint8_t* data, size_t len) {
    compact();
    buf_.insert(buf_.end(), data, data + len);
}

void Framer::compact() {
    // Drop consumed bytes only once they are a large share of the buffer, so
    // that we don't memmove the buffer after every single message.
    if (start_ > 0 && (start_ == buf_.size() || start_ > 64 * 1024)) {
        buf_.erase(buf_.begin(), buf_.begin() + static_cast<long>(start_));
        start_ = 0;
    }
}

bool Framer::has_complete_message() const {
    if (buffered() < kHeaderLen) return false;
    const uint8_t* h = buf_.data() + start_;
    size_t len = (size_t(h[16]) << 8) | h[17];
    return len >= kHeaderLen && buffered() >= len;
}

// Minimum total length per message type (RFC 4271 section 4).
static size_t min_len(uint8_t type) {
    switch (type) {
        case 1: return 29;  // OPEN
        case 2: return 23;  // UPDATE
        case 3: return 21;  // NOTIFICATION
        case 4: return 19;  // KEEPALIVE
        default: return 0;
    }
}

Framer::Status Framer::next(Frame& out, Error& e) {
    if (buffered() < kHeaderLen) return Status::NeedMore;
    const uint8_t* h = buf_.data() + start_;
    if (!std::all_of(h, h + 16, [](uint8_t b) { return b == 0xFF; })) {
        e = {err::kHeader, err::kNotSynced, "marker is not all ones"};
        return Status::Error;
    }
    size_t len = (size_t(h[16]) << 8) | h[17];
    uint8_t type = h[18];
    if (min_len(type) == 0) {
        e = {err::kHeader, err::kBadType, "unknown message type " + std::to_string(type)};
        return Status::Error;
    }
    if (len < min_len(type) || len > kMaxMessageLen || (type == 4 && len != kHeaderLen)) {
        e = {err::kHeader, err::kBadLength, "bad message length " + std::to_string(len)};
        return Status::Error;
    }
    if (buffered() < len) return Status::NeedMore;
    out = Frame{static_cast<MsgType>(type), h + kHeaderLen, len - kHeaderLen};
    start_ += len;
    return Status::Ok;
}

}  // namespace bgp
