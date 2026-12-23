// Turns a TCP byte stream into whole BGP messages.
//
// TCP has no message boundaries: one read() can return half a message, or
// three and a half messages. The framer buffers bytes until the 19-byte header
// is available, reads the length from it, and only then hands out a message
// once all `length` bytes have arrived.
#pragma once

#include <cstdint>
#include <vector>

#include "message.hpp"

namespace bgp {

struct Frame {
    MsgType type;
    const uint8_t* body;  // valid until the next feed()/compact()
    size_t body_len;
};

class Framer {
public:
    enum class Status { NeedMore, Ok, Error };

    void feed(const uint8_t* data, size_t len);
    // Extracts the next complete message, if any. After Error the stream is
    // unusable (we've lost sync) and the session must be closed.
    Status next(Frame& out, Error& e);
    // Bytes received but not yet returned as messages.
    size_t buffered() const { return buf_.size() - start_; }
    // True if a whole message is already buffered.
    bool has_complete_message() const;

private:
    void compact();
    std::vector<uint8_t> buf_;
    size_t start_ = 0;
};

}  // namespace bgp
