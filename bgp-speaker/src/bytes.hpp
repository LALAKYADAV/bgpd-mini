// Bounds-checked big-endian (network byte order) reader and writer.
//
// Every read checks the remaining length first. A peer controls every byte we
// parse, so an unchecked read of a length field is an out-of-bounds read
// waiting to happen. Readers never throw: a failed read sets ok() == false and
// returns 0, so a parser can do several reads and check once.
#pragma once

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <vector>

namespace bgp {

class Reader {
public:
    Reader(const uint8_t* data, size_t len) : p_(data), end_(data + len) {}

    size_t remaining() const { return static_cast<size_t>(end_ - p_); }
    bool ok() const { return ok_; }
    bool empty() const { return p_ == end_; }
    const uint8_t* pos() const { return p_; }

    uint8_t u8() {
        if (!need(1)) return 0;
        return *p_++;
    }
    uint16_t u16() {
        if (!need(2)) return 0;
        uint16_t v = static_cast<uint16_t>((p_[0] << 8) | p_[1]);
        p_ += 2;
        return v;
    }
    uint32_t u32() {
        if (!need(4)) return 0;
        uint32_t v = (uint32_t(p_[0]) << 24) | (uint32_t(p_[1]) << 16) |
                     (uint32_t(p_[2]) << 8) | uint32_t(p_[3]);
        p_ += 4;
        return v;
    }
    // Copies n bytes into out (out must have room for n bytes).
    bool bytes(uint8_t* out, size_t n) {
        if (!need(n)) return false;
        std::memcpy(out, p_, n);
        p_ += n;
        return true;
    }
    // Returns a sub-reader over the next n bytes and advances past them.
    Reader sub(size_t n) {
        if (!need(n)) return Reader(p_, 0, false);
        Reader r(p_, n);
        p_ += n;
        return r;
    }
    bool skip(size_t n) {
        if (!need(n)) return false;
        p_ += n;
        return true;
    }

private:
    Reader(const uint8_t* data, size_t len, bool ok) : p_(data), end_(data + len), ok_(ok) {}
    bool need(size_t n) {
        if (!ok_ || remaining() < n) {
            ok_ = false;
            return false;
        }
        return true;
    }

    const uint8_t* p_;
    const uint8_t* end_;
    bool ok_ = true;
};

class Writer {
public:
    explicit Writer(std::vector<uint8_t>& out) : out_(out) {}

    size_t size() const { return out_.size(); }
    void u8(uint8_t v) { out_.push_back(v); }
    void u16(uint16_t v) {
        out_.push_back(uint8_t(v >> 8));
        out_.push_back(uint8_t(v));
    }
    void u32(uint32_t v) {
        out_.push_back(uint8_t(v >> 24));
        out_.push_back(uint8_t(v >> 16));
        out_.push_back(uint8_t(v >> 8));
        out_.push_back(uint8_t(v));
    }
    void bytes(const uint8_t* p, size_t n) {
        if (n) out_.insert(out_.end(), p, p + n);
    }
    // Overwrites a previously written 16-bit field (used to back-fill lengths).
    void patch_u16(size_t offset, uint16_t v) {
        out_[offset] = uint8_t(v >> 8);
        out_[offset + 1] = uint8_t(v);
    }

private:
    std::vector<uint8_t>& out_;
};

}  // namespace bgp
