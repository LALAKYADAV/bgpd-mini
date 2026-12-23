// libFuzzer target for everything that parses bytes from the network.
//
// The first input byte picks the target:
//   0, 1  decode_update (4-byte / 2-byte AS mode) + a round-trip property check
//   2     decode_open
//   3     Framer fed in random-sized chunks
//
// Run under AddressSanitizer + UBSan (fuzz/build_fuzzer.sh) so any out-of-bounds
// read, overflow or undefined behaviour aborts with a report, not just crashes.
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <vector>

#include "framer.hpp"
#include "message.hpp"

using namespace bgp;

static void fail(const char* why) {
    std::fprintf(stderr, "PROPERTY VIOLATION: %s\n", why);
    std::abort();
}

static void fuzz_update(const uint8_t* d, size_t n, bool as4) {
    UpdateMsg u;
    Error e;
    if (!decode_update(d, n, as4, u, e)) return;
    // Round trip: whatever we accept with NLRI must survive encode -> decode
    // unchanged. (Without NLRI the mandatory attributes may legitimately be
    // absent, and we never send attribute-only UPDATEs.)
    if (u.nlri.empty()) return;
    auto msg = encode_update(u, as4);
    if (msg.empty()) return;  // re-encoded form would exceed 4096 bytes
    if (msg.size() < kHeaderLen) fail("encoded message shorter than header");
    UpdateMsg u2;
    Error e2;
    if (!decode_update(msg.data() + kHeaderLen, msg.size() - kHeaderLen, as4, u2, e2))
        fail(("re-decode failed: " + e2.what).c_str());
    if (!(u2.attrs == u.attrs)) fail("attributes changed in round trip");
    if (!(u2.nlri == u.nlri) || !(u2.withdrawn == u.withdrawn)) fail("prefixes changed");
}

static void fuzz_framer(const uint8_t* d, size_t n) {
    Framer fr;
    size_t i = 0;
    while (i < n) {
        size_t chunk = 1 + d[i] % 64;  // the data itself decides the chunk sizes
        ++i;
        chunk = std::min(chunk, n - i);
        fr.feed(d + i, chunk);
        i += chunk;
        Frame f;
        Error e;
        Framer::Status st;
        while ((st = fr.next(f, e)) == Framer::Status::Ok) {
            if (f.body_len + kHeaderLen > kMaxMessageLen) fail("frame longer than 4096");
        }
        if (st == Framer::Status::Error) return;
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 1) return 0;
    const uint8_t* d = data + 1;
    size_t n = size - 1;
    switch (data[0] % 4) {
        case 0: fuzz_update(d, n, true); break;
        case 1: fuzz_update(d, n, false); break;
        case 2: {
            OpenMsg o;
            Error e;
            decode_open(d, n, o, e);
            break;
        }
        case 3: fuzz_framer(d, n); break;
    }
    return 0;
}
