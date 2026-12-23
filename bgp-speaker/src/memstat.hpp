// Memory measurement helpers.
//
//  heap_in_use(): bytes currently allocated through malloc/new (glibc
//                 mallinfo2). This is the precise number for "how much memory
//                 do my data structures use", without allocator slack.
//  rss_bytes():   resident set size from /proc - what `top` shows.
#pragma once

#include <malloc.h>
#include <unistd.h>

#include <cstdint>
#include <cstdio>

namespace bgp {

inline uint64_t heap_in_use() {
    struct mallinfo2 mi = mallinfo2();
    // uordblks: in-use bytes in the heap arena; hblkhd: large blocks served by
    // mmap (e.g. a big hash-table bucket array).
    return mi.uordblks + mi.hblkhd;
}

inline uint64_t rss_bytes() {
    long pages_total = 0, pages_rss = 0;
    FILE* f = std::fopen("/proc/self/statm", "r");
    if (!f) return 0;
    if (std::fscanf(f, "%ld %ld", &pages_total, &pages_rss) != 2) pages_rss = 0;
    std::fclose(f);
    return static_cast<uint64_t>(pages_rss) * static_cast<uint64_t>(sysconf(_SC_PAGESIZE));
}

}  // namespace bgp
