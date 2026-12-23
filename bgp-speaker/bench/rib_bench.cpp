// Loads a routes file straight into the RIB (no network) and measures memory
// and time. This isolates the data-structure cost from socket/parsing cost.
//
//   rib_bench data/routes.txt [--limit N] [--no-intern]
//
// Prints one JSON line.
#include <chrono>
#include <cstdio>
#include <fstream>
#include <string>
#include <vector>

#include "memstat.hpp"
#include "rib.hpp"
#include "routes_file.hpp"

using namespace bgp;
using Ms = std::chrono::duration<double, std::milli>;

int main(int argc, char** argv) {
    if (argc < 2) {
        std::fprintf(stderr, "usage: rib_bench ROUTES_FILE [--limit N] [--no-intern]\n");
        return 2;
    }
    size_t limit = SIZE_MAX;
    bool interning = true;
    for (int i = 2; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--limit" && i + 1 < argc) limit = std::stoul(argv[++i]);
        else if (a == "--no-intern") interning = false;
    }

    // Read the raw lines first so file I/O is not part of the timing.
    std::vector<std::string> lines;
    {
        std::ifstream in(argv[1]);
        std::string line;
        while (lines.size() < limit && std::getline(in, line)) lines.push_back(std::move(line));
    }
    if (lines.empty()) {
        std::fprintf(stderr, "no routes read from %s\n", argv[1]);
        return 1;
    }

    // Phase 1: parse only, to know how much of the time is text parsing.
    auto t0 = std::chrono::steady_clock::now();
    size_t parsed = 0;
    {
        Prefix p;
        PathAttrs a;
        for (const auto& l : lines) parsed += parse_route_line(l, p, a);
    }
    auto t1 = std::chrono::steady_clock::now();

    // Phase 2: parse + insert into the RIB. Heap is measured before and after,
    // so the delta is exactly what the RIB (table + attribute sets) holds.
    const uint64_t heap_before = heap_in_use();
    const uint64_t rss_before = rss_bytes();
    Rib rib(interning);
    PeerInfo peer;
    peer.addr = 1;
    peer.router_id = 1;
    uint32_t pid = rib.add_peer(peer);
    auto t2 = std::chrono::steady_clock::now();
    {
        Prefix p;
        PathAttrs a;
        for (const auto& l : lines)
            if (parse_route_line(l, p, a)) rib.update(pid, p, rib.pool().intern(a));
    }
    auto t3 = std::chrono::steady_clock::now();
    const uint64_t heap = heap_in_use() - heap_before;
    const uint64_t rss = rss_bytes() - rss_before;

    double parse_ms = Ms(t1 - t0).count();
    double total_ms = Ms(t3 - t2).count();
    std::printf(
        "{\"interning\": %s, \"routes_in_file\": %zu, \"prefixes\": %zu, \"attr_sets\": %zu, "
        "\"prefixes_per_attr_set\": %.2f, \"heap_mb\": %.2f, \"bytes_per_prefix\": %.1f, "
        "\"rss_delta_mb\": %.2f, \"parse_ms\": %.1f, \"parse_insert_ms\": %.1f, "
        "\"insert_ms_est\": %.1f, \"ns_per_insert_est\": %.0f}\n",
        interning ? "true" : "false", parsed, rib.prefix_count(), rib.pool().live_sets(),
        double(rib.prefix_count()) / double(rib.pool().live_sets()), heap / 1048576.0,
        double(heap) / double(rib.prefix_count()), rss / 1048576.0, parse_ms, total_ms,
        total_ms - parse_ms, (total_ms - parse_ms) * 1e6 / double(rib.prefix_count()));
    return 0;
}
