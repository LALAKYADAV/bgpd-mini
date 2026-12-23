// Writes a seed corpus for the fuzzer: real UPDATE messages built from the
// real routing table, plus OPEN and framed streams. Starting from valid
// inputs lets the fuzzer reach deep parser paths quickly.
//
//   make_corpus data/routes.txt fuzz/corpus
#include <fstream>
#include <string>
#include <vector>

#include "message.hpp"
#include "routes_file.hpp"

using namespace bgp;

static void write(const std::string& dir, int idx, uint8_t selector, const uint8_t* p, size_t n) {
    std::ofstream out(dir + "/seed_" + std::to_string(idx), std::ios::binary);
    out.put(static_cast<char>(selector));
    out.write(reinterpret_cast<const char*>(p), static_cast<std::streamsize>(n));
}

int main(int argc, char** argv) {
    if (argc < 3) return 2;
    std::ifstream in(argv[1]);
    std::string dir = argv[2], line;
    int idx = 0;
    Prefix p;
    PathAttrs a;
    std::vector<uint8_t> stream;
    // Spread the samples across the table (every 3000th route).
    for (int n = 0; std::getline(in, line) && idx < 400; ++n) {
        if (n % 3000 || !parse_route_line(line, p, a)) continue;
        UpdateMsg u;
        u.attrs = a;
        u.has_attrs = true;
        u.nlri = {p};
        for (bool as4 : {true, false}) {
            auto m = encode_update(u, as4);
            if (m.empty()) continue;
            write(dir, idx++, as4 ? 0 : 1, m.data() + kHeaderLen, m.size() - kHeaderLen);
            if (stream.size() < 3000) stream.insert(stream.end(), m.begin(), m.end());
        }
    }
    OpenMsg o;
    o.my_as = 4200000000u;
    o.bgp_id = 0x0A000001;
    auto om = encode_open(o);
    write(dir, idx++, 2, om.data() + kHeaderLen, om.size() - kHeaderLen);
    // Framer seed: chunk-size byte before each 40-byte piece of a real stream.
    std::vector<uint8_t> chunked;
    for (size_t i = 0; i < stream.size(); i += 40) {
        chunked.push_back(39);
        for (size_t j = i; j < std::min(stream.size(), i + 40); ++j) chunked.push_back(stream[j]);
    }
    write(dir, idx++, 3, chunked.data(), chunked.size());
    return 0;
}
