// feeder: a minimal BGP peer that sends a whole routing table as fast as TCP
// allows - a full-table burst, like a router sending its table after a session
// comes up. It measures the KEEPALIVEs it receives from the speaker under test.
//
//   feeder data/routes.txt --connect 127.0.0.1:1179 --as 65100 --router-id 10.255.0.1
//          [--limit N] [--hold 3] [--linger 5]
//
// Routes with identical attributes are packed into shared UPDATE messages, the
// way real BGP implementations do it.
#include <arpa/inet.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/socket.h>
#include <unistd.h>

#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <mutex>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

#include "framer.hpp"
#include "message.hpp"
#include "routes_file.hpp"

using namespace bgp;
using Clock = std::chrono::steady_clock;
using Ms = std::chrono::duration<double, std::milli>;

namespace {

bool send_all(int fd, const uint8_t* p, size_t n) {
    while (n) {
        ssize_t w = ::send(fd, p, n, MSG_NOSIGNAL);
        if (w < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        p += w;
        n -= static_cast<size_t>(w);
    }
    return true;
}

// Blocks until one full message arrives. Returns false on EOF/error.
bool read_msg(int fd, Framer& fr, MsgType& type, std::vector<uint8_t>& body) {
    for (;;) {
        Frame f;
        Error e;
        auto st = fr.next(f, e);
        if (st == Framer::Status::Ok) {
            type = f.type;
            body.assign(f.body, f.body + f.body_len);
            return true;
        }
        if (st == Framer::Status::Error) {
            std::fprintf(stderr, "feeder: framing error: %s\n", e.what.c_str());
            return false;
        }
        uint8_t buf[8192];
        ssize_t n = ::read(fd, buf, sizeof buf);
        if (n <= 0) return false;
        fr.feed(buf, static_cast<size_t>(n));
    }
}

struct AttrsHash {
    size_t operator()(const PathAttrs& a) const { return a.hash(); }
};

}  // namespace

int main(int argc, char** argv) {
    if (argc < 2) {
        std::fprintf(stderr,
                     "usage: feeder ROUTES_FILE --connect IP:PORT [--as N] [--router-id IP]"
                     " [--limit N] [--hold S] [--linger S]\n");
        return 2;
    }
    std::string connect_to = "127.0.0.1:1179";
    uint32_t my_as = 65100, router_id = *parse_ip("10.255.0.1");
    size_t limit = SIZE_MAX;
    uint16_t hold = 3;
    int linger_s = 3;
    for (int i = 2; i + 1 < argc; i += 2) {
        std::string a = argv[i], v = argv[i + 1];
        if (a == "--connect") connect_to = v;
        else if (a == "--as") my_as = static_cast<uint32_t>(std::stoul(v));
        else if (a == "--router-id") router_id = *parse_ip(v);
        else if (a == "--limit") limit = std::stoul(v);
        else if (a == "--hold") hold = static_cast<uint16_t>(std::stoi(v));
        else if (a == "--linger") linger_s = std::stoi(v);
    }

    // ---- 1. Load routes and group by identical attributes.
    std::unordered_map<PathAttrs, std::vector<Prefix>, AttrsHash> groups;
    std::vector<const PathAttrs*> order;  // first-seen order, for deterministic output
    size_t n_routes = 0;
    {
        std::ifstream in(argv[1]);
        std::string line;
        Prefix p;
        PathAttrs a;
        while (n_routes < limit && std::getline(in, line)) {
            if (!parse_route_line(line, p, a)) continue;
            // We are an eBGP neighbor: put our own AS in front, as a real router would.
            if (a.as_path.empty() || a.as_path.front().type != AsPathSegment::kSequence)
                a.as_path.insert(a.as_path.begin(), {AsPathSegment::kSequence, {}});
            a.as_path.front().asns.insert(a.as_path.front().asns.begin(), my_as);
            auto [it, fresh] = groups.try_emplace(a);
            if (fresh) order.push_back(&it->first);
            it->second.push_back(p);
            ++n_routes;
        }
    }

    // ---- 2. Pre-encode every UPDATE so sending is not slowed by encoding.
    std::vector<uint8_t> stream;
    size_t n_updates = 0;
    for (const PathAttrs* a : order) {
        for (auto& m : encode_announcements(*a, groups[*a], true)) {
            stream.insert(stream.end(), m.begin(), m.end());
            ++n_updates;
        }
    }
    groups.clear();
    order.clear();
    auto eor = encode_end_of_rib();
    stream.insert(stream.end(), eor.begin(), eor.end());
    std::fprintf(stderr, "feeder: %zu routes -> %zu UPDATE messages, %.1f MB on the wire\n",
                 n_routes, n_updates, stream.size() / 1048576.0);

    // ---- 3. Connect and bring the session up (blocking, simple).
    auto colon = connect_to.rfind(':');
    sockaddr_in sa{};
    sa.sin_family = AF_INET;
    sa.sin_port = htons(static_cast<uint16_t>(std::stoi(connect_to.substr(colon + 1))));
    sa.sin_addr.s_addr = htonl(*parse_ip(connect_to.substr(0, colon)));
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    bool connected = false;
    for (int attempt = 0; attempt < 50 && !connected; ++attempt) {
        connected = ::connect(fd, reinterpret_cast<sockaddr*>(&sa), sizeof sa) == 0;
        if (!connected) {
            close(fd);
            fd = socket(AF_INET, SOCK_STREAM, 0);
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
        }
    }
    if (!connected) {
        std::perror("feeder: connect");
        return 1;
    }
    int one = 1;
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);

    OpenMsg open;
    open.my_as = my_as;
    open.hold_time = hold;
    open.bgp_id = router_id;
    auto om = encode_open(open);
    send_all(fd, om.data(), om.size());
    Framer fr;
    MsgType type;
    std::vector<uint8_t> body;
    if (!read_msg(fd, fr, type, body) || type != MsgType::Open) {
        std::fprintf(stderr, "feeder: expected OPEN\n");
        return 1;
    }
    OpenMsg peer_open;
    Error e;
    decode_open(body.data(), body.size(), peer_open, e);
    uint16_t neg_hold = std::min(hold, peer_open.hold_time);
    auto ka = encode_keepalive();
    send_all(fd, ka.data(), ka.size());
    if (!read_msg(fd, fr, type, body) || type != MsgType::Keepalive) {
        std::fprintf(stderr, "feeder: expected KEEPALIVE\n");
        return 1;
    }
    auto t_est = Clock::now();
    std::fprintf(stderr, "feeder: session Established (hold %us)\n", neg_hold);

    // ---- 4. Reader thread: timestamp every KEEPALIVE the speaker sends.
    std::atomic<bool> done{false}, peer_closed{false};
    std::mutex mu;
    std::vector<Clock::time_point> ka_times;
    std::string notification;
    std::thread reader([&] {
        Framer rfr = std::move(fr);
        MsgType t;
        std::vector<uint8_t> b;
        while (!done) {
            if (!read_msg(fd, rfr, t, b)) {
                peer_closed = true;
                return;
            }
            std::lock_guard<std::mutex> lk(mu);
            if (t == MsgType::Keepalive) ka_times.push_back(Clock::now());
            if (t == MsgType::Notification && b.size() >= 2)
                notification = notification_str(b[0], b[1]);
        }
    });

    // ---- 5. Blast the table. The speaker's hold timer is reset by every UPDATE.
    auto t0 = Clock::now();
    bool ok = send_all(fd, stream.data(), stream.size());
    auto t1 = Clock::now();
    std::fprintf(stderr, "feeder: sent %.1f MB in %.0f ms%s\n", stream.size() / 1048576.0,
                 Ms(t1 - t0).count(), ok ? "" : " (send failed)");

    // ---- 6. Keep the session alive for a while and keep measuring.
    auto end = t1 + std::chrono::seconds(linger_s);
    while (Clock::now() < end && !peer_closed) {
        send_all(fd, ka.data(), ka.size());
        std::this_thread::sleep_for(std::chrono::milliseconds(neg_hold ? neg_hold * 1000 / 3 : 500));
    }
    done = true;
    shutdown(fd, SHUT_RDWR);
    reader.join();
    close(fd);

    // Keepalive gaps as seen on the wire (includes the speaker's processing delays).
    double max_gap = 0;
    {
        std::lock_guard<std::mutex> lk(mu);
        Clock::time_point prev = t_est;
        for (auto t : ka_times) {
            max_gap = std::max(max_gap, Ms(t - prev).count());
            prev = t;
        }
    }
    std::printf("{\"routes\": %zu, \"updates\": %zu, \"wire_mb\": %.2f, \"send_ms\": %.1f, "
                "\"hold_s\": %u, \"keepalives_received\": %zu, \"max_keepalive_gap_ms\": %.1f, "
                "\"expected_interval_ms\": %u, \"would_expire_hold_timer\": %s, "
                "\"notification\": \"%s\"}\n",
                n_routes, n_updates, stream.size() / 1048576.0, Ms(t1 - t0).count(), neg_hold,
                ka_times.size(), max_gap, neg_hold * 1000 / 3,
                neg_hold && max_gap > neg_hold * 1000.0 ? "true" : "false", notification.c_str());
    return notification.empty() ? 0 : 1;
}
