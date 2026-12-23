// bgpd-mini: a small BGP-4 speaker.
//
// Example (peer with a router at 10.0.0.2 in AS 65002, install routes in the kernel):
//   bgpd-mini --as 65001 --router-id 10.0.0.1 --peer 10.0.0.2:179:65002 --fib
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/epoll.h>
#include <sys/signalfd.h>
#include <sys/socket.h>
#include <unistd.h>

#include <csignal>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <memory>
#include <string>
#include <vector>

#include "fib.hpp"
#include "memstat.hpp"
#include "rib.hpp"
#include "session.hpp"

using namespace bgp;
using namespace std::chrono;

namespace {

struct Options {
    uint32_t local_as = 0, router_id = 0, local_addr = 0;
    uint16_t listen_port = 0, hold = 90;
    std::vector<SessionConfig> peers;
    std::vector<Prefix> announce;
    bool fib = false, interning = true, exit_on_eor = false;
    size_t max_msgs = 0;
    int slice_us = 5000;
    size_t expect_prefixes = 0;
    int stats_interval = 0, linger = 0, fib_cost_us = 0;
    std::string dump_rib, report;
};

[[noreturn]] void usage(const char* why) {
    if (why) std::fprintf(stderr, "error: %s\n\n", why);
    std::fprintf(stderr,
        "usage: bgpd-mini --as ASN --router-id A.B.C.D [options]\n"
        "  --peer IP[:PORT[:ASN]]   connect to this peer (repeatable)\n"
        "  --passive-peer IP[:ASN]  accept connections from this peer (needs --listen)\n"
        "  --listen PORT            listen for incoming sessions\n"
        "  --local-address IP       source address for outgoing connections\n"
        "  --hold SECONDS           hold time to offer (default 90, 0 = no keepalives)\n"
        "  --announce PREFIX        originate this prefix (repeatable)\n"
        "  --fib                    install best paths into the kernel (needs CAP_NET_ADMIN)\n"
        "  --no-intern              disable path-attribute interning (for comparison)\n"
        "  --slice-us N             time budget per event-loop slice (default 5000, 0 = none)\n"
        "  --max-msgs N             message-count budget per slice (default 0 = none)\n"
        "  --expect-prefixes N      pre-size the RIB hash table (avoids a rehash stall)\n"
        "  --stats SECONDS          print stats periodically\n"
        "  --report FILE            write a JSON report when End-of-RIB arrives\n"
        "  --exit-on-eor            exit after the first End-of-RIB (benchmarks)\n"
        "  --linger SECONDS         with --exit-on-eor: keep running this long after it\n"
        "  --simulate-fib-us N      benchmark: spend N us per route (models HW FIB cost)\n"
        "  --dump-rib FILE          write the best paths to FILE on exit\n");
    std::exit(2);
}

uint32_t need_ip(const std::string& s) {
    auto ip = parse_ip(s);
    if (!ip) usage(("bad IP address: " + s).c_str());
    return *ip;
}

std::vector<std::string> split(const std::string& s, char c) {
    std::vector<std::string> out;
    size_t start = 0, pos;
    while ((pos = s.find(c, start)) != std::string::npos) {
        out.push_back(s.substr(start, pos - start));
        start = pos + 1;
    }
    out.push_back(s.substr(start));
    return out;
}

Options parse_args(int argc, char** argv) {
    Options o;
    auto val = [&](int& i) -> std::string {
        if (i + 1 >= argc) usage((std::string("missing value for ") + argv[i]).c_str());
        return argv[++i];
    };
    for (int i = 1; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--as") o.local_as = static_cast<uint32_t>(std::stoul(val(i)));
        else if (a == "--router-id") o.router_id = need_ip(val(i));
        else if (a == "--local-address") o.local_addr = need_ip(val(i));
        else if (a == "--listen") o.listen_port = static_cast<uint16_t>(std::stoi(val(i)));
        else if (a == "--hold") o.hold = static_cast<uint16_t>(std::stoi(val(i)));
        else if (a == "--fib") o.fib = true;
        else if (a == "--no-intern") o.interning = false;
        else if (a == "--exit-on-eor") o.exit_on_eor = true;
        else if (a == "--max-msgs") o.max_msgs = std::stoul(val(i));
        else if (a == "--slice-us") o.slice_us = std::stoi(val(i));
        else if (a == "--expect-prefixes") o.expect_prefixes = std::stoul(val(i));
        else if (a == "--linger") o.linger = std::stoi(val(i));
        else if (a == "--simulate-fib-us") o.fib_cost_us = std::stoi(val(i));
        else if (a == "--stats") o.stats_interval = std::stoi(val(i));
        else if (a == "--report") o.report = val(i);
        else if (a == "--dump-rib") o.dump_rib = val(i);
        else if (a == "--announce") {
            auto p = Prefix::parse(val(i));
            if (!p) usage("bad prefix for --announce");
            o.announce.push_back(*p);
        } else if (a == "--peer" || a == "--passive-peer") {
            auto parts = split(val(i), ':');
            SessionConfig c;
            c.peer_addr = need_ip(parts[0]);
            c.passive = a == "--passive-peer";
            if (c.passive) {
                if (parts.size() > 1) c.peer_as = static_cast<uint32_t>(std::stoul(parts[1]));
            } else {
                if (parts.size() > 1) c.peer_port = static_cast<uint16_t>(std::stoi(parts[1]));
                if (parts.size() > 2) c.peer_as = static_cast<uint32_t>(std::stoul(parts[2]));
            }
            o.peers.push_back(c);
        } else if (a == "-h" || a == "--help") usage(nullptr);
        else usage(("unknown option " + a).c_str());
    }
    if (!o.local_as) usage("--as is required");
    if (!o.router_id) usage("--router-id is required");
    if (o.peers.empty()) usage("at least one --peer or --passive-peer is required");
    if (o.hold == 1 || o.hold == 2) usage("hold time must be 0 or >= 3");
    for (auto& c : o.peers) {
        if (c.passive && !o.listen_port) usage("--passive-peer needs --listen");
        c.local_as = o.local_as;
        c.router_id = o.router_id;
        c.local_addr = o.local_addr;
        c.hold_time = o.hold;
        c.announce = o.announce;
        c.max_msgs_per_slice = o.max_msgs;
        c.slice_budget = microseconds(o.slice_us);
        c.simulate_fib_cost = microseconds(o.fib_cost_us);
    }
    return o;
}

int listen_on(uint16_t port, uint32_t addr) {
    int fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    sockaddr_in sa{};
    sa.sin_family = AF_INET;
    sa.sin_port = htons(port);
    sa.sin_addr.s_addr = htonl(addr);
    if (bind(fd, reinterpret_cast<sockaddr*>(&sa), sizeof sa) < 0 || listen(fd, 16) < 0) {
        std::perror("listen");
        std::exit(1);
    }
    return fd;
}

double mb(uint64_t b) { return double(b) / (1024.0 * 1024.0); }
double ms(Clock::duration d) { return duration<double, std::milli>(d).count(); }

}  // namespace

int main(int argc, char** argv) {
    Options opt = parse_args(argc, argv);
    const uint64_t heap_at_start = heap_in_use();

    EventLoop loop;
    Rib rib(opt.interning);
    if (opt.expect_prefixes) rib.reserve(opt.expect_prefixes);
    std::unique_ptr<Fib> fib;
    if (opt.fib) {
        fib = std::make_unique<Fib>();
        loop.add_fd(fib->fd(), EPOLLIN, [&](uint32_t) { fib->drain(); });
        rib.on_best_changed([&](const Prefix& p, const Path* best) {
            if (best) fib->install(p, best->attrs->next_hop);
            else fib->remove(p);
        });
    }

    std::vector<std::unique_ptr<Session>> sessions;
    for (const auto& c : opt.peers) sessions.push_back(std::make_unique<Session>(loop, rib, c));

    auto write_report = [&](Session& s) {
        const auto& st = s.stats();
        uint64_t heap = heap_in_use() - heap_at_start;
        double load_ms = ms(st.eor_at - st.first_update_at);
        char json[1024];
        std::snprintf(json, sizeof json,
            "{\"interning\": %s, \"slice_us\": %d, \"expect_prefixes\": %zu, \"max_msgs_per_slice\": %zu, \"simulate_fib_us\": %d, \"prefixes\": %zu, "
            "\"attr_sets\": %zu, \"updates\": %llu, \"bytes_in\": %llu, "
            "\"load_ms\": %.1f, \"prefixes_per_sec\": %.0f, "
            "\"heap_mb\": %.2f, \"bytes_per_prefix\": %.1f, \"rss_mb\": %.2f, "
            "\"hold_s\": %u, \"max_timer_late_ms\": %.2f, \"max_loop_stall_ms\": %.2f, \"max_slice_ms\": %.2f, \"max_slice_msgs\": %llu, \"max_slice_prefixes\": %llu, \"max_keepalive_gap_ms\": %.1f, "
            "\"keepalives_sent\": %llu}\n",
            opt.interning ? "true" : "false", opt.slice_us, opt.expect_prefixes, opt.max_msgs, opt.fib_cost_us, rib.prefix_count(),
            rib.pool().live_sets(), (unsigned long long)st.updates_in,
            (unsigned long long)st.bytes_in, load_ms,
            load_ms > 0 ? rib.prefix_count() / (load_ms / 1000.0) : 0.0, mb(heap),
            rib.prefix_count() ? double(heap) / double(rib.prefix_count()) : 0.0,
            mb(rss_bytes()), s.negotiated_hold(), ms(loop.max_timer_lateness()), ms(loop.max_stall()), ms(st.max_slice),
            (unsigned long long)st.max_slice_msgs, (unsigned long long)st.max_slice_prefixes,
            ms(st.max_keepalive_gap), (unsigned long long)st.keepalives_out);
        std::fputs(json, stdout);
        std::fflush(stdout);
        if (!opt.report.empty()) std::ofstream(opt.report, std::ios::app) << json;
    };
    for (auto& s : sessions) {
        // The report is written at exit, so keepalive gaps that span the end of
        // the burst are included.
        s->on_end_of_rib = [&](Session&) {
            if (opt.exit_on_eor) loop.add_timer(seconds(opt.linger), [&] { loop.stop(); });
        };
    }

    int lfd = -1;
    if (opt.listen_port) {
        lfd = listen_on(opt.listen_port, opt.local_addr);
        loop.add_fd(lfd, EPOLLIN, [&](uint32_t) {
            sockaddr_in sa{};
            socklen_t sl = sizeof sa;
            int fd = accept4(lfd, reinterpret_cast<sockaddr*>(&sa), &sl, SOCK_CLOEXEC);
            if (fd < 0) return;
            uint32_t from = ntohl(sa.sin_addr.s_addr);
            for (auto& s : sessions)
                if (s->config().peer_addr == from && s->accept(fd)) return;
            std::fprintf(stderr, "rejecting connection from %s\n", ip_str(from).c_str());
            close(fd);
        });
    }

    // Ctrl-C / SIGTERM: leave the loop cleanly so the RIB can be dumped.
    sigset_t mask;
    sigemptyset(&mask);
    sigaddset(&mask, SIGINT);
    sigaddset(&mask, SIGTERM);
    sigprocmask(SIG_BLOCK, &mask, nullptr);
    int sfd = signalfd(-1, &mask, SFD_NONBLOCK | SFD_CLOEXEC);
    loop.add_fd(sfd, EPOLLIN, [&](uint32_t) { loop.stop(); });

    std::function<void()> print_stats = [&] {
        std::fprintf(stderr, "[stats] prefixes=%zu paths=%zu attr_sets=%zu heap=%.1fMB rss=%.1fMB",
                     rib.prefix_count(), rib.path_count(), rib.pool().live_sets(),
                     mb(heap_in_use() - heap_at_start), mb(rss_bytes()));
        if (fib)
            std::fprintf(stderr, " fib_sent=%llu fib_acked=%llu ack_overflows=%llu fib_err=%llu%s%s",
                         (unsigned long long)fib->sent(), (unsigned long long)fib->acked(),
                         (unsigned long long)fib->ack_overflows(),
                         (unsigned long long)fib->errors(), fib->errors() ? " last=" : "",
                         fib->last_error().c_str());
        std::fputc('\n', stderr);
        loop.add_timer(seconds(opt.stats_interval), print_stats);
    };
    if (opt.stats_interval > 0) loop.add_timer(seconds(opt.stats_interval), print_stats);

    for (auto& s : sessions) s->start();
    loop.run();

    for (auto& s : sessions)
        if (s->stats().eor_seen) write_report(*s);
    if (fib) fib->drain();
    if (!opt.dump_rib.empty()) {
        std::ofstream out(opt.dump_rib);
        rib.for_each_best([&](const Prefix& p, const Path& path) {
            out << p.str() << " via " << ip_str(path.attrs->next_hop) << " path ["
                << path.attrs->as_path_str() << "]\n";
        });
        std::fprintf(stderr, "wrote %zu best paths to %s\n", rib.prefix_count(),
                     opt.dump_rib.c_str());
    }
    sessions.clear();
    if (lfd >= 0) close(lfd);
    return 0;
}
