#include "session.hpp"

#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <cerrno>
#include <cstdio>
#include <cstring>

namespace bgp {

using namespace std::chrono;

// If the socket buffer holds more than this many unprocessed bytes we stop
// reading until we catch up. TCP flow control then slows the sender down
// instead of us buffering an unbounded amount of memory.
static constexpr size_t kPauseReadingAt = 4 * 1024 * 1024;

const char* state_str(State s) {
    switch (s) {
        case State::Idle: return "Idle";
        case State::Connect: return "Connect";
        case State::Active: return "Active";
        case State::OpenSent: return "OpenSent";
        case State::OpenConfirm: return "OpenConfirm";
        case State::Established: return "Established";
    }
    return "?";
}

Session::Session(EventLoop& loop, Rib& rib, SessionConfig cfg)
    : loop_(loop), rib_(rib), cfg_(std::move(cfg)) {
    PeerInfo pi;
    pi.addr = cfg_.peer_addr;
    pi.asn = cfg_.peer_as;
    pi.ebgp = cfg_.peer_as != cfg_.local_as;
    peer_id_ = rib_.add_peer(pi);
}

Session::~Session() {
    if (fd_ >= 0) {
        loop_.remove_fd(fd_);
        ::close(fd_);
    }
    loop_.cancel_timer(hold_timer_);
    loop_.cancel_timer(keepalive_timer_);
    loop_.cancel_timer(retry_timer_);
}

void Session::log(const std::string& msg) const {
    std::fprintf(stderr, "[peer %s] %s\n", ip_str(cfg_.peer_addr).c_str(), msg.c_str());
}

void Session::set_state(State s) {
    if (s == state_) return;
    log(std::string(state_str(state_)) + " -> " + state_str(s));
    state_ = s;
}

void Session::start() {
    if (cfg_.passive) set_state(State::Active);
    else connect_now();
}

void Session::connect_now() {
    retry_timer_ = 0;
    fd_ = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd_ < 0) {
        close_session(std::string("socket: ") + std::strerror(errno));
        return;
    }
    int one = 1;
    setsockopt(fd_, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
    if (cfg_.local_addr) {
        sockaddr_in la{};
        la.sin_family = AF_INET;
        la.sin_addr.s_addr = htonl(cfg_.local_addr);
        if (bind(fd_, reinterpret_cast<sockaddr*>(&la), sizeof la) < 0) {
            close_session(std::string("bind: ") + std::strerror(errno));
            return;
        }
    }
    sockaddr_in sa{};
    sa.sin_family = AF_INET;
    sa.sin_port = htons(cfg_.peer_port);
    sa.sin_addr.s_addr = htonl(cfg_.peer_addr);
    int rc = ::connect(fd_, reinterpret_cast<sockaddr*>(&sa), sizeof sa);
    if (rc < 0 && errno != EINPROGRESS) {
        close_session(std::string("connect: ") + std::strerror(errno));
        return;
    }
    set_state(State::Connect);
    loop_.add_fd(fd_, EPOLLOUT, [this](uint32_t ev) { on_io(ev); });
}

bool Session::accept(int fd) {
    if (state_ != State::Active && state_ != State::Idle) return false;  // collision: keep ours
    loop_.cancel_timer(retry_timer_);
    retry_timer_ = 0;
    fd_ = fd;
    int one = 1;
    setsockopt(fd_, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
    fcntl(fd_, F_SETFL, fcntl(fd_, F_GETFL) | O_NONBLOCK);
    loop_.add_fd(fd_, EPOLLIN, [this](uint32_t ev) { on_io(ev); });
    on_connected();
    return true;
}

void Session::on_io(uint32_t ev) {
    if (state_ == State::Connect) {
        int soerr = 0;
        socklen_t sl = sizeof soerr;
        getsockopt(fd_, SOL_SOCKET, SO_ERROR, &soerr, &sl);
        if (soerr) {
            close_session(std::string("connect: ") + std::strerror(soerr));
            return;
        }
        loop_.modify_fd(fd_, EPOLLIN);
        on_connected();
        return;
    }
    if (ev & EPOLLOUT) flush();
    if (fd_ >= 0 && (ev & (EPOLLIN | EPOLLHUP | EPOLLERR))) on_readable();
}

void Session::on_connected() {
    sockaddr_in la{};
    socklen_t ll = sizeof la;
    getsockname(fd_, reinterpret_cast<sockaddr*>(&la), &ll);
    local_ip_ = ntohl(la.sin_addr.s_addr);

    OpenMsg open;
    open.my_as = cfg_.local_as;
    open.hold_time = cfg_.hold_time;
    open.bgp_id = cfg_.router_id;
    set_state(State::OpenSent);
    send(encode_open(open));
    // RFC 4271 suggests a large hold time (4 minutes) until OPENs are exchanged.
    hold_ = 240;
    arm_hold_timer();
}

void Session::on_readable() {
    size_t got = 0;
    uint8_t buf[64 * 1024];
    for (;;) {
        // Bounded mode: stop after a few chunks so one busy socket can't keep us
        // in this loop forever. Unlimited mode: drain everything available.
        if (bounded() && got >= 4 * sizeof buf) break;
        ssize_t n = ::read(fd_, buf, sizeof buf);
        if (n > 0) {
            framer_.feed(buf, static_cast<size_t>(n));
            got += static_cast<size_t>(n);
            stats_.bytes_in += static_cast<uint64_t>(n);
            continue;
        }
        if (n == 0) {
            close_session("peer closed the connection");
            return;
        }
        if (errno == EINTR) continue;
        if (errno == EAGAIN || errno == EWOULDBLOCK) break;
        close_session(std::string("read: ") + std::strerror(errno));
        return;
    }
    if (bounded() && framer_.buffered() > kPauseReadingAt && !reading_paused_) {
        reading_paused_ = true;
        loop_.modify_fd(fd_, out_.empty() ? 0u : uint32_t(EPOLLOUT));
    }
    // If a continuation is already queued, just buffer: that task will process
    // these bytes. Processing here too would run two slices per iteration.
    if (!process_scheduled_) process_messages();
}

void Session::process_messages() {
    size_t done = 0;
    const auto slice_start = Clock::now();
    const uint64_t prefixes_before = stats_.prefixes_announced;
    const auto deadline = slice_start + cfg_.slice_budget;
    while (fd_ >= 0) {
        if (cfg_.max_msgs_per_slice && done >= cfg_.max_msgs_per_slice) break;
        if (cfg_.slice_budget.count() && done > 0 && Clock::now() >= deadline) break;
        Frame f;
        Error e;
        auto st = framer_.next(f, e);
        if (st == Framer::Status::NeedMore) break;
        if (st == Framer::Status::Error) {
            notify_and_close(e.code, e.subcode, e.what);
            return;
        }
        ++stats_.msgs_in;
        if (!handle(f)) return;
        ++done;
    }
    if (fd_ < 0) return;
    auto took = Clock::now() - slice_start;
    if (took > stats_.max_slice) {
        stats_.max_slice = took;
        stats_.max_slice_msgs = done;
        stats_.max_slice_prefixes = stats_.prefixes_announced - prefixes_before;
    }
    if (framer_.has_complete_message()) {
        // More work is queued: yield to the loop (timers run first), then continue.
        // Only the deferred task clears process_scheduled_, so at most one
        // continuation is ever pending. (An earlier version cleared it at the
        // top of process_messages(); continuations then piled up and one loop
        // iteration ran dozens of slices back to back - a 258 ms stall.)
        if (!process_scheduled_) {
            process_scheduled_ = true;
            uint64_t gen = generation_;
            loop_.defer([this, gen] {
                if (gen != generation_) return;
                process_scheduled_ = false;
                process_messages();
            });
        }
    } else if (reading_paused_) {
        reading_paused_ = false;
        loop_.modify_fd(fd_, EPOLLIN | (out_.empty() ? 0u : uint32_t(EPOLLOUT)));
    }
}

bool Session::handle(const Frame& f) {
    // Any OPEN, UPDATE or KEEPALIVE proves the peer is alive.
    if (f.type != MsgType::Notification && state_ >= State::OpenConfirm) arm_hold_timer();

    switch (f.type) {
        case MsgType::Open:
            if (state_ != State::OpenSent) {
                notify_and_close(err::kFsm, 0, "unexpected OPEN");
                return false;
            }
            return handle_open(f);
        case MsgType::Keepalive:
            if (state_ == State::OpenConfirm) {
                set_state(State::Established);
                stats_.established_at = Clock::now();
                announce_routes();
            } else if (state_ != State::Established) {
                notify_and_close(err::kFsm, 0, "unexpected KEEPALIVE");
                return false;
            }
            return true;
        case MsgType::Update:
            if (state_ != State::Established) {
                notify_and_close(err::kFsm, 0, "UPDATE before Established");
                return false;
            }
            return handle_update(f);
        case MsgType::Notification: {
            NotificationMsg n;
            Error e;
            decode_notification(f.body, f.body_len, n, e);
            close_session(std::string("received NOTIFICATION: ") +
                          notification_str(n.code, n.subcode) + " (" + std::to_string(n.code) +
                          "/" + std::to_string(n.subcode) + ")");
            return false;
        }
    }
    return true;
}

bool Session::handle_open(const Frame& f) {
    OpenMsg o;
    Error e;
    if (!decode_open(f.body, f.body_len, o, e)) {
        notify_and_close(e.code, e.subcode, e.what);
        return false;
    }
    if (cfg_.peer_as && o.my_as != cfg_.peer_as) {
        notify_and_close(err::kOpen, err::kBadPeerAs,
                         "peer AS " + std::to_string(o.my_as) + ", expected " +
                             std::to_string(cfg_.peer_as));
        return false;
    }
    if (o.bgp_id == cfg_.router_id) {
        notify_and_close(err::kOpen, err::kBadBgpId, "peer uses our router ID");
        return false;
    }
    as4_ = o.cap_as4;
    // Negotiated hold time is the smaller of the two; 0 disables keepalives.
    hold_ = std::min(cfg_.hold_time, o.hold_time);

    PeerInfo pi;
    pi.addr = cfg_.peer_addr;
    pi.router_id = o.bgp_id;
    pi.asn = o.my_as;
    pi.ebgp = o.my_as != cfg_.local_as;
    rib_.set_peer(peer_id_, pi);

    log("OPEN from AS" + std::to_string(o.my_as) + " id " + ip_str(o.bgp_id) + ", hold " +
        std::to_string(hold_) + "s, 4-byte AS " + (as4_ ? "yes" : "no"));
    send_keepalive();
    set_state(State::OpenConfirm);
    arm_hold_timer();
    arm_keepalive_timer();
    return true;
}

bool Session::handle_update(const Frame& f) {
    UpdateMsg u;
    Error e;
    if (!decode_update(f.body, f.body_len, as4_, u, e)) {
        // RFC 7606 would allow "treat-as-withdraw" for many attribute errors;
        // we take the strict RFC 4271 path and reset the session.
        notify_and_close(e.code, e.subcode, e.what);
        return false;
    }
    auto now = Clock::now();
    if (stats_.updates_in++ == 0) stats_.first_update_at = now;

    for (const auto& p : u.withdrawn) rib_.withdraw(peer_id_, p);
    stats_.prefixes_withdrawn += u.withdrawn.size();

    if (!u.nlri.empty()) {
        bool ebgp = cfg_.peer_as != cfg_.local_as;
        if (ebgp && u.attrs.contains_as(cfg_.local_as)) {
            // Our own AS in the path = routing loop. Ignore (treat as withdraw).
            for (const auto& p : u.nlri) rib_.withdraw(peer_id_, p);
            stats_.looped += u.nlri.size();
        } else {
            AttrPool& pool = rib_.pool();
            // With interning, one lookup serves every prefix in this UPDATE.
            // Without it, each prefix gets its own copy (the naive design).
            AttrRef shared = pool.interning() ? pool.intern(u.attrs) : AttrRef();
            for (const auto& p : u.nlri) {
                rib_.update(peer_id_, p, pool.interning() ? shared : pool.intern(u.attrs));
                if (cfg_.simulate_fib_cost.count()) {
                    auto until = Clock::now() + cfg_.simulate_fib_cost;
                    while (Clock::now() < until) {
                    }
                }
            }
        }
        stats_.prefixes_announced += u.nlri.size();
    }

    if (u.is_end_of_rib() && !stats_.eor_seen) {
        stats_.eor_seen = true;
        stats_.eor_at = now;
        log("End-of-RIB received: " + std::to_string(rib_.prefix_count()) + " prefixes");
        if (on_end_of_rib) on_end_of_rib(*this);
    }
    return true;
}

void Session::announce_routes() {
    if (cfg_.announce.empty()) return;
    PathAttrs a;
    a.origin = Origin::Igp;
    bool ebgp = cfg_.peer_as != cfg_.local_as;
    if (ebgp) a.as_path.push_back({AsPathSegment::kSequence, {cfg_.local_as}});
    else a.local_pref = 100;
    a.next_hop = local_ip_;  // "next-hop-self": reach these prefixes through us
    for (auto& msg : encode_announcements(a, cfg_.announce, as4_)) send(msg);
    send(encode_end_of_rib());
    log("announced " + std::to_string(cfg_.announce.size()) + " prefix(es)");
}

void Session::send(const std::vector<uint8_t>& msg) {
    out_.insert(out_.end(), msg.begin(), msg.end());
    flush();
}

void Session::flush() {
    while (fd_ >= 0 && !out_.empty()) {
        ssize_t n = ::send(fd_, out_.data(), out_.size(), MSG_NOSIGNAL);
        if (n > 0) {
            out_.erase(out_.begin(), out_.begin() + n);
            continue;
        }
        if (n < 0 && errno == EINTR) continue;
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) break;
        // Don't close from inside flush (callers may be mid-processing); the
        // read side will see the error or EOF and close the session.
        out_.clear();
        return;
    }
    if (fd_ >= 0 && state_ != State::Connect)
        loop_.modify_fd(fd_, (reading_paused_ ? 0u : uint32_t(EPOLLIN)) | (out_.empty() ? 0u : uint32_t(EPOLLOUT)));
}

void Session::send_keepalive() {
    auto now = Clock::now();
    if (stats_.keepalives_out > 0 && state_ == State::Established) {
        auto gap = now - stats_.last_keepalive_out;
        if (gap > stats_.max_keepalive_gap) stats_.max_keepalive_gap = gap;
    }
    stats_.last_keepalive_out = now;
    ++stats_.keepalives_out;
    send(encode_keepalive());
}

void Session::arm_hold_timer() {
    loop_.cancel_timer(hold_timer_);
    hold_timer_ = 0;
    if (hold_ == 0) return;
    hold_timer_ = loop_.add_timer(seconds(hold_), [this] {
        hold_timer_ = 0;
        notify_and_close(err::kHoldTimer, 0, "hold timer expired");
    });
}

void Session::arm_keepalive_timer() {
    loop_.cancel_timer(keepalive_timer_);
    keepalive_timer_ = 0;
    if (hold_ == 0) return;
    // KEEPALIVE every hold/3, the usual ratio (90s hold -> 30s keepalive).
    keepalive_timer_ = loop_.add_timer(milliseconds(hold_ * 1000 / 3), [this] {
        keepalive_timer_ = 0;
        send_keepalive();
        arm_keepalive_timer();
    });
}

void Session::notify_and_close(uint8_t code, uint8_t subcode, const std::string& why) {
    if (fd_ >= 0 && state_ != State::Connect) {
        NotificationMsg n{code, subcode, {}};
        auto msg = encode_notification(n);
        ::send(fd_, msg.data(), msg.size(), MSG_NOSIGNAL);  // best effort
    }
    close_session(std::string("sent NOTIFICATION ") + std::to_string(code) + "/" +
                  std::to_string(subcode) + ": " + why);
}

void Session::close_session(const std::string& why) {
    log("closing: " + why);
    ++generation_;
    if (fd_ >= 0) {
        loop_.remove_fd(fd_);
        ::close(fd_);
        fd_ = -1;
    }
    loop_.cancel_timer(hold_timer_);
    loop_.cancel_timer(keepalive_timer_);
    hold_timer_ = keepalive_timer_ = 0;
    framer_ = Framer();
    out_.clear();
    reading_paused_ = false;
    process_scheduled_ = false;
    if (state_ == State::Established) {
        size_t n = rib_.drop_peer(peer_id_);
        log("removed " + std::to_string(n) + " routes learned from this peer");
    }
    set_state(cfg_.passive ? State::Active : State::Idle);
    if (!cfg_.passive && retry_timer_ == 0) {
        retry_timer_ = loop_.add_timer(cfg_.connect_retry, [this] { connect_now(); });
    }
}

}  // namespace bgp
