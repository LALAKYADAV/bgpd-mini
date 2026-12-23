// One BGP session with one peer: the RFC 4271 finite state machine.
//
//   Idle -> Connect -> OpenSent -> OpenConfirm -> Established
//     ^        |          |            |              |
//     +--------+----------+------------+--------------+  (any error: NOTIFICATION, close)
//
// "Active" is used here for "waiting for the peer to connect to us" (passive
// mode) or "waiting to retry the connection".
#pragma once

#include <chrono>
#include <cstdint>
#include <functional>
#include <string>
#include <vector>

#include "event_loop.hpp"
#include "framer.hpp"
#include "rib.hpp"

namespace bgp {

enum class State { Idle, Connect, Active, OpenSent, OpenConfirm, Established };
const char* state_str(State s);

struct SessionConfig {
    uint32_t local_as = 0;
    uint32_t router_id = 0;
    uint32_t local_addr = 0;  // source address to bind (0 = let the kernel choose)
    uint32_t peer_addr = 0;
    uint16_t peer_port = 179;
    uint32_t peer_as = 0;     // expected peer AS (0 = accept any)
    uint16_t hold_time = 90;
    bool passive = false;     // wait for the peer to connect instead of connecting
    std::vector<Prefix> announce;
    // How much work one event-loop iteration may do before yielding so timers
    // can run. A time budget is the right bound: UPDATEs carry 1 to ~1000
    // prefixes, so a message count says little about how long a slice takes.
    // Both 0 = unbounded (process everything that has arrived).
    std::chrono::microseconds slice_budget{5000};
    size_t max_msgs_per_slice = 0;  // optional count bound (kept for comparison)
    std::chrono::seconds connect_retry{5};
    // Benchmark only: busy-wait this long per installed prefix, to model the
    // per-route cost of programming a hardware forwarding table. 0 = off.
    std::chrono::microseconds simulate_fib_cost{0};
};

struct SessionStats {
    uint64_t bytes_in = 0, msgs_in = 0, updates_in = 0;
    uint64_t prefixes_announced = 0, prefixes_withdrawn = 0, looped = 0;
    uint64_t keepalives_out = 0;
    Clock::time_point established_at{}, first_update_at{}, eor_at{};
    bool eor_seen = false;
    Clock::time_point last_keepalive_out{};
    Clock::duration max_keepalive_gap{};  // worst interval between our KEEPALIVEs
    // The single slowest process_messages() slice, and what it contained.
    Clock::duration max_slice{};
    uint64_t max_slice_msgs = 0, max_slice_prefixes = 0;
};

class Session {
public:
    Session(EventLoop& loop, Rib& rib, SessionConfig cfg);
    ~Session();
    Session(const Session&) = delete;
    Session& operator=(const Session&) = delete;

    void start();
    // Passive side: hands over an accepted connection. Returns false (and the
    // caller closes fd) if we are not in a state to accept one.
    bool accept(int fd);

    State state() const { return state_; }
    const SessionConfig& config() const { return cfg_; }
    const SessionStats& stats() const { return stats_; }
    uint32_t peer_id() const { return peer_id_; }
    uint16_t negotiated_hold() const { return hold_; }

    std::function<void(Session&)> on_end_of_rib;

private:
    void set_state(State s);
    void connect_now();
    void on_io(uint32_t events);
    void on_connected();
    void on_readable();
    void process_messages();
    bool bounded() const { return cfg_.slice_budget.count() || cfg_.max_msgs_per_slice; }
    bool handle(const Frame& f);  // false = session was closed
    bool handle_open(const Frame& f);
    bool handle_update(const Frame& f);
    void send(const std::vector<uint8_t>& msg);
    void flush();
    void send_keepalive();
    void arm_hold_timer();
    void arm_keepalive_timer();
    void announce_routes();
    void notify_and_close(uint8_t code, uint8_t subcode, const std::string& why);
    void close_session(const std::string& why);
    void log(const std::string& msg) const;

    EventLoop& loop_;
    Rib& rib_;
    SessionConfig cfg_;
    uint32_t peer_id_;
    State state_ = State::Idle;
    int fd_ = -1;
    Framer framer_;
    std::vector<uint8_t> out_;  // bytes waiting to be written
    bool as4_ = false;
    uint16_t hold_ = 0;
    uint32_t local_ip_ = 0;
    EventLoop::TimerId hold_timer_ = 0, keepalive_timer_ = 0, retry_timer_ = 0;
    bool process_scheduled_ = false;
    bool reading_paused_ = false;
    uint64_t generation_ = 0;  // bumps on close, so stale deferred tasks do nothing
    SessionStats stats_;
};

}  // namespace bgp
