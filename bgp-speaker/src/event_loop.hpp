// Single-threaded epoll event loop with timers and deferred tasks.
//
// One thread, no locks: every callback runs to completion. The price is that a
// callback that runs for a long time delays everything else, including the
// keepalive timer. Long work (a full-table burst) must therefore be split into
// bounded chunks with defer(), and the loop records how late timers fire so we
// can measure whether that worked.
#pragma once

#include <chrono>
#include <cstdint>
#include <functional>
#include <map>
#include <unordered_map>
#include <vector>

namespace bgp {

using Clock = std::chrono::steady_clock;

class EventLoop {
public:
    using IoCallback = std::function<void(uint32_t events)>;
    using Task = std::function<void()>;
    using TimerId = uint64_t;

    EventLoop();
    ~EventLoop();
    EventLoop(const EventLoop&) = delete;
    EventLoop& operator=(const EventLoop&) = delete;

    void add_fd(int fd, uint32_t events, IoCallback cb);
    void modify_fd(int fd, uint32_t events);
    void remove_fd(int fd);

    TimerId add_timer(Clock::duration after, Task cb);
    void cancel_timer(TimerId id);
    // Runs `t` on the next loop iteration, after timers have been checked.
    void defer(Task t);

    void run();
    void stop() { running_ = false; }

    // Worst observed lateness of any timer (actual fire time - due time).
    Clock::duration max_timer_lateness() const { return max_late_; }
    void reset_timer_lateness() { max_late_ = Clock::duration::zero(); }
    // Longest single loop iteration (time spent in callbacks, not waiting).
    // This is the worst case for how long any timer could have been delayed.
    Clock::duration max_stall() const { return max_stall_; }

private:
    void run_due_timers();

    int ep_;
    bool running_ = false;
    std::unordered_map<int, IoCallback> fds_;
    // Ordered by due time; the id breaks ties so keys are unique.
    std::map<std::pair<Clock::time_point, TimerId>, Task> timers_;
    std::unordered_map<TimerId, Clock::time_point> timer_due_;
    TimerId next_id_ = 1;
    std::vector<Task> deferred_;
    Clock::duration max_late_{};
    Clock::duration max_stall_{};
};

}  // namespace bgp
