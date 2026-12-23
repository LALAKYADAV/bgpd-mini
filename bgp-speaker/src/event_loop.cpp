#include "event_loop.hpp"

#include <sys/epoll.h>
#include <unistd.h>

#include <cerrno>
#include <cstdio>
#include <stdexcept>

namespace bgp {

EventLoop::EventLoop() : ep_(epoll_create1(EPOLL_CLOEXEC)) {
    if (ep_ < 0) throw std::runtime_error("epoll_create1 failed");
}

EventLoop::~EventLoop() { close(ep_); }

void EventLoop::add_fd(int fd, uint32_t events, IoCallback cb) {
    epoll_event ev{};
    ev.events = events;
    ev.data.fd = fd;
    if (epoll_ctl(ep_, EPOLL_CTL_ADD, fd, &ev) < 0) throw std::runtime_error("epoll_ctl ADD");
    fds_[fd] = std::move(cb);
}

void EventLoop::modify_fd(int fd, uint32_t events) {
    epoll_event ev{};
    ev.events = events;
    ev.data.fd = fd;
    epoll_ctl(ep_, EPOLL_CTL_MOD, fd, &ev);
}

void EventLoop::remove_fd(int fd) {
    epoll_ctl(ep_, EPOLL_CTL_DEL, fd, nullptr);
    fds_.erase(fd);
}

EventLoop::TimerId EventLoop::add_timer(Clock::duration after, Task cb) {
    TimerId id = next_id_++;
    auto due = Clock::now() + after;
    timers_.emplace(std::make_pair(due, id), std::move(cb));
    timer_due_[id] = due;
    return id;
}

void EventLoop::cancel_timer(TimerId id) {
    auto it = timer_due_.find(id);
    if (it == timer_due_.end()) return;
    timers_.erase({it->second, id});
    timer_due_.erase(it);
}

void EventLoop::defer(Task t) { deferred_.push_back(std::move(t)); }

void EventLoop::run_due_timers() {
    auto now = Clock::now();
    while (!timers_.empty() && timers_.begin()->first.first <= now) {
        auto node = timers_.extract(timers_.begin());
        timer_due_.erase(node.key().second);
        auto late = now - node.key().first;
        if (late > max_late_) max_late_ = late;
        node.mapped()();  // may add/cancel timers; safe since we re-check begin()
    }
}

void EventLoop::run() {
    running_ = true;
    epoll_event events[64];
    while (running_) {
        int timeout_ms = -1;
        if (!deferred_.empty()) {
            timeout_ms = 0;
        } else if (!timers_.empty()) {
            auto wait = timers_.begin()->first.first - Clock::now();
            // Round up so we don't wake a fraction of a millisecond early and spin.
            auto ms = std::chrono::ceil<std::chrono::milliseconds>(wait).count();
            timeout_ms = ms < 0 ? 0 : static_cast<int>(ms);
        }
        int n = epoll_wait(ep_, events, 64, timeout_ms);
        if (n < 0 && errno != EINTR) {
            std::perror("epoll_wait");
            return;
        }
        const auto busy_start = Clock::now();
        for (int i = 0; i < n; ++i) {
            auto it = fds_.find(events[i].data.fd);
            if (it == fds_.end()) continue;  // removed by an earlier callback
            auto cb = it->second;            // copy: the callback may remove itself
            cb(events[i].events);
        }
        run_due_timers();
        std::vector<Task> tasks;
        tasks.swap(deferred_);
        for (auto& t : tasks) t();
        auto busy = Clock::now() - busy_start;
        if (busy > max_stall_) max_stall_ = busy;
    }
}

}  // namespace bgp
