// Installs best paths into the Linux kernel routing table over Netlink
// (the same interface `ip route` uses). Routes are tagged "proto bgp" (186),
// so `ip route show proto bgp` lists exactly the routes we installed.
//
// Needs CAP_NET_ADMIN: run as root, or inside a network namespace created with
// `unshare -rn` (see lab/run_interop.sh).
#pragma once

#include <cstdint>
#include <string>

#include "message.hpp"

namespace bgp {

class Fib {
public:
    Fib();
    ~Fib();
    Fib(const Fib&) = delete;
    Fib& operator=(const Fib&) = delete;

    int fd() const { return fd_; }
    void install(const Prefix& p, uint32_t next_hop);
    void remove(const Prefix& p);
    // Reads kernel acknowledgements; call when fd() is readable.
    void drain();

    uint64_t sent() const { return sent_; }
    uint64_t acked() const { return acked_; }
    uint64_t errors() const { return errors_; }
    // Times the kernel dropped acks because our receive buffer was full
    // (ENOBUFS). The routes themselves were still processed.
    uint64_t ack_overflows() const { return ack_overflows_; }
    const std::string& last_error() const { return last_error_; }

private:
    void request(int type, int flags, const Prefix& p, uint32_t next_hop);
    int fd_ = -1;
    uint32_t seq_ = 1;
    uint64_t sent_ = 0, acked_ = 0, errors_ = 0, ack_overflows_ = 0;
    std::string last_error_;
};

}  // namespace bgp
