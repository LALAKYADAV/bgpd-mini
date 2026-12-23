#include "fib.hpp"

#include <arpa/inet.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <sys/socket.h>
#include <unistd.h>

#include <cerrno>
#include <cstring>
#include <stdexcept>

namespace bgp {

Fib::Fib() {
    fd_ = socket(AF_NETLINK, SOCK_RAW | SOCK_NONBLOCK | SOCK_CLOEXEC, NETLINK_ROUTE);
    if (fd_ < 0) throw std::runtime_error(std::string("netlink socket: ") + strerror(errno));
    sockaddr_nl sa{};
    sa.nl_family = AF_NETLINK;
    if (bind(fd_, reinterpret_cast<sockaddr*>(&sa), sizeof sa) < 0)
        throw std::runtime_error(std::string("netlink bind: ") + strerror(errno));
    // A full table can queue many acks; give the receive buffer some room.
    int rcv = 8 * 1024 * 1024;
    setsockopt(fd_, SOL_SOCKET, SO_RCVBUF, &rcv, sizeof rcv);
}

Fib::~Fib() {
    if (fd_ >= 0) close(fd_);
}

static void add_attr(nlmsghdr* n, int type, const void* data, size_t len) {
    auto* rta = reinterpret_cast<rtattr*>(reinterpret_cast<char*>(n) + NLMSG_ALIGN(n->nlmsg_len));
    rta->rta_type = static_cast<unsigned short>(type);
    rta->rta_len = static_cast<unsigned short>(RTA_LENGTH(len));
    std::memcpy(RTA_DATA(rta), data, len);
    n->nlmsg_len = NLMSG_ALIGN(n->nlmsg_len) + RTA_ALIGN(rta->rta_len);
}

void Fib::request(int type, int flags, const Prefix& p, uint32_t next_hop) {
    struct {
        nlmsghdr n;
        rtmsg r;
        char attrs[64];
    } req{};
    req.n.nlmsg_len = NLMSG_LENGTH(sizeof(rtmsg));
    req.n.nlmsg_type = static_cast<uint16_t>(type);
    req.n.nlmsg_flags = static_cast<uint16_t>(NLM_F_REQUEST | NLM_F_ACK | flags);
    req.n.nlmsg_seq = seq_++;
    req.r.rtm_family = AF_INET;
    req.r.rtm_dst_len = p.len;
    req.r.rtm_table = RT_TABLE_MAIN;
    req.r.rtm_protocol = RTPROT_BGP;
    req.r.rtm_scope = RT_SCOPE_UNIVERSE;
    req.r.rtm_type = RTN_UNICAST;
    uint32_t dst = htonl(p.addr);
    add_attr(&req.n, RTA_DST, &dst, 4);
    if (next_hop) {
        uint32_t gw = htonl(next_hop);
        add_attr(&req.n, RTA_GATEWAY, &gw, 4);
    }
    if (::send(fd_, &req, req.n.nlmsg_len, 0) < 0) {
        ++errors_;
        last_error_ = std::string("send: ") + strerror(errno);
        return;
    }
    ++sent_;
}

void Fib::install(const Prefix& p, uint32_t next_hop) {
    request(RTM_NEWROUTE, NLM_F_CREATE | NLM_F_REPLACE, p, next_hop);
}

void Fib::remove(const Prefix& p) { request(RTM_DELROUTE, 0, p, 0); }

void Fib::drain() {
    alignas(nlmsghdr) char buf[32768];
    for (;;) {
        ssize_t n = recv(fd_, buf, sizeof buf, 0);
        if (n < 0 && errno == ENOBUFS) {  // acks were dropped; keep reading
            ++ack_overflows_;
            continue;
        }
        if (n <= 0) return;  // EAGAIN: nothing more for now
        int len = static_cast<int>(n);
        for (auto* h = reinterpret_cast<nlmsghdr*>(buf); NLMSG_OK(h, len); h = NLMSG_NEXT(h, len)) {
            if (h->nlmsg_type != NLMSG_ERROR) continue;
            auto* e = static_cast<nlmsgerr*>(NLMSG_DATA(h));
            if (e->error == 0) {
                ++acked_;
            } else {
                ++errors_;
                last_error_ = strerror(-e->error);
            }
        }
    }
}

}  // namespace bgp
