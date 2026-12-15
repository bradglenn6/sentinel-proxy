// SPDX-License-Identifier: GPL-2.0 OR Apache-2.0
#include <linux/bpf.h>
#include <linux/errno.h>
#include <linux/in.h>
#include <linux/types.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_endian.h>

char LICENSE[] SEC("license") = "Dual Apache-2.0/GPL";

#define AF_INET_VAL  2
#define AF_VSOCK_VAL 40
#define EVENT_LSM_EGRESS_DENIED 2

struct lpm_ipv4_key {
    __u32 prefixlen;
    __u32 ip;
};

struct kernel_threat_event {
    __u64 timestamp_ns;
    __u32 event_type;
    __u32 action;
    __u32 src_ip;
    __u32 dst_ip;
    __u16 dst_port;
    __u16 rule_id;
    __u32 pid;
};

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 256);
    __type(key, __u32);
    __type(value, __u8);
} sentinel_pids SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LPM_TRIE);
    __uint(max_entries, 1024);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, struct lpm_ipv4_key);
    __type(value, __u8);
} egress_allowlist SEC(".maps");
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 256 * 1024);
} lsm_ringbuf SEC(".maps");

SEC("lsm/socket_connect")
int BPF_PROG(sentinel_socket_connect, struct socket *sock, struct sockaddr *address, int addrlen, int ret) {
    if (ret != 0)
        return ret;

    __u32 tgid = (__u32)(bpf_get_current_pid_tgid() >> 32);
    if (!bpf_map_lookup_elem(&sentinel_pids, &tgid))
        return 0;

    __u16 family = 0;
    bpf_probe_read_kernel(&family, sizeof(family), address);

    if (family == AF_VSOCK_VAL)
        return 0;

    if (family == AF_INET_VAL && addrlen >= (int)sizeof(struct sockaddr_in)) {
        struct sockaddr_in sin = {};
        bpf_probe_read_kernel(&sin, sizeof(sin), address);

        __u32 dst_host = bpf_ntohl(sin.sin_addr.s_addr);
        if ((dst_host & 0xFF000000) == 0x7F000000)
            return 0;

        struct lpm_ipv4_key key = {
            .prefixlen = 32,
            .ip = sin.sin_addr.s_addr,
        };

        if (bpf_map_lookup_elem(&egress_allowlist, &key))
            return 0;

        struct kernel_threat_event *ev =
            bpf_ringbuf_reserve(&lsm_ringbuf, sizeof(*ev), 0);
        if (ev) {
            ev->timestamp_ns = bpf_ktime_get_ns();
            ev->event_type = EVENT_LSM_EGRESS_DENIED;
            ev->action = 1;
            ev->src_ip = 0;
            ev->dst_ip = sin.sin_addr.s_addr;
            ev->dst_port = bpf_ntohs(sin.sin_port);
            ev->rule_id = 202;
            ev->pid = tgid;
            bpf_ringbuf_submit(ev, 0);
        }
        return -EPERM;
    }

    return 0;
}
