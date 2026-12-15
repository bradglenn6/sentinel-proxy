// SPDX-License-Identifier: GPL-2.0 OR Apache-2.0
#include <linux/bpf.h>
#include <linux/types.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

char LICENSE[] SEC("license") = "Dual Apache-2.0/GPL";

#define EVENT_SOCKMAP_SECRET_LEAK 1

struct sock_key {
    __u64 conn_id;
    __u32 direction; // 0 = ingress->upstream, 1 = upstream->ingress
    __u32 pad;
};

// Matches 32-byte ThreatEvent wire layout for direct SIEM forwarding
struct kernel_threat_event {
    __u64 timestamp_ns;
    __u32 event_type;
    __u32 action;      // 1 = DROPPED
    __u32 src_ip;
    __u32 dst_ip;
    __u16 dst_port;
    __u16 rule_id;
    __u32 pid;
};

struct {
    __uint(type, BPF_MAP_TYPE_SOCKHASH);
    __uint(max_entries, 16384);
    __type(key, struct sock_key);
    __type(value, __u64);
} sentinel_sockhash SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 256 * 1024); // 256 KiB lock-free ring buffer
} siem_ringbuf SEC(".maps");

static __always_inline int contains_secret_prefix(const char *buf, __u32 len) {
    // Bounded scan of first 256 bytes of sk_msg linear data to satisfy BPF verifier
    #pragma clang loop unroll(disable)
    for (int i = 0; i < 252; i++) {
        if ((__u32)(i + 4) > len)
            break;
        // Detect OpenAI/Anthropic/Sentinel secret token prefixes ("sk-s", "AIza")
        if (buf[i] == 's' && buf[i + 1] == 'k' && buf[i + 2] == '-' && buf[i + 3] == 's')
            return 1;
        if (buf[i] == 'A' && buf[i + 1] == 'I' && buf[i + 2] == 'z' && buf[i + 3] == 'a')
            return 1;
    }
    return 0;
}

SEC("sk_msg")
int sentinel_sk_msg_verdict(struct sk_msg_md *msg) {
    void *data = (void *)(long)msg->data;
    void *data_end = (void *)(long)msg->data_end;
    __u32 len = (__u32)(data_end - data);

    if (len >= 4 && contains_secret_prefix((const char *)data, len)) {
        struct kernel_threat_event *ev =
            bpf_ringbuf_reserve(&siem_ringbuf, sizeof(*ev), 0);
        if (ev) {
            ev->timestamp_ns = bpf_ktime_get_ns();
            ev->event_type = EVENT_SOCKMAP_SECRET_LEAK;
            ev->action = 1;
            ev->src_ip = msg->local_ip4;
            ev->dst_ip = msg->remote_ip4;
            ev->dst_port = (__u16)bpf_ntohl(msg->remote_port);
            ev->rule_id = 101;
            ev->pid = (__u32)(bpf_get_current_pid_tgid() >> 32);
            bpf_ringbuf_submit(ev, 0);
        }
        return SK_DROP;
    }

    // Redirect spliced socket traffic kernel-to-kernel without userspace copy
    struct sock_key peer_key = {
        .conn_id = ((__u64)msg->local_port << 32) | bpf_ntohl(msg->remote_port),
        .direction = 1,
        .pad = 0,
    };

    long ret = bpf_msg_redirect_hash(msg, &sentinel_sockhash, &peer_key, BPF_F_INGRESS);
    return (ret == SK_PASS) ? SK_PASS : SK_PASS;
}