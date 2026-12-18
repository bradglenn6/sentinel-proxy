#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 4096);
    __type(key, __u64);
    __type(value, __u8);
} tracked_cgroups SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 4096);
    __type(key, __u64);
    __type(value, __u64);
} exec_counts SEC(".maps");

SEC("tracepoint/sched/sched_process_exec")
int count_runner_process_exec(void *context)
{
    (void)context;
    __u64 cgroup_id = bpf_get_current_cgroup_id();
    __u8 *tracked = bpf_map_lookup_elem(&tracked_cgroups, &cgroup_id);
    if (!tracked)
        return 0;

    __u64 *count = bpf_map_lookup_elem(&exec_counts, &cgroup_id);
    if (!count) {
        __u64 initial_count = 0;
        bpf_map_update_elem(&exec_counts, &cgroup_id, &initial_count, BPF_NOEXIST);
        count = bpf_map_lookup_elem(&exec_counts, &cgroup_id);
    }
    if (count)
        __sync_fetch_and_add(count, 1);
    return 0;
}

char LICENSE[] SEC("license") = "GPL";
