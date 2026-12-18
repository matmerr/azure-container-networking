// SPDX-License-Identifier: Apache-2.0
// Ephemeral startup self-check; never attached or pinned.
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

struct calibration {
    __u64 owner, current;
    __u64 ancestors[128];
};
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY); __uint(max_entries, 1);
    __type(key, __u32); __type(value, struct calibration);
} calibration SEC(".maps");

SEC("cgroup_skb/egress")
int inspect_socket(struct __sk_buff *skb)
{
    __u32 zero = 0;
    struct calibration *value = bpf_map_lookup_elem(&calibration, &zero);
    if (!value)
        return 0;
    value->owner = bpf_skb_cgroup_id(skb);
    value->current = bpf_get_current_cgroup_id();
#pragma clang loop unroll(disable)
    for (int level = 0; level < 128; level++)
        value->ancestors[level] = bpf_skb_ancestor_cgroup_id(skb, level);
    return 1;
}
char LICENSE[] SEC("license") = "GPL";
