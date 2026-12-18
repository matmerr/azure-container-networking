// SPDX-License-Identifier: Apache-2.0
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>

struct sk_buff { unsigned int len; } __attribute__((preserve_access_index));
struct nf_hook_state;
struct bpf_nf_ctx {
    const struct nf_hook_state *state;
    struct sk_buff *skb;
};
extern int bpf_dynptr_from_skb(struct sk_buff *skb, __u64 flags,
                             struct bpf_dynptr *ptr) __ksym;

SEC("netfilter")
int netfilter_probe(struct bpf_nf_ctx *ctx)
{
    struct bpf_dynptr ptr;
    __u8 version;
    if (bpf_dynptr_from_skb(ctx->skb, 0, &ptr) ||
        bpf_dynptr_read(&version, 1, &ptr, 0, 0))
        return 0;
    return ctx->skb->len && version ? 1 : 0;
}
char LICENSE[] SEC("license") = "GPL";
