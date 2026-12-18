// SPDX-License-Identifier: Apache-2.0
// Regenerate with `go generate ./internal/datapath`.
#include <linux/bpf.h>
#include <linux/in.h>
#include <linux/in6.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_core_read.h>

struct sk_buff { unsigned int len; } __attribute__((preserve_access_index));
struct nf_hook_state;
struct bpf_nf_ctx {
    const struct nf_hook_state *state;
    struct sk_buff *skb;
};
extern int bpf_dynptr_from_skb(struct sk_buff *skb, __u64 flags,
                             struct bpf_dynptr *ptr) __ksym;

#define MAX_ENDPOINTS 65536
#define MAX_RULES 262144
#define MAX_RULES_PER_DIRECTION 256
#define MAX_ADDRESSES 262144
#define MAX_MEMBERS 1048576
#define MAX_PREFIXES 262144
#define MAX_NAMED_PORTS 262144
#define MAX_HOSTS 4096

struct address { __u32 family; __u8 bytes[16]; };
struct binding { __u8 uid[32]; __u64 token; };
struct endpoint { __u32 identity; __u32 class_id; __u64 token; };
struct own_key { __u64 cgroup; struct address address; __u32 pad; };
struct class { __u32 ingress_count, egress_count, ingress_isolated, egress_isolated; };
struct rule_key { __u32 class_id, direction, index; };
struct rule { __u32 group, named_port; __u16 first, last; __u8 protocol; __u8 pad[3]; };
struct member_key { __u32 group, identity; };
struct prefix_key { __u32 prefixlen, group, family; __u8 bytes[16]; };
struct named_key { __u32 identity, name, protocol; };
struct flow_key {
    __u64 cgroup;
    __u32 direction, family, protocol;
    __u8 source[16], destination[16];
    __u16 source_port, destination_port;
};
struct flow_value { __u32 generation, pad; __u64 token, expires, peer_cgroup, peer_token; };

#define HASH_MAP(name, key_type, value_type, capacity) \
struct name##_type { \
    __uint(type, BPF_MAP_TYPE_HASH); __uint(max_entries, capacity); \
    __uint(map_flags, BPF_F_NO_PREALLOC); \
    __type(key, key_type); __type(value, value_type); \
} name##_template SEC(".maps")
#define OUTER(name) \
struct { \
    __uint(type, BPF_MAP_TYPE_HASH_OF_MAPS); __uint(max_entries, 2); \
    __type(key, __u32); __array(values, struct name##_type); \
} name SEC(".maps")

HASH_MAP(endpoints, __u64, struct endpoint, MAX_ENDPOINTS);
HASH_MAP(classes, __u32, struct class, MAX_ENDPOINTS);
HASH_MAP(rules, struct rule_key, struct rule, MAX_RULES);
HASH_MAP(addresses, struct address, __u32, MAX_ADDRESSES);
HASH_MAP(members, struct member_key, __u8, MAX_MEMBERS);
struct prefixes_type {
    __uint(type, BPF_MAP_TYPE_LPM_TRIE); __uint(max_entries, MAX_PREFIXES);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, struct prefix_key); __type(value, __u8);
} prefixes_template SEC(".maps");
HASH_MAP(named_ports, struct named_key, __u16, MAX_NAMED_PORTS);
HASH_MAP(hosts, struct address, __u8, MAX_HOSTS);
HASH_MAP(own_addresses, struct own_key, __u8, MAX_ADDRESSES);
HASH_MAP(local_addresses, struct address, __u64, MAX_ADDRESSES);
OUTER(endpoints);
OUTER(classes);
OUTER(rules);
OUTER(addresses);
OUTER(members);
OUTER(prefixes);
OUTER(named_ports);
OUTER(hosts);
OUTER(own_addresses);
OUTER(local_addresses);

struct {
    __uint(type, BPF_MAP_TYPE_LPM_TRIE); __uint(max_entries, 64);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, struct prefix_key); __type(value, __u8);
} local_ranges SEC(".maps");
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY); __uint(max_entries, 1);
    __type(key, __u32); __type(value, __u32);
} schema SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH); __uint(max_entries, MAX_ENDPOINTS);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, __u64); __type(value, struct binding);
} bindings SEC(".maps");
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY); __uint(max_entries, 1);
    __type(key, __u32); __type(value, __u32);
} active SEC(".maps");
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY); __uint(max_entries, 1);
    __type(key, __u32); __type(value, __u32);
} serial SEC(".maps");
struct runtime_config {
    __u64 host_netns_cookie;
    __u8 path_contract[32];
    __u32 netfilter_ready, pad;
};
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY); __uint(max_entries, 1);
    __type(key, __u32); __type(value, struct runtime_config);
} runtime SEC(".maps");
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH); __uint(max_entries, 65536);
    __type(key, struct flow_key); __type(value, struct flow_value);
} flows SEC(".maps");

struct packet {
    struct address source, destination;
    __u16 source_port, destination_port;
    __u8 protocol, transport, new_connection;
};

struct packet_reader { void *ctx; __u32 length; int netfilter; };

// Inlining specializes the readers: netfilter cannot use skb-context helpers.
static __always_inline int read_bytes(struct packet_reader *reader, __u32 off,
                                     void *out, __u32 length)
{
    if (reader->netfilter)
        return bpf_dynptr_read(out, length, reader->ctx, off, 0);
    return bpf_skb_load_bytes(reader->ctx, off, out, length);
}

// Return 1 for policy traffic, 2 for NDP, and 0 for malformed or
// unsupported encapsulations/fragments. skb_load_bytes also handles non-linear skbs.
static __always_inline int parse_packet(struct packet_reader *reader, struct packet *p)
{
    __u8 version;
    if (read_bytes(reader, 0, &version, 1))
        return 0;
    __u32 off = 0, end = 0;
    if ((version >> 4) == 4) {
        __u8 ip[20];
        if (read_bytes(reader, off, ip, sizeof(ip)) || (ip[0] >> 4) != 4)
            return 0;
        __u32 ihl = (ip[0] & 15) * 4;
        __u32 length = ((__u16)ip[2] << 8) | ip[3];
        // IPv4 options (notably source routing) are deliberately unsupported.
        if (ihl != 20 || length < ihl || off + length > reader->length)
            return 0;
        // All IPv4 fragments are rejected, including first fragments.
        if ((((__u16)ip[6] << 8) | ip[7]) & 0x3fff)
            return 0;
        p->source.family = p->destination.family = 4;
        __builtin_memcpy(p->source.bytes, ip + 12, 4);
        __builtin_memcpy(p->destination.bytes, ip + 16, 4);
        p->protocol = ip[9];
        end = off + length;
        off += ihl;
    } else if ((version >> 4) == 6) {
        __u8 ip[40];
        if (read_bytes(reader, off, ip, sizeof(ip)) || (ip[0] >> 4) != 6)
            return 0;
        __u32 length = ((__u16)ip[4] << 8) | ip[5];
        if (!length || off + 40 + length > reader->length)
            return 0;
        end = off + 40 + length;
        p->source.family = p->destination.family = 6;
        __builtin_memcpy(p->source.bytes, ip + 8, 16);
        __builtin_memcpy(p->destination.bytes, ip + 24, 16);
        p->protocol = ip[6];
        off += 40;
        // Only direct, valid-hoplimit/code and minimally sized NDP bypasses policy.
        if (p->protocol == IPPROTO_ICMPV6 && ip[7] == 255) {
            __u8 nd[8];
            if (off + sizeof(nd) <= end &&
                !read_bytes(reader, off, nd, sizeof(nd)) &&
                !nd[1]) {
                __u32 size = 0;
                if (nd[0] == 133) size = 8;
                if (nd[0] == 134) size = 16;
                if (nd[0] == 135 || nd[0] == 136) size = 24;
                if (nd[0] == 137) size = 40;
                if (size && off + size <= end)
                    return 2;
            }
        }
#pragma clang loop unroll(disable)
        for (int i = 0; i < 6; i++) {
            // Including atomic fragments: no fragment is a policy bypass.
            if (p->protocol == IPPROTO_FRAGMENT || p->protocol == IPPROTO_ROUTING)
                return 0;
            if (p->protocol != IPPROTO_HOPOPTS &&
                p->protocol != IPPROTO_DSTOPTS && p->protocol != IPPROTO_AH)
                break;
            __u8 ext[2];
            if (off + 2 > end || read_bytes(reader, off, ext, 2))
                return 0;
            __u32 size = p->protocol == IPPROTO_AH ? (ext[1] + 2) * 4 : (ext[1] + 1) * 8;
            if (off + size > end)
                return 0;
            p->protocol = ext[0];
            off += size;
        }
        if (p->protocol == IPPROTO_FRAGMENT || p->protocol == IPPROTO_HOPOPTS ||
            p->protocol == IPPROTO_ROUTING || p->protocol == IPPROTO_DSTOPTS ||
            p->protocol == IPPROTO_AH)
            return 0;
    } else {
        return 0;
    }
    if (p->protocol == IPPROTO_TCP) {
        __u8 tcp[20];
        if (off + sizeof(tcp) > end || read_bytes(reader, off, tcp, sizeof(tcp)))
            return 0;
        __u32 size = (tcp[12] >> 4) * 4;
        if (size < 20 || off + size > end)
            return 0;
        p->source_port = ((__u16)tcp[0] << 8) | tcp[1];
        p->destination_port = ((__u16)tcp[2] << 8) | tcp[3];
        p->transport = 1;
        p->new_connection = (tcp[13] & 0x12) == 0x02;
    } else if (p->protocol == IPPROTO_UDP || p->protocol == IPPROTO_SCTP) {
        __u8 l4[12];
        __u32 size = p->protocol == IPPROTO_UDP ? 8 : 12;
        if (off + size > end || read_bytes(reader, off, l4, size))
            return 0;
        if (p->protocol == IPPROTO_UDP) {
            __u32 length = ((__u16)l4[4] << 8) | l4[5];
            if (length < 8 || off + length > end)
                return 0;
        } else {
            __u8 chunk[4];
            if (off + 16 > end || read_bytes(reader, off + 12, chunk, 4))
                return 0;
            __u32 length = ((__u16)chunk[2] << 8) | chunk[3];
            if (length < 4 || off + 12 + length > end)
                return 0;
            // INIT is a new association, never a cached reply.
            if (chunk[0] == 1) {
                if (length < 20 || l4[4] || l4[5] || l4[6] || l4[7])
                    return 0;
                p->new_connection = 1;
            }
        }
        p->source_port = ((__u16)l4[0] << 8) | l4[1];
        p->destination_port = ((__u16)l4[2] << 8) | l4[3];
        p->transport = 1;
    }
    return 1;
}

static __noinline int parse(struct __sk_buff *skb, struct packet *packet)
{
    struct packet_reader reader = { .ctx = skb, .length = skb->len };
    return parse_packet(&reader, packet);
}

static __noinline int parse_netfilter(struct bpf_nf_ctx *ctx, struct packet *packet)
{
    struct bpf_dynptr ptr;
    if (bpf_dynptr_from_skb(ctx->skb, 0, &ptr))
        return 0;
    struct packet_reader reader = { .ctx = &ptr, .length = ctx->skb->len, .netfilter = 1 };
    return parse_packet(&reader, packet);
}

static __noinline int matches(__u32 generation, struct rule *rule,
                              struct packet *packet, __u32 direction)
{
    if (rule->protocol && rule->protocol != packet->protocol)
        return 0;
    if (rule->named_port) {
        void *am = bpf_map_lookup_elem(&addresses, &generation);
        void *nm = bpf_map_lookup_elem(&named_ports, &generation);
        if (!am || !nm)
            return -1;
        __u32 *identity = bpf_map_lookup_elem(am, &packet->destination);
        if (!identity)
            return 0;
        struct named_key key = { *identity, rule->named_port, packet->protocol };
        __u16 *port = bpf_map_lookup_elem(nm, &key);
        if (!port || !packet->transport || *port != packet->destination_port)
            return 0;
    } else if (rule->first || rule->last) {
        if (!packet->transport || packet->destination_port < rule->first ||
            packet->destination_port > rule->last)
            return 0;
    }
    if (!rule->group)
        return 1;
    void *am = bpf_map_lookup_elem(&addresses, &generation);
    void *mm = bpf_map_lookup_elem(&members, &generation);
    void *pm = bpf_map_lookup_elem(&prefixes, &generation);
    if (!am || !mm || !pm)
        return -1;
    struct address *peer = direction ? &packet->destination : &packet->source;
    __u32 *identity = bpf_map_lookup_elem(am, peer);
    if (identity) {
        struct member_key key = { rule->group, *identity };
        if (bpf_map_lookup_elem(mm, &key))
            return 1;
    }
    struct prefix_key key = { .prefixlen = 192, .group = rule->group, .family = peer->family };
    __builtin_memcpy(key.bytes, peer->bytes, 16);
    return bpf_map_lookup_elem(pm, &key) ? 1 : 0;
}

struct rule_scan {
    __u32 generation, class_id, direction;
    struct packet *packet;
    void *rules;
    int result;
};

static long check_rule(__u32 index, struct rule_scan *scan)
{
    struct rule_key key = { scan->class_id, scan->direction, index };
    struct rule *rule = bpf_map_lookup_elem(scan->rules, &key);
    if (!rule) {
        scan->result = -1;
        return 1;
    }
    int result = matches(scan->generation, rule, scan->packet, scan->direction);
    if (result) {
        scan->result = result;
        return 1;
    }
    return 0;
}

// Socket ownership, not the current task, determines the endpoint. Search global
// cgroup levels, including deep ancestors above a container's cgroup namespace.
static __noinline __u64 resolve_endpoint(struct __sk_buff *skb)
{
    __u64 owner = bpf_skb_cgroup_id(skb);
    if (!owner)
        return 0;
    if (bpf_map_lookup_elem(&bindings, &owner))
        return owner;
#pragma clang loop unroll(disable)
    for (int level = 0; level < 128; level++) {
        __u64 ancestor = bpf_skb_ancestor_cgroup_id(skb, level);
        if (!ancestor)
            break;
        if (bpf_map_lookup_elem(&bindings, &ancestor))
            return ancestor;
    }
    return 0;
}

static __noinline int class_policy(__u32 generation, __u32 class_id,
                                  struct class *class, struct packet *packet,
                                  __u32 direction)
{
    __u32 count = direction ? class->egress_count : class->ingress_count;
    __u32 isolated = direction ? class->egress_isolated : class->ingress_isolated;
    if (count > MAX_RULES_PER_DIRECTION)
        return 0;
    if (!isolated)
        return 2;
    void *rm = bpf_map_lookup_elem(&rules, &generation);
    if (!rm)
        return 0;
    struct rule_scan scan = { .generation = generation, .class_id = class_id,
        .direction = direction, .packet = packet, .rules = rm };
    if (bpf_loop(count, check_rule, &scan, 0) < 0)
        return 0;
    return scan.result > 0 ? 2 : 0;
}

static __noinline int original_endpoint_policy(__u32 generation, __u64 cgroup,
                                              __u64 token, struct packet *packet,
                                              __u32 direction)
{
    void *em = bpf_map_lookup_elem(&endpoints, &generation);
    void *cm = bpf_map_lookup_elem(&classes, &generation);
    void *lm = bpf_map_lookup_elem(&local_addresses, &generation);
    struct binding *binding = bpf_map_lookup_elem(&bindings, &cgroup);
    if (!em || !cm || !lm || !binding || binding->token != token)
        return 0;
    struct endpoint *endpoint = bpf_map_lookup_elem(em, &cgroup);
    if (!endpoint || endpoint->token != token)
        return 0;
    struct address *own = direction ? &packet->source : &packet->destination;
    __u64 *owner = bpf_map_lookup_elem(lm, own);
    if (!owner || *owner != cgroup)
        return 0;
    struct class *class = bpf_map_lookup_elem(cm, &endpoint->class_id);
    if (!class)
        return 0;
    return class_policy(generation, endpoint->class_id, class, packet, direction);
}

static __always_inline __u64 flow_timeout(__u8 protocol)
{
    return protocol == IPPROTO_UDP ? 30000000000ULL : 300000000000ULL;
}

// 1 is an exemption/cached reply; 2 authorizes a new forward tuple.
static __noinline int authorize(__u32 generation, __u64 cgroup,
                               struct packet *packet, __u32 direction)
{
    struct binding *binding = bpf_map_lookup_elem(&bindings, &cgroup);
    if (!binding)
        return 0;
    __u64 token = binding->token;
    void *em = bpf_map_lookup_elem(&endpoints, &generation);
    void *cm = bpf_map_lookup_elem(&classes, &generation);
    void *rm = bpf_map_lookup_elem(&rules, &generation);
    void *hm = bpf_map_lookup_elem(&hosts, &generation);
    void *om = bpf_map_lookup_elem(&own_addresses, &generation);
    void *am = bpf_map_lookup_elem(&addresses, &generation);
    // Every kind must exist, even if a particular rule would not consult it.
    if (!em || !cm || !rm || !hm || !om || !am ||
        !bpf_map_lookup_elem(&members, &generation) ||
        !bpf_map_lookup_elem(&prefixes, &generation) ||
        !bpf_map_lookup_elem(&named_ports, &generation))
        return 0;
    struct endpoint *endpoint = bpf_map_lookup_elem(em, &cgroup);
    if (!endpoint || endpoint->token != token)
        return 0;
    struct class *class = bpf_map_lookup_elem(cm, &endpoint->class_id);
    if (!class)
        return 0;
    struct own_key own = { .cgroup = cgroup };
    own.address = direction ? packet->source : packet->destination;
    if (!bpf_map_lookup_elem(om, &own))
        return 0;
    struct address *peer = direction ? &packet->destination : &packet->source;
    // Interface address discovery may include regular pod IPs. A known pod is
    // never an own-node exception, regardless of the supplied host-address set.
    if (!bpf_map_lookup_elem(am, peer) && bpf_map_lookup_elem(hm, peer))
        return 1;
    if (packet->source.family == packet->destination.family &&
        !__builtin_memcmp(packet->source.bytes, packet->destination.bytes, 16))
        return 1;
    struct flow_key key = { .cgroup = cgroup, .direction = direction,
        .family = packet->source.family, .protocol = packet->protocol,
        .source_port = packet->source_port, .destination_port = packet->destination_port };
    __builtin_memcpy(key.source, packet->source.bytes, 16);
    __builtin_memcpy(key.destination, packet->destination.bytes, 16);
    __u64 now = bpf_ktime_get_ns();
    if (packet->transport) {
        struct flow_value *flow = bpf_map_lookup_elem(&flows, &key);
        if (!packet->new_connection && flow && flow->generation &&
            flow->token == token && flow->expires > now) {
            __u64 peer = flow->peer_cgroup;
            if (peer) {
                struct binding *other = bpf_map_lookup_elem(&bindings, &peer);
                if (!other || other->token != flow->peer_token)
                    goto no_reply;
            }
            if (flow->generation != generation) {
                struct packet forward = { .source = packet->destination,
                    .destination = packet->source,
                    .source_port = packet->destination_port,
                    .destination_port = packet->source_port,
                    .protocol = packet->protocol, .transport = packet->transport };
                // A cached tuple never waives policy in a new revision.
                if (!original_endpoint_policy(generation, cgroup, token, &forward, !direction))
                    goto no_reply;
                if (peer && !original_endpoint_policy(generation, peer, flow->peer_token, &forward, direction))
                    goto no_reply;
                flow->generation = generation;
            }
            flow->expires = now + flow_timeout(packet->protocol);
            return 1;
        }
    }
no_reply:
    return class_policy(generation, endpoint->class_id, class, packet, direction);
}

static __noinline int remember(__u32 generation, __u64 cgroup,
                              struct packet *packet, __u32 direction, __u64 peer)
{
    if (packet->transport) {
        struct binding *binding = bpf_map_lookup_elem(&bindings, &cgroup);
        if (!binding)
            return 0;
        struct flow_key key = { .cgroup = cgroup, .direction = !direction,
            .family = packet->source.family, .protocol = packet->protocol,
            .source_port = packet->destination_port, .destination_port = packet->source_port };
        __builtin_memcpy(key.source, packet->destination.bytes, 16);
        __builtin_memcpy(key.destination, packet->source.bytes, 16);
        struct flow_value value = { .generation = generation, .token = binding->token,
            .peer_cgroup = peer,
            .expires = bpf_ktime_get_ns() + flow_timeout(packet->protocol) };
        if (peer) {
            struct binding *other = bpf_map_lookup_elem(&bindings, &peer);
            if (!other)
                return 0;
            value.peer_token = other->token;
        }
        if (bpf_map_update_elem(&flows, &key, &value, BPF_ANY))
            return 0;
    }
    return 1;
}

static __noinline int in_local_range(struct address *address)
{
    struct prefix_key key = { .prefixlen = 192, .family = address->family };
    __builtin_memcpy(key.bytes, address->bytes, 16);
    return bpf_map_lookup_elem(&local_ranges, &key) != 0;
}

static __noinline int netfilter_managed(struct bpf_nf_ctx *ctx)
{
    struct bpf_dynptr ptr;
    __u8 ip[40] = {};
    if (bpf_dynptr_from_skb(ctx->skb, 0, &ptr) ||
        bpf_dynptr_read(ip, 1, &ptr, 0, 0))
        return 1;
    struct address source = {}, destination = {};
    if ((ip[0] >> 4) == 4) {
        if (bpf_dynptr_read(ip, 20, &ptr, 0, 0))
            return 1;
        source.family = destination.family = 4;
        __builtin_memcpy(source.bytes, ip + 12, 4);
        __builtin_memcpy(destination.bytes, ip + 16, 4);
    } else if ((ip[0] >> 4) == 6) {
        if (bpf_dynptr_read(ip, 40, &ptr, 0, 0))
            return 1;
        source.family = destination.family = 6;
        __builtin_memcpy(source.bytes, ip + 8, 16);
        __builtin_memcpy(destination.bytes, ip + 24, 16);
    } else {
        return 1;
    }
    return in_local_range(&source) || in_local_range(&destination);
}

static __always_inline int loopback_address(struct address *address)
{
    if (address->family == 4)
        return address->bytes[0] == 127;
    if (address->family != 6)
        return 0;
    __u32 parts[4];
    __builtin_memcpy(parts, address->bytes, sizeof(parts));
    return !(parts[0] | parts[1] | parts[2]) && parts[3] == bpf_htonl(1);
}

static __noinline int guard(struct __sk_buff *skb, __u32 direction)
{
    __u32 zero = 0;
    struct runtime_config *config = bpf_map_lookup_elem(&runtime, &zero);
    if (!config)
        return 0;
    __u64 cookie = bpf_get_netns_cookie(skb);
    if (cookie && cookie == config->host_netns_cookie)
        return 1;
    struct packet packet = {};
    int parsed = parse(skb, &packet);
    if (!parsed)
        return 0;
    // Namespace-local loopback never leaves this pod, regardless of isolation.
    if (loopback_address(&packet.source) && loopback_address(&packet.destination))
        return 1;
    __u64 cgroup = resolve_endpoint(skb);
    if (!cgroup)
        return 0;
    if (parsed == 2)
        return 1;
    __u32 *current = bpf_map_lookup_elem(&active, &zero);
    if (!current || !*current)
        return 0;
    __u32 generation = *current;
    void *em = bpf_map_lookup_elem(&endpoints, &generation);
    void *om = bpf_map_lookup_elem(&own_addresses, &generation);
    void *am = bpf_map_lookup_elem(&addresses, &generation);
    struct binding *binding = bpf_map_lookup_elem(&bindings, &cgroup);
    if (!em || !om || !am || !binding)
        return 0;
    struct endpoint *endpoint = bpf_map_lookup_elem(em, &cgroup);
    if (!endpoint || endpoint->token != binding->token)
        return 0;
    struct own_key own = { .cgroup = cgroup,
        .address = direction ? packet.source : packet.destination };
    if (!bpf_map_lookup_elem(om, &own))
        return 0;
    struct address *peer = direction ? &packet.destination : &packet.source;
    // Keep direct-pod policy as defense in depth; only host DNAT owns VIP tuples.
    if (bpf_map_lookup_elem(am, peer))
        return authorize(generation, cgroup, &packet, direction) != 0;
    void *hm = bpf_map_lookup_elem(&hosts, &generation);
    if (!hm || (in_local_range(peer) && !bpf_map_lookup_elem(hm, peer)))
        return 0;
    __u32 family = packet.source.family == 4 ? 1 : 2;
    // Deferral is enabled only after all corresponding host links were verified.
    return (config->netfilter_ready & family) != 0;
}

SEC("netfilter")
int host_policy(struct bpf_nf_ctx *ctx)
{
    // Scope first: pod parser limitations must not filter unrelated host traffic.
    if (!netfilter_managed(ctx))
        return 1;
    struct packet packet = {};
    int parsed = parse_netfilter(ctx, &packet);
    if (!parsed)
        return 0;
    if (parsed == 2)
        return 1;
    int local_source = in_local_range(&packet.source);
    int local_destination = in_local_range(&packet.destination);
    __u32 zero = 0, *current = bpf_map_lookup_elem(&active, &zero);
    if (!current || !*current)
        return 0;
    __u32 generation = *current;
    void *lm = bpf_map_lookup_elem(&local_addresses, &generation);
    void *hm = bpf_map_lookup_elem(&hosts, &generation);
    void *am = bpf_map_lookup_elem(&addresses, &generation);
    if (!lm)
        return 0;
    if (!hm)
        return 0;
    if (!am)
        return 0;
    __u64 source = 0, destination = 0;
    __u64 *id = bpf_map_lookup_elem(lm, &packet.source);
    if (id) source = *id;
    id = bpf_map_lookup_elem(lm, &packet.destination);
    if (id) destination = *id;
    if (local_source && !source &&
        (bpf_map_lookup_elem(am, &packet.source) || !bpf_map_lookup_elem(hm, &packet.source)))
        return 0;
    if (local_destination && !destination &&
        (bpf_map_lookup_elem(am, &packet.destination) || !bpf_map_lookup_elem(hm, &packet.destination)))
        return 0;
    int egress = source ? authorize(generation, source, &packet, 1) : 1;
    int ingress = destination ? authorize(generation, destination, &packet, 0) : 1;
    if (!egress || !ingress)
        return 0;
    // Never credit either endpoint until both local directions authorize.
    if (source && egress == 2 && !remember(generation, source, &packet, 1, destination))
        return 0;
    if (destination && ingress == 2 && !remember(generation, destination, &packet, 0, source))
        return 0;
    return 1;
}

#ifdef NPM_POLICY_TEST
// Test-run exercises the same evaluator without the real post-DNAT hook.
static __noinline int test_enforce(struct __sk_buff *skb, __u32 direction)
{
    __u32 zero = 0;
    struct runtime_config *config = bpf_map_lookup_elem(&runtime, &zero);
    if (!config)
        return 0;
    __u64 cookie = bpf_get_netns_cookie(skb);
    if (cookie && cookie == config->host_netns_cookie)
        return 1;
    __u64 cgroup = resolve_endpoint(skb);
    if (!cgroup)
        return 0;
    struct packet packet = {};
    int parsed = parse(skb, &packet);
    if (parsed == 2)
        return 1;
    __u32 *generation = bpf_map_lookup_elem(&active, &zero);
    if (!parsed || !generation || !*generation)
        return 0;
    __u32 current = *generation;
    int result = authorize(current, cgroup, &packet, direction);
    if (result == 2)
        return remember(current, cgroup, &packet, direction, 0);
    return result;
}
#endif

SEC("cgroup_skb/egress")
int pod_egress(struct __sk_buff *skb)
{
#ifdef NPM_POLICY_TEST
    return test_enforce(skb, 1);
#else
    return guard(skb, 1);
#endif
}
SEC("cgroup_skb/ingress")
int pod_ingress(struct __sk_buff *skb)
{
#ifdef NPM_POLICY_TEST
    return test_enforce(skb, 0);
#else
    return guard(skb, 0);
#endif
}
char LICENSE[] SEC("license") = "GPL";
