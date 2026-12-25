// SPDX-License-Identifier: GPL-2.0
// XDP IPv4 rate-limit helper: counts ingress bytes/packets by source IP and globally,
// drops source IPs listed in blacklist_map, and bypasses whitelist_lpm_map.

#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/if_vlan.h>
#include <linux/ip.h>
#include <linux/in.h>
#include <linux/udp.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

// linux/if_vlan.h keeps struct vlan_hdr behind __KERNEL__, so it is not visible
// to BPF programs. Define it locally to match the on-wire 802.1Q tag layout.
struct vlan_hdr {
    __be16 h_vlan_TCI;
    __be16 h_vlan_encapsulated_proto;
};

struct traffic_stats {
    __u64 bytes;
    __u64 packets;
};

struct ban_value {
    // 0 = permanent while present in map; otherwise monotonic time in ns.
    __u64 expires_ns;
};

struct ipv4_lpm_key {
    __u32 prefixlen;
    __u32 addr;
};

struct udp_limit {
    // Host byte order. max_payload 0 = the rule is off.
    __u16 first_port;
    __u16 last_port;
    __u16 max_payload;
    __u16 unused;
};

struct {
    // Per-CPU + LRU: no cross-CPU cache-line contention, no atomics needed,
    // and memory stays bounded under source-IP floods (oldest entries evicted).
    __uint(type, BPF_MAP_TYPE_LRU_PERCPU_HASH);
    __uint(max_entries, 262144);
    __type(key, __u32);              // raw IPv4 address bytes, network order
    __type(value, struct traffic_stats);
} stats_map SEC(".maps");

struct {
    // Per-CPU array: each core bumps its own counter; userspace sums across CPUs.
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct traffic_stats);
} global_stats_map SEC(".maps");

struct {
    // Same layout as global_stats_map, but for packets dropped by the blacklist
    // or by the limit on the size of UDP packets.
    // Informational only: the daemon logs it and never bases a ban on it.
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct traffic_stats);
} dropped_stats_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 262144);
    __type(key, __u32);              // raw IPv4 address bytes, network order
    __type(value, struct ban_value);
} blacklist_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LPM_TRIE);
    __uint(max_entries, 4096);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, struct ipv4_lpm_key); // prefixlen + raw network-order address
    __type(value, __u8);
} whitelist_lpm_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct udp_limit);
} udp_limit_map SEC(".maps");

static __always_inline int parse_eth_proto(void *data, void *data_end, __u64 *offset, __be16 *proto)
{
    struct ethhdr *eth = data;

    if ((void *)(eth + 1) > data_end)
        return -1;

    *proto = eth->h_proto;
    *offset = sizeof(*eth);

#pragma unroll
    for (int i = 0; i < 2; i++) {
        if (*proto == bpf_htons(ETH_P_8021Q) || *proto == bpf_htons(ETH_P_8021AD)) {
            struct vlan_hdr *vh = data + *offset;
            if ((void *)(vh + 1) > data_end)
                return -1;
            *proto = vh->h_vlan_encapsulated_proto;
            *offset += sizeof(*vh);
        }
    }

    return 0;
}

// A Quake connection request carries a Steam ticket and may be larger than anything
// sent during a game: FF FF FF FF "connect".
static __always_inline int is_quake_connect(const __u8 *p, void *data_end)
{
    if ((void *)(p + 11) > data_end)
        return 0;
    return p[0] == 0xff && p[1] == 0xff && p[2] == 0xff && p[3] == 0xff &&
           p[4] == 'c' && p[5] == 'o' && p[6] == 'n' && p[7] == 'n' &&
           p[8] == 'e' && p[9] == 'c' && p[10] == 't';
}

static __always_inline int is_oversize_udp(struct iphdr *iph, void *data_end)
{
    // Only the first fragment has a UDP header.
    if (iph->protocol != IPPROTO_UDP || (iph->frag_off & bpf_htons(0x1fff)))
        return 0;

    __u32 zero = 0;
    struct udp_limit *limit = bpf_map_lookup_elem(&udp_limit_map, &zero);
    if (!limit || !limit->max_payload)
        return 0;

    __u32 ihl = iph->ihl * 4;
    if (ihl < sizeof(*iph))
        return 0;
    struct udphdr *udp = (void *)iph + ihl;
    if ((void *)(udp + 1) > data_end)
        return 0;

    __u16 port = bpf_ntohs(udp->dest);
    if (port < limit->first_port || port > limit->last_port)
        return 0;

    // The real length, not the one the header claims.
    __u64 payload = data_end - (void *)(udp + 1);
    return payload > limit->max_payload && !is_quake_connect((__u8 *)(udp + 1), data_end);
}

SEC("xdp")
int xdp_rate_limiter(struct xdp_md *ctx)
{
    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;
    __u64 offset = 0;
    __be16 proto = 0;

    if (parse_eth_proto(data, data_end, &offset, &proto) < 0)
        return XDP_PASS;

    if (proto != bpf_htons(ETH_P_IP))
        return XDP_PASS;

    struct iphdr *iph = data + offset;
    if ((void *)(iph + 1) > data_end)
        return XDP_PASS;

    __u32 src = iph->saddr;

    // Whitelist bypasses accounting and blacklist. Useful for SSH/admin IPs.
    struct ipv4_lpm_key wl_key = {
        .prefixlen = 32,
        .addr = src,
    };
    __u8 *wl = bpf_map_lookup_elem(&whitelist_lpm_map, &wl_key);
    if (wl)
        return XDP_PASS;

    // Per-CPU maps: the pointer refers to this CPU's private slot, so plain
    // increments are safe and cheaper than atomics.
    __u64 pkt_len = data_end - data;
    __u32 zero = 0;

    // Important: active bans are checked BEFORE accounting.
    // This way already-dropped attack traffic does not keep the smart global
    // threshold above the limit and does not pollute the top-IP list.
    // Drops go to their own counter, never to global_stats_map/stats_map.
    struct ban_value *ban = bpf_map_lookup_elem(&blacklist_map, &src);
    if (ban) {
        __u64 now = bpf_ktime_get_ns();
        if (ban->expires_ns == 0 || ban->expires_ns > now) {
            struct traffic_stats *dst = bpf_map_lookup_elem(&dropped_stats_map, &zero);
            if (dst) {
                dst->bytes += pkt_len;
                dst->packets += 1;
            }
            return XDP_DROP;
        }
    }

    // Dropped before accounting like banned traffic, so such a flood does not open
    // the smart global gate, behind which ordinary clients could be banned too.
    if (is_oversize_udp(iph, data_end)) {
        struct traffic_stats *dst = bpf_map_lookup_elem(&dropped_stats_map, &zero);
        if (dst) {
            dst->bytes += pkt_len;
            dst->packets += 1;
        }
        return XDP_DROP;
    }

    struct traffic_stats *gst = bpf_map_lookup_elem(&global_stats_map, &zero);
    if (gst) {
        gst->bytes += pkt_len;
        gst->packets += 1;
    }

    struct traffic_stats *st = bpf_map_lookup_elem(&stats_map, &src);
    if (!st) {
        struct traffic_stats init = {};
        bpf_map_update_elem(&stats_map, &src, &init, BPF_ANY);
        st = bpf_map_lookup_elem(&stats_map, &src);
    }
    if (st) {
        st->bytes += pkt_len;
        st->packets += 1;
    }

    return XDP_PASS;
}

char LICENSE[] SEC("license") = "GPL";
