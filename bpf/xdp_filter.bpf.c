#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

#define MAX_BANNED_IPS 10240

/* Array slot numbers shared with src/loader.c */
enum packet_counter_index {
    COUNTER_ALLOWED = 0,
    COUNTER_DROPPED = 1,
};

/* Hash table of banned sender IPv4 addresses -> drop count per IP */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, MAX_BANNED_IPS);
    __type(key, __u32);
    __type(value, __u64);
} banned_sources SEC(".maps");

/* Separate PASS/DROP counters for every CPU core (avoids lock contention) */
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 2);
    __type(key, __u32);
    __type(value, __u64);
} packet_counters SEC(".maps");

/* Safely add 1 to this CPU core's counter slot */
static __always_inline void bump_counter(__u32 counter_index) {
    __u64 *slot_value = bpf_map_lookup_elem(&packet_counters, &counter_index);
    if (slot_value) {
        (*slot_value)++;
    }
}

/* Entry point called by the kernel on every incoming packet */
SEC("xdp")
int drop_flood_ip(struct xdp_md *packet) {
    void *packet_start = (void *)(long)packet->data;
    void *packet_limit = (void *)(long)packet->data_end;

    /* Step 1: Verify the full Ethernet header lies inside the packet */
    struct ethhdr *eth_hdr = packet_start;
    if ((void *)(eth_hdr + 1) > packet_limit) {
        return XDP_PASS;
    }

    /* Step 2: Leave ARP, IPv6, and other non-IPv4 packets untouched */
    if (eth_hdr->h_proto != bpf_htons(ETH_P_IP)) {
        return XDP_PASS;
    }

    /* Step 3: Verify the full IPv4 header lies inside the packet */
    struct iphdr *ipv4_hdr = (void *)(eth_hdr + 1);
    if ((void *)(ipv4_hdr + 1) > packet_limit) {
        return XDP_PASS;
    }

    /* Step 4: Drop immediately if the sender's IP is on the ban list */
    __u32 sender_addr = ipv4_hdr->saddr;
    __u64 *hit_count = bpf_map_lookup_elem(&banned_sources, &sender_addr);
    if (hit_count) {
        __sync_fetch_and_add(hit_count, 1);
        bump_counter(COUNTER_DROPPED);
        return XDP_DROP;
    }

    /* Step 5: Otherwise let the packet enter the normal Linux stack */
    bump_counter(COUNTER_ALLOWED);
    return XDP_PASS;
}

char _license[] SEC("license") = "GPL";
