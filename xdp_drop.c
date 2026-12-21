#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/ip.h>

#define SEC(NAME) __attribute__((section(NAME), used))

/* Kernel-safe byte-order conversion (x86_64 is little-endian) */
#define htons(x) __builtin_bswap16(x)
#define htonl(x) __builtin_bswap32(x)

SEC("xdp")
int drop_attacker(struct xdp_md *ctx) {
    void *data     = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;

    // 1. Parse Ethernet header
    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end)
        return XDP_PASS;

    // Only inspect IPv4 packets
    if (eth->h_proto != htons(ETH_P_IP))
        return XDP_PASS;

    // 2. Parse IPv4 header
    struct iphdr *ip = (void *)(eth + 1);
    if ((void *)(ip + 1) > data_end)
        return XDP_PASS;

    // 3. Drop if source IP is attacker (10.0.0.1)
    if (ip->saddr == htonl(0x0a000001)) {
        return XDP_DROP;
    }

    return XDP_PASS;
}

char _license[] SEC("license") = "GPL";
