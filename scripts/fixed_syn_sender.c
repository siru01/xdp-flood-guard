#include <arpa/inet.h>
#include <errno.h>
#include <linux/tcp.h>
#include <netinet/in.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

struct pseudo_header {
    uint32_t src_addr;
    uint32_t dst_addr;
    uint8_t  zero;
    uint8_t  protocol;
    uint16_t tcp_length;
};

static uint16_t compute_checksum(const void *buf, size_t len) {
    const uint8_t *bytes = (const uint8_t *)buf;
    uint32_t sum = 0;

    while (len > 1) {
        uint16_t word = 0;
        memcpy(&word, bytes, 2);
        sum += word;
        bytes += 2;
        len -= 2;
    }
    if (len == 1) {
        sum += *bytes;
    }
    while (sum >> 16) {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    return (uint16_t)(~sum);
}

static inline uint64_t monotonic_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

int main(int argc, char **argv) {
    if (argc != 6) {
        fprintf(stderr, "Usage: %s <src_ip> <dst_ip> <dst_port> <packet_count> <target_pps>\n", argv[0]);
        return 1;
    }

    const char *src_ip_str   = argv[1];
    const char *dst_ip_str   = argv[2];
    uint16_t dst_port        = (uint16_t)atoi(argv[3]);
    uint64_t total_packets   = strtoull(argv[4], NULL, 10);
    uint64_t target_pps      = strtoull(argv[5], NULL, 10);

    if (total_packets == 0 || target_pps == 0) {
        fprintf(stderr, "packet_count and target_pps must be > 0\n");
        return 1;
    }

    uint32_t src_addr = 0, dst_addr = 0;
    if (inet_pton(AF_INET, src_ip_str, &src_addr) != 1 ||
        inet_pton(AF_INET, dst_ip_str, &dst_addr) != 1) {
        fprintf(stderr, "Invalid IPv4 address\n");
        return 1;
    }

    int sock_fd = socket(AF_INET, SOCK_RAW, IPPROTO_TCP);
    if (sock_fd < 0) {
        perror("socket");
        return 1;
    }

    /* Pre-build a valid TCP SYN packet once so pacing stays accurate */
    struct tcphdr tcp_hdr;
    memset(&tcp_hdr, 0, sizeof(tcp_hdr));
    tcp_hdr.source = htons(12345);
    tcp_hdr.dest   = htons(dst_port);
    tcp_hdr.seq    = htonl(1);
    tcp_hdr.doff   = 5;
    tcp_hdr.syn    = 1;
    tcp_hdr.window = htons(64240);

    struct pseudo_header pseudo;
    pseudo.src_addr   = src_addr;
    pseudo.dst_addr   = dst_addr;
    pseudo.zero       = 0;
    pseudo.protocol   = IPPROTO_TCP;
    pseudo.tcp_length = htons((uint16_t)sizeof(tcp_hdr));

    uint8_t checksum_buf[sizeof(pseudo) + sizeof(tcp_hdr)];
    memcpy(checksum_buf, &pseudo, sizeof(pseudo));
    memcpy(checksum_buf + sizeof(pseudo), &tcp_hdr, sizeof(tcp_hdr));
    tcp_hdr.check = compute_checksum(checksum_buf, sizeof(checksum_buf));

    struct sockaddr_in dst;
    memset(&dst, 0, sizeof(dst));
    dst.sin_family      = AF_INET;
    dst.sin_port        = 0;
    dst.sin_addr.s_addr = dst_addr;

    uint64_t sent_ok = 0;
    uint64_t failed  = 0;
    uint64_t start_ns = monotonic_ns();

    for (uint64_t i = 0; i < total_packets; i++) {
        uint64_t target_ns = start_ns + (i * 1000000000ULL) / target_pps;
        while (monotonic_ns() < target_ns) {
            /* Busy-wait avoids usleep() timer jitter */
        }

        if (sendto(sock_fd, &tcp_hdr, sizeof(tcp_hdr), 0,
                   (struct sockaddr *)&dst, sizeof(dst)) >= 0) {
            sent_ok++;
        } else {
            failed++;
        }
    }

    double elapsed_sec = (double)(monotonic_ns() - start_ns) / 1e9;
    double actual_pps  = (elapsed_sec > 0.0) ? ((double)sent_ok / elapsed_sec) : 0.0;

    printf("Sent: %llu packets | Failed: %llu | Elapsed: %.3f s | Actual rate: %.0f pps\n",
           (unsigned long long)sent_ok,
           (unsigned long long)failed,
           elapsed_sec,
           actual_pps);

    close(sock_fd);
    return 0;
}
