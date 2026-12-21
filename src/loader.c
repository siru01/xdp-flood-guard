#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <signal.h>
#include <unistd.h>
#include <time.h>
#include <arpa/inet.h>
#include <net/if.h>
#include <linux/if_link.h>
#include <bpf/libbpf.h>
#include <bpf/bpf.h>

/* Must match the compiled object path and names in bpf/xdp_filter.bpf.c */
#define BPF_OBJECT_PATH  "bpf/xdp_filter.bpf.o"
#define XDP_PROG_NAME    "drop_flood_ip"
#define BAN_MAP_NAME     "banned_sources"
#define COUNTER_MAP_NAME "packet_counters"

enum packet_counter_index {
    COUNTER_ALLOWED = 0,
    COUNTER_DROPPED = 1,
};

/* Set to 0 when the user presses Ctrl+C or sends SIGTERM */
static volatile sig_atomic_t keep_running = 1;

static void handle_stop_signal(int signal_num) {
    (void)signal_num;
    keep_running = 0;
}

/* Add up one counter slot across all CPU cores */
static uint64_t read_total_across_cpus(int map_fd,
                                       uint32_t slot,
                                       uint64_t *per_cpu_values,
                                       int cpu_count) {
    uint64_t sum = 0;
    if (bpf_map_lookup_elem(map_fd, &slot, per_cpu_values) == 0) {
        for (int core = 0; core < cpu_count; core++) {
            sum += per_cpu_values[core];
        }
    }
    return sum;
}

/* High-resolution clock for accurate packets-per-second calculation */
static double get_monotonic_seconds(void) {
    struct timespec clock_now;
    clock_gettime(CLOCK_MONOTONIC, &clock_now);
    return (double)clock_now.tv_sec + (double)clock_now.tv_nsec * 1e-9;
}

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "Usage: %s <interface_name> [block_ipv4]\n", argv[0]);
        return 1;
    }

    const char *iface_name = argv[1];
    const char *target_ip_text = (argc >= 3) ? argv[2] : NULL;

    /* Convert interface name (like "veth-vic") to its kernel number */
    unsigned int nic_index = if_nametoindex(iface_name);
    if (!nic_index) {
        perror("if_nametoindex");
        return 1;
    }

    /* Open the compiled eBPF file and load it through the kernel verifier */
    struct bpf_object *bpf_obj = bpf_object__open_file(BPF_OBJECT_PATH, NULL);
    if (!bpf_obj || bpf_object__load(bpf_obj)) {
        fprintf(stderr, "Failed to open/load %s (run from project-kernel root)\n", BPF_OBJECT_PATH);
        if (bpf_obj) {
            bpf_object__close(bpf_obj);
        }
        return 1;
    }

    /* Grab handles to our XDP function and both kernel maps */
    struct bpf_program *xdp_prog = bpf_object__find_program_by_name(bpf_obj, XDP_PROG_NAME);
    int xdp_prog_fd    = xdp_prog ? bpf_program__fd(xdp_prog) : -1;
    int ban_map_fd     = bpf_object__find_map_fd_by_name(bpf_obj, BAN_MAP_NAME);
    int counter_map_fd = bpf_object__find_map_fd_by_name(bpf_obj, COUNTER_MAP_NAME);

    if (xdp_prog_fd < 0 || ban_map_fd < 0 || counter_map_fd < 0) {
        fprintf(stderr, "Could not find XDP program or BPF maps inside %s\n", BPF_OBJECT_PATH);
        bpf_object__close(bpf_obj);
        return 1;
    }

    /* Attach in generic SKB mode so it works on VirtualBox veth interfaces */
    uint32_t attach_flags = XDP_FLAGS_SKB_MODE;
    if (bpf_xdp_attach(nic_index, xdp_prog_fd, attach_flags, NULL) < 0) {
        perror("bpf_xdp_attach");
        bpf_object__close(bpf_obj);
        return 1;
    }
    printf("XDP attached to %s (SKB mode). Press Ctrl+C to stop.\n", iface_name);

    /* Optionally add one IPv4 address to the ban list */
    if (target_ip_text) {
        uint32_t target_ip = 0;
        uint64_t initial_count = 0;
        int ip_valid = inet_pton(AF_INET, target_ip_text, &target_ip);
        if (ip_valid != 1 ||
            bpf_map_update_elem(ban_map_fd, &target_ip, &initial_count, BPF_ANY) < 0) {
            fprintf(stderr, "Failed to block IP %s\n", target_ip_text);
        } else {
            printf("Blocking IP: %s\n", target_ip_text);
        }
    }
    fflush(stdout);

    /* Allocate space to hold one counter reading per CPU core */
    int cpu_count = libbpf_num_possible_cpus();
    uint64_t *per_cpu_values = (cpu_count > 0)
        ? calloc((size_t)cpu_count, sizeof(uint64_t))
        : NULL;
    if (!per_cpu_values) {
        perror("calloc");
        bpf_xdp_detach(nic_index, attach_flags, NULL);
        bpf_object__close(bpf_obj);
        return 1;
    }

    signal(SIGINT, handle_stop_signal);
    signal(SIGTERM, handle_stop_signal);

    uint64_t last_allowed = 0;
    uint64_t last_dropped = 0;
    double last_time = get_monotonic_seconds();

    /* Print live packet counts and rates once per second */
    while (keep_running) {
        sleep(1);

        double current_time = get_monotonic_seconds();
        double seconds_passed = current_time - last_time;
        if (seconds_passed <= 0.0) {
            seconds_passed = 1.0;
        }

        uint64_t total_allowed = read_total_across_cpus(
            counter_map_fd, COUNTER_ALLOWED, per_cpu_values, cpu_count);
        uint64_t total_dropped = read_total_across_cpus(
            counter_map_fd, COUNTER_DROPPED, per_cpu_values, cpu_count);

        double allowed_pps = (double)(total_allowed - last_allowed) / seconds_passed;
        double dropped_pps = (double)(total_dropped - last_dropped) / seconds_passed;

        /* Keep "PASS:" and "DROP:" labels so scripts/plot_results.py parses the log */
        printf("PASS: %llu (%.0f/s) | DROP: %llu (%.0f/s)\n",
               (unsigned long long)total_allowed, allowed_pps,
               (unsigned long long)total_dropped, dropped_pps);
        fflush(stdout);

        last_allowed = total_allowed;
        last_dropped = total_dropped;
        last_time = current_time;
    }

    /* Cleanly remove XDP and release memory before exiting */
    bpf_xdp_detach(nic_index, attach_flags, NULL);
    free(per_cpu_values);
    bpf_object__close(bpf_obj);
    printf("\nDetached cleanly.\n");
    return 0;
}
