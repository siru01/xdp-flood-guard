# XDP Flood Filter vs. nftables Benchmark

A Linux kernel-space IPv4 flood-drop filter written in **eBPF/XDP (`libbpf`)** and benchmarked against **`nftables` (`inet` input hook)** inside an isolated 3-namespace virtual testbed.

## Test Environment
- **OS / Hypervisor:** Linux Mint VM (3 vCPUs)
- **Topology:** Linux bridge (`br-lab`) + 3 network namespaces
  - `attacker` (`10.0.0.1`) — pinned to CPU 0 (`hping3 -S -p 80 --flood`, 15 s)
  - `victim` (`10.0.0.2`) — RX pinned to CPU 1 (`rps_cpus = 2`)
  - `client` (`10.0.0.3`) — pinned to CPU 2 (`ping -i 0.05 -c 200 10.0.0.2`)
- **XDP Mode:** Generic (`XDP_FLAGS_SKB_MODE`), since VirtualBox `veth` interfaces lack native XDP driver support. On supported physical NICs, switching to `XDP_FLAGS_DRV_MODE` drops flood packets before `sk_buff` allocation.

## Key Results (15 s SYN Flood, Single-Core Attacker)

| Filter | Packets Sent | Packets Dropped | Avg Drop Rate | Client p50 | Client p99 | Victim CPU 1 `%soft` | Victim CPU 1 `%idle` |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `nftables` (`inet`) | 1,042,341 | 1,042,342 | ~69,489 pps | 0.13 ms | 0.60 ms | 43.64% | 54.17% |
| `XDP_DROP` (SKB) | 811,249 | 811,250 | ~54,083 pps | 0.15 ms | 0.53 ms | 34.85% | 62.10% |

- Legitimate client traffic passed with 0% packet loss (`200/200` pings received in both runs; `PASS: 200` on XDP).
- `XDP_DROP` achieved slightly lower client `p99` latency (`0.53 ms` vs `0.60 ms`) and lower total CPU 1 `%soft` (`34.85%` vs `43.64%`), while CPU 0 (`attacker`) ran near 0% idle in both runs—so the single-core flood generator capped total traffic rate in this VM.
- Because SKB mode runs after `sk_buff` allocation on `veth`, per-packet CPU cost stays close to `nftables` (`~6.4%` vs `~6.3%` `%soft` per 10k pps), unlike native driver mode.
- The 1-packet gap between `sent` and `dropped` is a normal shutdown timing race when `SIGINT` stops `hping3`.

![Benchmark Charts](results/benchmark_charts.png)

## Kernel Flame Graphs (CPU 1, `net_rx_action` Only)
- `results/flame_nft_zoom.svg` — `nftables` traverses `ip_rcv`, routing (`fib_*`), and TCP socket lookup (`__inet_lookup_established`) before dropping and freeing the `sk_buff` (`kfree`).
- `results/flame_xdp_zoom.svg` — shorter XDP/BPF path bypassing upper IP and netfilter layers.

Flame graphs generated with Brendan Gregg's [FlameGraph](https://github.com/brendangregg/FlameGraph) toolkit.

## Build & Run
```bash
./scripts/setup_netns.sh
make
sudo ip netns exec victim ./src/loader veth-vic 10.0.0.1
```

## Controlled Equal-Load Test (600,000 TCP SYN @ 40,000 pps, 15.0 s Exact)

To eliminate single-core `hping3 --flood` rate drift between runs, `scripts/fixed_syn_sender.c` sends **600,000 TCP SYN packets at 40,000 pps** (0 failed, 15.000 s exact) to both filters while `mpstat` and `ping` run in parallel.

| Filter | Sent / Dropped | Rate | Client p99 Latency | Client Avg RTT | Victim CPU 1 `%soft` | Victim CPU 1 `%idle` |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| `nftables` (`inet`) | 600,000 / 600,000 | 40,000 pps | 0.710 ms | 0.141 ms | 28.02% | 69.90% |
| `XDP_DROP` (SKB) | 600,000 / 600,000 | 40,000 pps | 0.447 ms | 0.125 ms | 24.69% | 74.06% |

- **200/200 legitimate pings received (0% loss)** in both runs.
- Even in generic SKB mode on VirtualBox `veth`, `XDP_DROP` cut **client `p99` latency by ~37%** (`0.710 ms` -> `0.447 ms`) and **victim CPU 1 `%soft` by ~11.9%** (`28.02%` -> `24.69%`).

![Equal-Load Benchmark Charts](results/benchmark_equal_charts.png)
