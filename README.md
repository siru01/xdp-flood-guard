# XDP Flood Filter vs. nftables Benchmark

A Linux kernel-space IPv4 flood-drop filter in **eBPF/XDP (`libbpf`)**, benchmarked against **`nftables` (`inet` input hook)** in an isolated 3-namespace testbed.

## Test Environment
- **OS / Hypervisor:** Linux Mint VM (3 vCPUs), bridge `br-lab`
- **attacker** (`10.0.0.1`, CPU 0): `scripts/fixed_syn_sender.c` (600,000 TCP SYN @ 40,000 pps, 15.000 s)
- **victim** (`10.0.0.2`, RX pinned to CPU 1 via `rps_cpus = 2`)
- **client** (`10.0.0.3`, CPU 2): `ping -i 0.05 -c 200 10.0.0.2`
- **XDP Mode:** Generic (`XDP_FLAGS_SKB_MODE`) on VirtualBox `veth`; native NIC driver mode (`XDP_FLAGS_DRV_MODE`) drops packets before `sk_buff` allocation.

## Equal-Load Results (600,000 TCP SYN @ 40,000 pps, 15.0 s Exact)

| Filter | Sent / Dropped | Rate | Client p99 | Avg RTT | CPU 1 `%soft` | CPU 1 `%idle` |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| `nftables` (`inet`) | 600,000 / 600,000 | 40,000 pps | 0.710 ms | 0.141 ms | 28.02% | 69.90% |
| `XDP_DROP` (SKB) | 600,000 / 600,000 | 40,000 pps | 0.447 ms | 0.125 ms | 24.69% | 74.06% |

- 200/200 legitimate pings received (0% loss) in both runs (`PASS: 200` on XDP).
- In SKB mode, `XDP_DROP` cut client `p99` latency by ~37% and victim CPU 1 `%soft` by ~11.9%.

![Equal-Load Benchmark Charts](results/benchmark_equal_charts.png)

## Kernel Flame Graphs (CPU 1, `net_rx_action`)
- `results/flame_nft_zoom.svg` — `nftables` path (`ip_rcv`, `fib_*`, `__inet_lookup_established`, `kfree`).
- `results/flame_xdp_zoom.svg` — shorter XDP/BPF drop path.

Generated with Brendan Gregg's [FlameGraph](https://github.com/brendangregg/FlameGraph) toolkit.

## Build & Run
```bash
./scripts/setup_netns.sh
make
sudo ip netns exec victim ./src/loader veth-vic 10.0.0.1
```
