import re
import sys
from pathlib import Path
import matplotlib.pyplot as plt

RESULTS_DIR = Path("results")
TEST_DURATION_SEC = 15.0
OUTPUT_CHART = RESULTS_DIR / "benchmark_charts.png"

REQUIRED_FILES = [
    "nft_flood_count.txt",
    "xdp_flood.log",
    "ping_nft_flood.txt",
    "ping_xdp_flood.txt",
    "cpu_nft_flood.txt",
    "cpu_xdp_flood.txt",
]


def read_nft_dropped_packets() -> int:
    text = (RESULTS_DIR / "nft_flood_count.txt").read_text()
    match = re.search(r"counter packets (\d+)", text)
    return int(match.group(1)) if match else 0


def read_xdp_dropped_packets() -> int:
    text = (RESULTS_DIR / "xdp_flood.log").read_text()
    counts = re.findall(r"DROP:\s*(\d+)\s*\(", text)
    return int(counts[-1]) if counts else 0


def read_ping_latency_stats(filename: str) -> tuple[int, float, float]:
    """Return (reply_count, median_ms, p99_ms) from a ping output log."""
    text = (RESULTS_DIR / filename).read_text()
    samples = sorted(float(val) for val in re.findall(r"time=([0-9.]+)", text))
    if not samples:
        return 0, 0.0, 0.0

    count = len(samples)
    median_ms = samples[count // 2]
    p99_index = min(count - 1, int(count * 0.99))
    return count, median_ms, samples[p99_index]


def read_victim_cpu_load(filename: str) -> tuple[float, float]:
    """Return average (%soft, %idle) for CPU 1 from an mpstat log."""
    lines = (RESULTS_DIR / filename).read_text().splitlines()
    softirq_col = 7
    idle_col = 11

    for line in lines:
        columns = line.split()
        if not columns or not columns[0].startswith("Average"):
            continue
        if "%soft" in columns:
            softirq_col = columns.index("%soft")
            idle_col = columns.index("%idle")
        elif len(columns) > max(softirq_col, idle_col) and columns[1] == "1":
            return float(columns[softirq_col]), float(columns[idle_col])

    return 0.0, 0.0


def read_packets_sent(filename: str) -> int:
    log_path = RESULTS_DIR / filename
    if not log_path.exists():
        return 0
    match = re.search(r"(\d+)\s+packets transmitted", log_path.read_text())
    return int(match.group(1)) if match else 0


def draw_comparison_chart(nft_pps: int, xdp_pps: int,
                          nft_p99: float, xdp_p99: float,
                          nft_softirq: float, xdp_softirq: float) -> None:
    categories = ["nftables (inet)", "XDP_DROP (SKB)"]
    bar_colors = ["#d95f02", "#1b9e77"]

    panels = [
        ("Dropped PPS\n(Higher = Better)", [nft_pps, xdp_pps], "packets / sec", "{:,.0f}"),
        ("Client p99 Latency\n(Lower = Better)", [nft_p99, xdp_p99], "ms", "{:.2f} ms"),
        ("CPU 1 %soft Load\n(Lower = Better)", [nft_softirq, xdp_softirq], "% CPU", "{:.2f}%"),
    ]

    fig, axes = plt.subplots(1, 3, figsize=(13, 4.5))
    for axis, (title, values, y_label, label_format) in zip(axes, panels):
        bars = axis.bar(categories, values, color=bar_colors, width=0.55)
        axis.set_title(title, fontsize=11, fontweight="bold", pad=10)
        axis.set_ylabel(y_label)
        top_value = max(values)
        axis.set_ylim(0, top_value * 1.25 if top_value > 0 else 1)
        axis.grid(axis="y", linestyle="--", alpha=0.35)

        text_gap = top_value * 0.03 if top_value > 0 else 0.05
        for bar, value in zip(bars, values):
            center_x = bar.get_x() + bar.get_width() / 2
            axis.text(center_x, value + text_gap, label_format.format(value),
                      ha="center", va="bottom", fontweight="bold")

    fig.suptitle(
        "Linux Mint VM (3 vCPUs, RPS→CPU1, hping3 --flood 15s): nftables vs XDP_DROP (SKB)",
        fontsize=12, fontweight="bold",
    )
    plt.tight_layout()
    plt.savefig(OUTPUT_CHART, dpi=150)
    print(f"Saved chart to {OUTPUT_CHART}")


def main() -> None:
    missing_files = [name for name in REQUIRED_FILES if not (RESULTS_DIR / name).exists()]
    if missing_files:
        print("Missing files in results/:", ", ".join(missing_files))
        sys.exit(1)

    nft_drops = read_nft_dropped_packets()
    xdp_drops = read_xdp_dropped_packets()
    nft_pps = round(nft_drops / TEST_DURATION_SEC)
    xdp_pps = round(xdp_drops / TEST_DURATION_SEC)

    nft_count, nft_median_ms, nft_p99_ms = read_ping_latency_stats("ping_nft_flood.txt")
    xdp_count, xdp_median_ms, xdp_p99_ms = read_ping_latency_stats("ping_xdp_flood.txt")

    nft_softirq_pct, nft_idle_pct = read_victim_cpu_load("cpu_nft_flood.txt")
    xdp_softirq_pct, xdp_idle_pct = read_victim_cpu_load("cpu_xdp_flood.txt")

    print("=== FINAL --FLOOD SCOREBOARD (15s window) ===")
    print(
        f"nftables : sent={read_packets_sent('hping_nft_flood.txt')} | "
        f"dropped={nft_drops} (~{nft_pps}/s) | "
        f"ping n={nft_count} p50={nft_median_ms:.2f}ms p99={nft_p99_ms:.2f}ms | "
        f"CPU1 %soft={nft_softirq_pct:.2f}% %idle={nft_idle_pct:.2f}%"
    )
    print(
        f"XDP_DROP : sent={read_packets_sent('hping_xdp_flood.txt')} | "
        f"dropped={xdp_drops} (~{xdp_pps}/s) | "
        f"ping n={xdp_count} p50={xdp_median_ms:.2f}ms p99={xdp_p99_ms:.2f}ms | "
        f"CPU1 %soft={xdp_softirq_pct:.2f}% %idle={xdp_idle_pct:.2f}%"
    )

    draw_comparison_chart(
        nft_pps, xdp_pps,
        nft_p99_ms, xdp_p99_ms,
        nft_softirq_pct, xdp_softirq_pct,
    )


if __name__ == "__main__":
    main()
