import re
from pathlib import Path
import matplotlib.pyplot as plt

RESULTS = Path("results")
OUT_PNG = RESULTS / "benchmark_equal_charts.png"

def parse_sender(fname):
    text = (RESULTS / fname).read_text()
    m = re.search(r"Sent:\s*(\d+).*Elapsed:\s*([0-9.]+)\s*s.*Actual rate:\s*(\d+)", text)
    return (int(m.group(1)), float(m.group(2)), float(m.group(3))) if m else (0, 15.0, 0.0)

def parse_nft_drops():
    m = re.search(r"counter packets (\d+)", (RESULTS / "nft_equal_count.txt").read_text())
    return int(m.group(1)) if m else 0

def parse_xdp_drops():
    hits = re.findall(r"DROP:\s*(\d+)\s*\(", (RESULTS / "xdp_equal.log").read_text())
    return int(hits[-1]) if hits else 0

def parse_ping(fname):
    s = sorted(float(v) for v in re.findall(r"time=([0-9.]+)", (RESULTS / fname).read_text()))
    return (len(s), s[len(s) // 2], s[min(len(s) - 1, int(len(s) * 0.99))]) if s else (0, 0.0, 0.0)

def parse_cpu1(fname):
    sc, ic = 7, 11
    for line in (RESULTS / fname).read_text().splitlines():
        c = line.split()
        if not c or not c[0].startswith("Average"):
            continue
        if "%soft" in c:
            sc, ic = c.index("%soft"), c.index("%idle")
        elif len(c) > max(sc, ic) and c[1] == "1":
            return float(c[sc]), float(c[ic])
    return 0.0, 0.0

ns, nsec, nr = parse_sender("sender_nft_equal.txt")
xs, xsec, xr = parse_sender("sender_xdp_equal.txt")
nd, xd = parse_nft_drops(), parse_xdp_drops()
nn, np50, np99 = parse_ping("ping_nft_equal.txt")
xn, xp50, xp99 = parse_ping("ping_xdp_equal.txt")
nsoft, nidle = parse_cpu1("cpu_nft_equal.txt")
xsoft, xidle = parse_cpu1("cpu_xdp_equal.txt")

print("=== EQUAL-LOAD SCOREBOARD (600,000 TCP SYN @ 40,000 pps) ===")
print(f"nftables : sent={ns} dropped={nd} rate={nr:.0f} pps ({nsec:.2f}s) | ping n={nn} p50={np50:.3f}ms p99={np99:.3f}ms | CPU1 %soft={nsoft:.2f}% %idle={nidle:.2f}%")
print(f"XDP_DROP : sent={xs} dropped={xd} rate={xr:.0f} pps ({xsec:.2f}s) | ping n={xn} p50={xp50:.3f}ms p99={xp99:.3f}ms | CPU1 %soft={xsoft:.2f}% %idle={xidle:.2f}%")

labels, colors = ["nftables (inet)", "XDP_DROP (SKB)"], ["#d95f02", "#1b9e77"]
panels = [
    ("Dropped Packets\n(Equal 600k Sent)", [nd, xd], "packets", "{:,.0f}"),
    ("Client p99 Latency\n(Lower = Better)", [np99, xp99], "ms", "{:.3f} ms"),
    ("CPU 1 %soft @ 40k pps\n(Lower = Better)", [nsoft, xsoft], "% CPU", "{:.2f}%"),
]
fig, axes = plt.subplots(1, 3, figsize=(13, 4.5))
for ax, (title, vals, ylabel, fmt) in zip(axes, panels):
    bars = ax.bar(labels, vals, color=colors, width=0.55)
    ax.set_title(title, fontsize=11, fontweight="bold", pad=10)
    ax.set_ylabel(ylabel)
    top = max(vals) if max(vals) > 0 else 1
    ax.set_ylim(0, top * 1.25)
    ax.grid(axis="y", linestyle="--", alpha=0.35)
    for bar, val in zip(bars, vals):
        ax.text(bar.get_x() + bar.get_width() / 2, val + top * 0.03, fmt.format(val), ha="center", va="bottom", fontweight="bold")
fig.suptitle("Controlled Equal-Load Test: 600,000 TCP SYN @ 40,000 pps (15 s exact, SKB mode)", fontsize=12, fontweight="bold")
plt.tight_layout()
plt.savefig(OUT_PNG, dpi=150)
print(f"Saved chart to {OUT_PNG}")
