"""Generate Figures 3, 4 and 5 from the data in Supplementary Material S2."""
import argparse
import csv
import json
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
from matplotlib import pyplot as plt
from matplotlib.lines import Line2D
import numpy as np

ROOT = Path(__file__).resolve().parents[1]
COL = ("#175482", "#A3460C", "#267463", "#515151")
MARK = ("o", "s", "^", "D")
STY = ("-", "--", "-.", ":")
ONE = 88.6 / 25.4

plt.rcParams.update({
    "font.family": "DejaVu Sans", "font.size": 7.0, "axes.labelsize": 7.2,
    "axes.titlesize": 7.5, "legend.fontsize": 6.5, "xtick.labelsize": 6.8, "ytick.labelsize": 6.8,
    "axes.spines.top": False, "axes.spines.right": False, "axes.linewidth": .6,
    "axes.labelpad": 2, "xtick.major.pad": 2, "ytick.major.pad": 2,
    "xtick.major.width": .6, "ytick.major.width": .6, "lines.linewidth": 1.15,
    "pdf.fonttype": 42, "savefig.facecolor": "white"
})


def grid(ax, axis="y"):
    ax.grid(axis=axis, lw=.4, color=".84")
    ax.set_axisbelow(True)


def save(fig, out, n, title):
    fig.savefig(out / f"fig{n}.pdf", metadata={
        "Title": f"Figure {n}. {title}", "Creator": "Matplotlib", "CreationDate": None})
    plt.close(fig)


def data():
    report = json.loads((ROOT / "component_addendum/component_results.json").read_text(encoding="utf-8"))
    with (ROOT / "recorded_results/crt_ablation_summary.csv").open(encoding="utf-8-sig", newline="") as f:
        rows = list(csv.DictReader(f))
    pairs = {(row["arm"], int(row["candidates"])): row for row in rows}
    sizes = sorted(m for arm, m in pairs if arm == "crt")
    if len(rows) != 16 or len(pairs) != len(rows) or sizes != [2, 3, 4, 5, 6, 8, 10, 16]:
        raise ValueError("Expected paired measurements at all eight pool sizes")
    cache = {}
    for arm, width in (("crt", 49), ("encrypted_bundle", 77)):
        cache[arm] = [int(pairs[arm, m]["router_cache_encoded_bytes"]) for m in sizes]
        if cache[arm] != [4 + width*m for m in sizes]:
            raise ValueError(f"Cache sizes disagree with the encoded fields for {arm}")
    crt = {m: pairs["crt", m] for m in sizes}
    for m, row in crt.items():
        if (int(row["preparation_control_bits"]), int(row["activation_control_bits"])) != (2912 + 784*m, 392 + 160*m):
            raise ValueError(f"Control counts disagree with the fields for m={m}")
    bits = report["operations"]["control_bits"]
    if bits["Proposed.mobile"] != int(crt[3]["activation_control_bits"]):
        raise ValueError("Inconsistent activation costs for three candidates")
    # The AHA-BV vector counts the transmitted fields only. The mobile
    # point already held by the receiver is excluded (64 bytes).
    vector = 8 * (13 + 64 + 32 + 20 + 20)
    bars = [int(crt[3]["preparation_control_bits"]), bits["Proposed.mobile"],
            vector, bits["AHA-BV.target"], bits["AHA-BV.mobile"],
            bits["LPHA.mobile"] + bits["LPHA.target"]]
    curves = {}
    for m in (3, 4, 8, 16):
        uses = np.arange(1, m + 1)
        curves[m] = (int(crt[m]["activation_control_bits"]) +
                     int(crt[m]["preparation_control_bits"]) / uses) / 1000
    return bars, curves, sizes, cache, report["matched"]["arms"]


def control(out, bars, curves):
    fig, (up, down) = plt.subplots(2, 1, figsize=(ONE, 64 / 25.4), gridspec_kw={"height_ratios": [1, 1.12]})
    labels = ["Prep.", "Act.", "Vector", "Chal.", "Final", "Req.+reply"]
    up.bar(range(6), bars, color=[COL[0]]*2 + [COL[1]]*3 + [COL[2]], width=.63)
    for i, value in enumerate(bars):
        up.text(i, value + 120, str(value), ha="center", fontsize=6.15)
    up.set(xticks=range(6), xticklabels=labels, ylim=(0, 6550), yticks=[0, 3000, 6000], ylabel="Control (bit)")
    up.set_title("(a) Native fields, before byte padding", loc="left", pad=1.5)
    grid(up)
    for i, (m, values) in enumerate(curves.items()):
        down.plot(range(1, m + 1), values, STY[i], color=COL[i], marker=MARK[i], ms=2.5, label=f"m = {m}")
    down.set(xlim=(.5, 16.5), ylim=(0, 20), xticks=[1, 4, 8, 12, 16], yticks=[0, 10, 20],
             xlabel="Successful distinct-target uses per issuance", ylabel="kbit/use")
    down.set_title("(b) Proposed preparation amortized over uses", loc="left", pad=1)
    down.legend(ncol=2, frameon=False, loc="upper right", borderaxespad=0, handlelength=1.7, columnspacing=.8)
    grid(down)
    fig.subplots_adjust(left=.13, right=.99, top=.93, bottom=.145, hspace=.88)
    save(fig, out, 3, "Control traffic and preparation cost per use")


def storage(out, sizes, cache):
    fig, ax = plt.subplots(figsize=(ONE, 49 / 25.4))
    labels = (("crt", "CRT encoding"), ("encrypted_bundle", "Per-candidate encryption"))
    for i, (arm, label) in enumerate(labels):
        ax.plot(sizes, cache[arm], STY[i], marker=MARK[i], ms=3.6, color=COL[i], label=label)
    ax.set(xlabel="Candidates per issuance", ylabel="Encoded cache (B)",
           xticks=range(2, 17, 2), yticks=[0, 400, 800, 1200], ylim=(0, 1340))
    grid(ax)
    key = ax.legend(frameon=False, loc="upper left")
    # The typeset second label uses the nominal glyph advances.
    if "text.kerning_factor" in matplotlib.rcParams:
        label = key.get_texts()[1]
        label.draw = matplotlib.rc_context({"text.kerning_factor": 12})(label.draw)
    fig.subplots_adjust(left=.17, right=.98, bottom=.21, top=.98)
    save(fig, out, 4, "Router cache size per issuance")


def lifecycle(out, arms):
    # The two endpoints have separate populations. "all" pools the three
    # scenarios before computing the mean and percentile of reached events.
    width, height = 268, 246  # points
    fig = plt.figure(figsize=(width / 72, height / 72))
    fig.patch.set_visible(False)
    labels = ("Proposed", "AHA-BV", "LPHA")
    legends = [Line2D([], [], marker=MARK[j], color=COL[j], ls="none", markersize=4, label=name)
               for j, name in enumerate(labels)]
    panels = (("T_A", "(a) First target acceptance"), ("T_R", "(b) Mobile verifies first service return"))
    for panel, (endpoint, title) in enumerate(panels):
        ax = fig.add_axes([48.6165354 / width, (42.1795276 + 117*(1-panel)) / height,
                           209.013051 / width, 74.8346457 / height])
        for j, arm in enumerate(("CRT", "AHA", "LPHA")):
            for i, group in enumerate(("all", "loss", "withdrawal")):
                stats = arms[arm][group][endpoint]
                y = 2 - i + .17*(1-j)
                ax.plot([stats["mean"], stats["p95"]], [y, y], color=COL[j], lw=.9, ls=STY[j])
                ax.plot(stats["mean"], y, color=COL[j], marker=MARK[j], ms=4)
                ax.plot(stats["p95"], y, mec=COL[j], mfc="white", marker=MARK[j], ms=4)
        ax.set_title(title, loc="left", pad=3)
        ax.set_xlabel("Time from trigger (ms)")
        ax.set(yticks=[2, 1, 0], yticklabels=["All", "Link loss", "Withdrawal"],
               ylim=(-.47, 2.47), xlim=(0, 400), xticks=[0, 100, 200, 300, 400])
        grid(ax, "x")
    legends.extend([Line2D([], [], marker="o", color=".2", ls="none", ms=3.8, label="Mean"),
                    Line2D([], [], marker="o", mfc="white", color=".2", ls="none", ms=3.8, label="95th percentile")])
    fig.legend(handles=legends, ncol=5, loc="lower center", frameon=False, columnspacing=1.8,
               handlelength=1, borderaxespad=0, bbox_to_anchor=(134.07874/width, 0))
    save(fig, out, 5, "Target acceptance and verified service return")


def figures(out):
    out.mkdir(parents=True, exist_ok=True)
    for n in (3, 4, 5):
        if (out / f"fig{n}.pdf").exists():
            raise FileExistsError("Use a new output directory to preserve existing figures")
    bars, curves, sizes, cache, arms = data()
    control(out, bars, curves)
    storage(out, sizes, cache)
    lifecycle(out, arms)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("out", type=Path, help="Output directory for fig3.pdf, fig4.pdf and fig5.pdf")
    figures(parser.parse_args().out)
