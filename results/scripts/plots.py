"""Build the summary tables and all figures from results/data/*.csv.

Needs matplotlib and numpy (no project code). Run after the measurement
scripts:

    python results/scripts/plots.py   ->  results/data/zk_summary.csv
                                          results/plots/*.png
Proving times for configurations that were not run on this machine are
projected from the measured runs with a least-squares cost model
(time = padded_cycles / throughput + per_segment_overhead * segments); the
``source`` column says which rows are measured and which are projected.
"""

from __future__ import annotations

import csv
from collections import defaultdict
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
import numpy as np  # noqa: E402
from matplotlib.patches import Patch  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
DATA = ROOT / "results" / "data"
PLOTS = ROOT / "results" / "plots"
SETS = ["MAYO-TOY", "MAYO-1", "MAYO-2", "MAYO-3", "MAYO-5"]
COLORS = {"MAYO-TOY": "#9aa5b1", "MAYO-1": "#2a78d6", "MAYO-2": "#1baa7d",
          "MAYO-3": "#e07b39", "MAYO-5": "#a1469e"}
SECURITY = {"MAYO-TOY": "toy (insecure)", "MAYO-1": "NIST L1", "MAYO-2": "NIST L1",
            "MAYO-3": "NIST L3", "MAYO-5": "NIST L5"}

plt.rcParams.update({
    "figure.dpi": 150, "savefig.bbox": "tight", "font.size": 10,
    "axes.spines.top": False, "axes.spines.right": False, "axes.grid": True,
    "grid.alpha": 0.3, "legend.frameon": False,
})


def read(name: str) -> list[dict[str, str]]:
    path = DATA / name
    if not path.is_file():
        return []
    with path.open(encoding="utf-8") as handle:
        return list(csv.DictReader(handle))


def save(fig, name: str) -> None:
    PLOTS.mkdir(parents=True, exist_ok=True)
    fig.savefig(PLOTS / name)
    plt.close(fig)
    print(f"wrote results/plots/{name}")


def fit(rows: list[dict[str, str]]) -> tuple[float, float]:
    """seconds = padded / throughput + overhead * segments (least squares, >= 0)."""
    x = np.array([[float(r["padded_cycles"]), float(r["segments"])] for r in rows])
    y = np.array([float(r["prove_s"]) for r in rows])
    if len(rows) >= 2 and np.linalg.matrix_rank(x) == 2:
        coef, *_ = np.linalg.lstsq(x, y, rcond=None)
        if coef[0] > 0 and coef[1] >= 0:
            return float(coef[0]), float(coef[1])
    per_cycle = float(np.sum(y) / np.sum(x[:, 0]))
    return per_cycle, 0.0


def summary() -> list[dict[str, object]]:
    cycles = read("zk_cycles.csv")
    proofs = read("zk_proofs.csv")
    measured = {(r["parameter_set"], r["ring_size"], r["receipt_kind"]): r for r in proofs}
    out = []
    for kind in ("succinct", "composite"):
        rows = [r for r in proofs if r["receipt_kind"] == kind]
        if not rows:
            continue
        per_cycle, per_segment = fit(rows)
        size = [float(r["proof_bytes"]) / int(r["segments"]) for r in rows]
        succinct_size = np.median([float(r["proof_bytes"]) for r in rows])
        # Succinct receipts verify in constant time; composite ones per segment.
        verify_ms = np.median([float(r["verify_ms"]) / int(r["segments"]) for r in rows])
        if kind == "succinct":
            verify_ms = np.median([float(r["verify_ms"]) for r in rows])
        for c in cycles:
            key = (c["parameter_set"], c["ring_size"], kind)
            m = measured.get(key)
            segments = int(c["segments"])
            if m:
                prove, ver, nbytes, source = float(m["prove_s"]), float(m["verify_ms"]), int(m["proof_bytes"]), "measured"
            else:
                prove = per_cycle * int(c["padded_cycles"]) + per_segment * segments
                if kind == "succinct":
                    ver, nbytes = verify_ms, int(succinct_size)
                else:
                    ver = verify_ms * segments
                    nbytes = int(np.median(size) * segments)
                source = "projected"
            out.append({
                "parameter_set": c["parameter_set"], "security": SECURITY[c["parameter_set"]],
                "ring_size": int(c["ring_size"]), "receipt_kind": kind,
                "user_cycles": int(c["user_cycles"]), "padded_cycles": int(c["padded_cycles"]),
                "segments": segments, "prove_s": round(prove, 1), "verify_ms": round(ver, 1),
                "proof_bytes": nbytes, "source": source,
            })
    if out:
        with (DATA / "zk_summary.csv").open("w", newline="", encoding="utf-8") as handle:
            writer = csv.DictWriter(handle, fieldnames=list(out[0]))
            writer.writeheader()
            writer.writerows(out)
        print("wrote results/data/zk_summary.csv")
    return out


def fig_cycles_by_set(cycles) -> None:
    ring2 = {r["parameter_set"]: r for r in cycles if r["ring_size"] == "2"}
    fig, ax = plt.subplots(figsize=(6.4, 3.6))
    names = [s for s in SETS if s in ring2]
    values = [int(ring2[s]["user_cycles"]) / 1e6 for s in names]
    bars = ax.bar(names, values, color=[COLORS[s] for s in names], width=0.6)
    for bar, s in zip(bars, names):
        ax.annotate(f"{int(ring2[s]['user_cycles'])/1e6:.2f}M\n{ring2[s]['segments']} seg",
                    (bar.get_x() + bar.get_width() / 2, bar.get_height()),
                    ha="center", va="bottom", fontsize=8, xytext=(0, 2), textcoords="offset points")
    ax.set_yscale("log")
    ax.set_ylabel("zkVM cycles (millions, log)")
    ax.set_title("Guest cost per MAYO parameter set (ring of 2)")
    ax.set_xticks(range(len(names)), [f"{s}\n{SECURITY[s]}" for s in names])
    ax.set_ylim(top=max(values) * 4)
    save(fig, "fig1_cycles_per_parameter_set.png")


def fig_cycles_vs_ring(cycles) -> None:
    by_set = defaultdict(list)
    for r in cycles:
        by_set[r["parameter_set"]].append((int(r["ring_size"]), int(r["user_cycles"])))
    fig, (left, right) = plt.subplots(1, 2, figsize=(10, 3.6))
    for s in SETS:
        if s not in by_set:
            continue
        pts = sorted(by_set[s])
        x = [p[0] for p in pts]
        left.plot(x, [p[1] / 1e6 for p in pts], "o-", color=COLORS[s], label=s)
        right.plot(x, [100 * (p[1] / pts[0][1] - 1) for p in pts], "o-", color=COLORS[s], label=s)
    for ax in (left, right):
        ax.set_xscale("log", base=2)
        ax.set_xticks([2, 4, 8, 16, 32], ["2", "4", "8", "16", "32"])
        ax.set_xlabel("ring size (hospitals)")
    left.set_yscale("log")
    left.set_ylabel("zkVM cycles (millions, log)")
    left.set_title("Guest cycles vs ring size")
    right.set_ylabel("increase over ring of 2 (%)")
    right.set_title("Relative growth with ring size")
    right.legend(fontsize=8)
    save(fig, "fig2_cycles_vs_ring_size.png")


def fig_proving_time(summary_rows) -> None:
    rows = [r for r in summary_rows if r["ring_size"] == 2 and r["receipt_kind"] == "succinct"]
    if not rows:
        return
    fig, ax = plt.subplots(figsize=(6.4, 3.6))
    names = [r["parameter_set"] for r in rows]
    minutes = [r["prove_s"] / 60 for r in rows]
    bars = ax.bar(names, minutes, color=[COLORS[n] for n in names], width=0.6)
    for bar, r in zip(bars, rows):
        if r["source"] != "measured":
            bar.set_hatch("///")
            bar.set_alpha(0.6)
        ax.annotate(f"{r['prove_s']/60:.1f} min", (bar.get_x() + bar.get_width() / 2, bar.get_height()),
                    ha="center", va="bottom", fontsize=8, xytext=(0, 2), textcoords="offset points")
    ax.set_yscale("log")
    ax.set_ylabel("proving time (minutes, log)")
    ax.set_title("Proof generation on a laptop CPU (i7-8550U), ring of 2")
    ax.set_ylim(top=max(minutes) * 4)
    ax.legend(handles=[Patch(color="grey", label="measured"),
                       Patch(facecolor="white", edgecolor="black", hatch="///",
                             label="projected from cost model")], fontsize=8, loc="upper left")
    save(fig, "fig3_proving_time.png")


def fig_proof_size(summary_rows) -> None:
    fig, (left, right) = plt.subplots(1, 2, figsize=(10, 3.6))
    for kind, style in (("succinct", "-"), ("composite", "--")):
        for s in ("MAYO-TOY", "MAYO-3"):
            pts = sorted((r["ring_size"], r) for r in summary_rows
                         if r["receipt_kind"] == kind and r["parameter_set"] == s)
            if not pts:
                continue
            x = [p[0] for p in pts]
            for ax, field, scale in ((left, "proof_bytes", 1024), (right, "verify_ms", 1)):
                y = [p[1][field] / scale for p in pts]
                ax.plot(x, y, style, color=COLORS[s], label=f"{s} {kind}")
                for xi, yi, p in zip(x, y, pts):
                    hollow = p[1]["source"] != "measured"
                    ax.plot(xi, yi, "o", color=COLORS[s], markerfacecolor="white" if hollow else COLORS[s])
    for ax in (left, right):
        ax.set_xscale("log", base=2)
        ax.set_xticks([2, 4, 8, 16, 32], ["2", "4", "8", "16", "32"])
        ax.set_xlabel("ring size (hospitals)")
        ax.set_yscale("log")
    left.set_ylabel("proof size (KiB, log)")
    left.set_title("Proof size vs ring size")
    right.set_ylabel("verification time (ms, log)")
    right.set_title("Server verification time vs ring size")
    left.legend(fontsize=8, title="filled = measured, hollow = projected", title_fontsize=7)
    save(fig, "fig4_proof_size_and_verification.png")


def fig_latency(summary_rows) -> None:
    overhead = [r for r in read("protocol_overhead.csv") if r["profile"].startswith("192")]
    lookup = {r["step"]: float(r["mean_ms"]) for r in overhead}
    zk = {(r["parameter_set"], r["receipt_kind"]): r for r in summary_rows if r["ring_size"] == 8}
    if not lookup or ("MAYO-3", "succinct") not in zk:
        return
    mayo3 = zk[("MAYO-3", "succinct")]
    steps = [
        ("Hospital: encrypt features (ML-KEM-768, AES-256-GCM)", lookup["encrypt request (KEM+HKDF+AES-GCM)"], "#2a78d6"),
        (f"Hospital: ZK-LRS proof (MAYO-3, ring 8){'' if mayo3['source'] == 'measured' else ' [projected]'}",
         mayo3["prove_s"] * 1000, "#e07b39"),
        ("Server: protocol checks", lookup["validate request (format, epoch, freshness, replay, rate limit)"], "#1baa7d"),
        ("Server: verify ZK-LRS proof", mayo3["verify_ms"], "#a1469e"),
        ("Server: decrypt + infer + sign (ML-DSA-65)",
         lookup["full handling (validate + decrypt + infer + sign response)"]
         - lookup["validate request (format, epoch, freshness, replay, rate limit)"], "#1baa7d"),
        ("Hospital: verify + decrypt response", lookup["verify + decrypt response"], "#2a78d6"),
    ]
    fig, ax = plt.subplots(figsize=(8, 3.4))
    labels = [s[0] for s in steps][::-1]
    values = [s[1] for s in steps][::-1]
    ax.barh(labels, values, color=[s[2] for s in steps][::-1])
    for i, v in enumerate(values):
        text = f"{v/1000/60:.0f} min" if v > 60_000 else (f"{v/1000:.2f} s" if v > 1000 else f"{v:.2f} ms")
        ax.annotate(text, (v, i), xytext=(3, 0), textcoords="offset points", va="center", fontsize=8)
    ax.set_xscale("log")
    ax.set_xlabel("time (ms, log)")
    ax.set_title("Cost of one request by step (192-bit suite, MAYO-3, ring of 8)")
    ax.set_xlim(right=max(values) * 8)
    save(fig, "fig5_request_latency_breakdown.png")


def fig_primitives() -> None:
    rows = read("primitives.csv")
    if not rows:
        return
    fig, ax = plt.subplots(figsize=(8, 4.4))
    rows = [r for r in rows if "keystore" not in r["primitive"]]
    labels = [f"{r['primitive']} {r['operation']}" for r in rows][::-1]
    means = [float(r["mean_ms"]) * 1000 for r in rows][::-1]
    sds = [float(r["sd_ms"]) * 1000 for r in rows][::-1]
    colors = ["#2a78d6" if "KEM" in l else "#e07b39" if "DSA" in l else "#1baa7d" for l in labels]
    ax.barh(labels, means, xerr=sds, color=colors, error_kw={"elinewidth": 0.8, "alpha": 0.6})
    ax.set_xscale("log")
    ax.set_xlabel("time per operation (µs, log; mean ± sd)")
    ax.set_title("Post-quantum and symmetric primitives (one core)")
    ax.tick_params(axis="y", labelsize=8)
    save(fig, "fig6_primitives.png")


def fig_anonymity_cost(summary_rows) -> None:
    prims = {(r["primitive"], r["operation"]): r for r in read("primitives.csv")}
    if ("ML-DSA-65", "sign") not in prims:
        return
    zk = {r["parameter_set"]: r for r in summary_rows
          if r["ring_size"] == 8 and r["receipt_kind"] == "succinct"}
    rows = [("ML-DSA-65\nno anonymity", float(prims[("ML-DSA-65", "sign")]["mean_ms"]),
             float(prims[("ML-DSA-65", "verify")]["mean_ms"]),
             int(prims[("ML-DSA-65", "sign")]["output_bytes"]), True)]
    for s in ("MAYO-2", "MAYO-3", "MAYO-5"):
        if s in zk:
            rows.append((f"LRS\n{s}", zk[s]["prove_s"] * 1000, zk[s]["verify_ms"],
                         zk[s]["proof_bytes"], zk[s]["source"] == "measured"))
    fig, axes = plt.subplots(1, 3, figsize=(11, 3.4))
    names = [r[0] for r in rows]
    colors = ["#9aa5b1"] + [COLORS[s] for s in ("MAYO-2", "MAYO-3", "MAYO-5")][: len(rows) - 1]
    for ax, idx, title, unit in ((axes[0], 1, "Sign / prove", "ms"), (axes[1], 2, "Verify", "ms"),
                                 (axes[2], 3, "Signature / proof size", "bytes")):
        values = [r[idx] for r in rows]
        bars = ax.bar(names, values, color=colors)
        if idx == 1:
            for bar, r in zip(bars, rows):
                if not r[4]:
                    bar.set_hatch("///")
        ax.set_yscale("log")
        ax.set_title(title)
        ax.set_ylabel(f"{unit} (log)")
        ax.tick_params(axis="x", labelsize=7)
    fig.suptitle("Cost of anonymity: ML-DSA-65 vs ZK linkable ring signature (ring of 8; hatched = projected)", y=1.03)
    save(fig, "fig7_anonymity_cost.png")


def main() -> None:
    cycles = read("zk_cycles.csv")
    rows = summary()
    if cycles:
        fig_cycles_by_set(cycles)
        fig_cycles_vs_ring(cycles)
    fig_proving_time(rows)
    fig_proof_size(rows)
    fig_latency(rows)
    fig_primitives()
    fig_anonymity_cost(rows)


if __name__ == "__main__":
    main()
