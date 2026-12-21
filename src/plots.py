"""Biểu đồ PNG cho báo cáo (đọc kết quả đã tính, không gọi API).

    python3 src/evaluate.py && python3 src/evaluate.py --runs anon1 --tag anon && python3 src/error_analysis.py
    .venv/bin/python src/plots.py           # -> results/figures/*.png

Màu: bảng categorical mặc định của skill dataviz (3 ô đầu đã kiểm định CVD), nền sáng, ảnh tĩnh.
"""
import json
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

OUT = Path("results/figures")
SERIES = ["#257de0", "#f47230", "#00b894"]       # slot 1-3, thứ tự cố định
# màu đi theo phương pháp, không theo thứ tự xuất hiện trong từng biểu đồ
COLOR = {"b0": SERIES[0], "agent": SERIES[1], "anon": SERIES[2]}
INK, INK2, GRID, AXIS = "#191919", "#666666", "#e7e7e7", "#c2c2c2"
GAP = "#ffffff"                                     # viền 2px màu nền giữa các cột kề nhau

plt.rcParams.update({
    "font.family": "DejaVu Sans", "font.size": 10, "text.color": INK, "axes.labelcolor": INK2,
    "xtick.color": INK2, "ytick.color": INK2, "axes.edgecolor": AXIS, "axes.spines.top": False,
    "axes.spines.right": False, "axes.grid": True, "grid.color": GRID, "grid.linewidth": 0.8,
    "axes.axisbelow": True, "figure.dpi": 150, "savefig.bbox": "tight", "legend.frameon": False,
})


def load(p):
    p = Path(p)
    return json.loads(p.read_text(encoding="utf-8")) if p.exists() else None


def frac(s: str) -> tuple[int, int]:
    a, b = s.split("/")
    return int(a), int(b)


def bar_style(**kw):
    return dict(edgecolor=GAP, linewidth=1.5, **kw)


def fig_metrics(ev, anon):
    """Precision/Recall/F1/FPR: B0 tốt nhất, agent (TB ± độ lệch chuẩn 3 lượt), agent ẩn danh."""
    keys, names = ["precision", "recall", "f1", "fpr"], ["Precision", "Recall", "F1", "FPR (thấp hơn tốt hơn)"]
    series = [("B0: severity ≤ 3", [ev["methods"]["B0 severity<=3"][k] for k in keys], None, "b0"),
              ("Agent (TB 3 lượt)", [ev["agent_mean"][k] for k in keys], [ev["agent_std"][k] for k in keys], "agent")]
    if anon:
        series.append(("Agent, IP ẩn danh (1 lượt)", [anon["methods"]["Agent anon1"][k] for k in keys], None, "anon"))
    w = 0.8 / len(series)
    fig, ax = plt.subplots(figsize=(8, 4))
    for i, (name, vals, err, who) in enumerate(series):
        xs = [j + (i - (len(series) - 1) / 2) * w for j in range(len(keys))]
        ax.bar(xs, vals, w, color=COLOR[who], label=name, yerr=err, ecolor=INK, capsize=2, **bar_style())
        for x, v in zip(xs, vals):
            ax.text(x, v + 0.015, f"{v:.2f}", ha="center", va="bottom", fontsize=8, color=INK)
    ax.set_xticks(range(len(keys)), names)
    ax.set_ylim(0, 1.12)
    ax.set_ylabel("Giá trị")
    ax.grid(axis="x", visible=False)
    ax.set_title(f"Agent và B0 trên test (n={ev['n']}, cân bằng 0/1)", loc="left", fontsize=11)
    ax.legend(loc="upper center", bbox_to_anchor=(0.5, -0.1), ncol=len(series))
    fig.savefig(OUT / "metrics_test.png")
    plt.close(fig)


def fig_by_type(ev, anon):
    """Tỉ lệ alert bị đánh dấu 1 theo loại. Với BENIGN đây chính là FPR."""
    order = ["BENIGN", "FTP-Patator", "DoS Hulk", "DoS GoldenEye", "DoS Slowhttptest", "Heartbleed"]
    series = [("Agent (đa số phiếu 3 lượt)", ev["methods"]["Agent (đa số phiếu)"]["flagged_by_type"], "agent")]
    if anon:
        series.append(("Agent, IP ẩn danh (1 lượt)", anon["methods"]["Agent anon1"]["flagged_by_type"], "anon"))
    h = 0.8 / len(series)
    fig, ax = plt.subplots(figsize=(8, 4))
    for i, (name, ft, who) in enumerate(series):
        ys = [j + (i - (len(series) - 1) / 2) * h for j in range(len(order))]
        vals = [frac(ft[t]) for t in order]
        ax.barh(ys, [a / b * 100 for a, b in vals], h, color=COLOR[who], label=name, **bar_style())
        for y, (a, b) in zip(ys, vals):
            ax.text(a / b * 100 + 1, y, f"{a}/{b}", va="center", fontsize=8, color=INK)
    n_type = {t: frac(series[0][1][t])[1] for t in order}
    ax.set_yticks(range(len(order)), [f"{t}  (n={n_type[t]})" if t != "BENIGN" else f"Lành tính  (n={n_type[t]})"
                                      for t in order])
    ax.invert_yaxis()
    ax.set_xlim(0, 112)
    ax.set_xlabel("% alert agent đánh dấu cần ưu tiên (lành tính: thấp hơn tốt hơn)")
    ax.grid(axis="y", visible=False)
    ax.set_title("Tỉ lệ đánh dấu theo loại alert (B0 severity ≤ 3 đánh dấu 100% mọi loại)", loc="left", fontsize=11)
    ax.legend(loc="upper center", bbox_to_anchor=(0.5, -0.16), ncol=len(series))
    fig.savefig(OUT / "flag_rate_by_type_test.png")
    plt.close(fig)


def fig_fp_groups(ea):
    """Báo nhầm theo nhóm signature (alert lành tính)."""
    g = [(k, v) for k, v in ea["by_group"].items() if v.get("benign_n")]
    g.sort(key=lambda kv: -kv[1]["benign_wrong"] / kv[1]["benign_n"])
    fig, ax = plt.subplots(figsize=(8, 3.6))
    vals = [v["benign_wrong"] / v["benign_n"] * 100 for _, v in g]
    ax.barh(range(len(g)), vals, 0.6, color=COLOR["agent"], **bar_style())
    for y, (_, v) in enumerate(g):
        ax.text(v["benign_wrong"] / v["benign_n"] * 100 + 1, y, f"{v['benign_wrong']}/{v['benign_n']}",
                va="center", fontsize=8, color=INK)
    ax.set_yticks(range(len(g)), [k for k, _ in g])
    ax.invert_yaxis()
    ax.set_xlim(0, 100)
    ax.set_xlabel("% alert lành tính bị agent báo nhầm (đa số phiếu 3 lượt)")
    ax.grid(axis="y", visible=False)
    ax.set_title(f"Báo nhầm tập trung ở nhóm tên miền/DNS và Kerberos ({ea['fp_total']} ca)", loc="left",
                 fontsize=11)
    fig.savefig(OUT / "false_positives_by_group_test.png")
    plt.close(fig)


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    ev = load("results/eval_test.json")
    anon = load("results/eval_test_anon.json")
    ea = load("results/error_analysis_test.json")
    if ev is None:
        raise SystemExit("Chưa có results/eval_test.json: chạy src/evaluate.py trước.")
    fig_metrics(ev, anon)
    fig_by_type(ev, anon)
    if ea:
        fig_fp_groups(ea)
    print("Đã ghi:", ", ".join(sorted(p.name for p in OUT.glob("*.png"))))


if __name__ == "__main__":
    main()
