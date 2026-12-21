"""Chia dev/test (seed cố định), cân bằng 0/1, phân tầng theo loại tấn công.

Nguyên tắc:
  * Chỉ dùng alert đã khớp flow (matched=1); alert không khớp đã bị loại (đếm trong label_report_*.json).
  * Đơn vị chia là flow (day, flow_id): mọi alert cùng flow nằm cùng một split -> tránh rò rỉ dev/test.
  * Mỗi flow lấy tối đa --max-per-flow alert để flow sinh nhiều alert không lấn át.
  * Test: --test-pos-per-type alert dương mỗi loại tấn công (loại ít hơn thì lấy hết), số âm = số dương.
  * Dev: nhỏ, chỉ để chỉnh prompt. Loại tấn công chỉ có 1 flow (Heartbleed) đưa hết vào test.

    python3 src/make_splits.py
"""
import argparse
import csv
import json
import random
from collections import Counter, defaultdict
from pathlib import Path

DAYS = ("tuesday", "wednesday")


def load() -> list[dict]:
    rows = []
    for d in DAYS:
        with open(f"data/processed/alerts_{d}_labeled.csv", encoding="utf-8", newline="") as fh:
            for r in csv.DictReader(fh):
                if r["matched"] == "1":
                    r["day"] = d
                    rows.append(r)
    return rows


def sample(groups: list[list[dict]], n: int, max_per_flow: int, rng: random.Random) -> list[dict]:
    """Lấy tối đa n alert từ danh sách flow (đã xáo), mỗi flow tối đa max_per_flow alert.
    Duyệt vòng: mỗi vòng lấy 1 alert/flow để trải đều trên nhiều flow nhất có thể."""
    pools = [rng.sample(g, len(g))[:max_per_flow] for g in groups]
    out, k = [], 0
    while len(out) < n and any(k < len(p) for p in pools):
        for p in pools:
            if k < len(p) and len(out) < n:
                out.append(p[k])
        k += 1
    return out


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--dev-frac", type=float, default=0.2, help="tỉ lệ flow mỗi loại đưa vào pool dev")
    ap.add_argument("--test-pos-per-type", type=int, default=50)
    ap.add_argument("--dev-pos-per-type", type=int, default=8)
    ap.add_argument("--max-per-flow", type=int, default=3)
    ap.add_argument("--outdir", type=Path, default=Path("data/splits"))
    args = ap.parse_args()
    rng = random.Random(args.seed)

    rows = load()
    # Gom theo loại -> flow
    by_type: dict[str, dict] = defaultdict(lambda: defaultdict(list))
    for r in rows:
        by_type[r["attack_type"]][(r["day"], r["flow_id"])].append(r)

    dev, test = [], []
    # Sắp xếp key để thứ tự tất định trước khi xáo bằng rng
    for t in sorted(by_type):
        if t == "BENIGN":
            continue
        flows = [by_type[t][k] for k in sorted(by_type[t])]
        rng.shuffle(flows)
        n_dev = int(len(flows) * args.dev_frac) if len(flows) > 1 else 0
        dev += sample(flows[:n_dev], args.dev_pos_per_type, args.max_per_flow, rng)
        test += sample(flows[n_dev:], args.test_pos_per_type, args.max_per_flow, rng)

    # Âm: chia flow benign theo dev_frac, lấy số lượng bằng số dương của từng split
    ben = [by_type["BENIGN"][k] for k in sorted(by_type["BENIGN"])]
    rng.shuffle(ben)
    n_dev = int(len(ben) * args.dev_frac)
    dev += sample(ben[:n_dev], len(dev), args.max_per_flow, rng)
    test += sample(ben[n_dev:], len(test), args.max_per_flow, rng)

    # Kiểm tra không có flow nào nằm ở cả 2 split
    fk = lambda rs: {(r["day"], r["flow_id"]) for r in rs}
    assert not fk(dev) & fk(test), "flow bị trùng giữa dev và test"

    args.outdir.mkdir(parents=True, exist_ok=True)
    summary = {"seed": args.seed, "args": {k: str(v) for k, v in vars(args).items()}}
    for name, rs in (("dev", dev), ("test", test)):
        rs.sort(key=lambda r: r["alert_id"])
        (args.outdir / f"{name}_ids.txt").write_text("\n".join(r["alert_id"] for r in rs) + "\n", encoding="utf-8")
        with (args.outdir / f"{name}.csv").open("w", newline="", encoding="utf-8") as fh:
            w = csv.DictWriter(fh, fieldnames=list(rs[0].keys()))
            w.writeheader()
            w.writerows(rs)
        summary[name] = {
            "n": len(rs),
            "label": dict(Counter(r["label"] for r in rs)),
            "attack_type": dict(Counter(r["attack_type"] for r in rs).most_common()),
            "flows_per_type": {t: len(fk([r for r in rs if r["attack_type"] == t]))
                               for t in sorted({r["attack_type"] for r in rs})},
            "day": dict(Counter(r["day"] for r in rs)),
            "severity_by_label": {lab: dict(sorted(Counter(r["severity"] for r in rs if r["label"] == lab).items()))
                                  for lab in ("0", "1")},
        }
    (args.outdir / "split_summary.json").write_text(json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps({k: summary[k] for k in ("dev", "test")}, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
