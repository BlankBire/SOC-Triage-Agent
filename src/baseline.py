"""Baseline B0: decision = 1 nếu severity Suricata <= ngưỡng. Thử ngưỡng 1, 2, 3.

    python3 src/baseline.py                 # test set (data/splits/test.csv)
    python3 src/baseline.py --split natural # mọi alert đã khớp flow của 2 ngày (phân phối tự nhiên)
"""
import argparse
import csv
import json
from collections import defaultdict
from pathlib import Path

THRESHOLDS = (1, 2, 3)


def load(split: str) -> list[dict]:
    if split == "natural":
        rows = []
        for d in ("tuesday", "wednesday"):
            with open(f"data/processed/alerts_{d}_labeled.csv", encoding="utf-8", newline="") as fh:
                rows += [r for r in csv.DictReader(fh) if r["matched"] == "1"]
        return rows
    with open(f"data/splits/{split}.csv", encoding="utf-8", newline="") as fh:
        return list(csv.DictReader(fh))


def metrics(y_true: list[int], y_pred: list[int]) -> dict:
    tp = sum(t == 1 and p == 1 for t, p in zip(y_true, y_pred))
    fp = sum(t == 0 and p == 1 for t, p in zip(y_true, y_pred))
    fn = sum(t == 1 and p == 0 for t, p in zip(y_true, y_pred))
    tn = sum(t == 0 and p == 0 for t, p in zip(y_true, y_pred))
    div = lambda a, b: round(a / b, 4) if b else 0.0
    prec, rec = div(tp, tp + fp), div(tp, tp + fn)
    return {"precision": prec, "recall": rec, "f1": div(2 * prec * rec, prec + rec),
            "fpr": div(fp, fp + tn), "tp": tp, "fp": fp, "fn": fn, "tn": tn}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--split", default="test", help="test | dev | natural")
    args = ap.parse_args()
    rows = load(args.split)
    y = [int(r["label"]) for r in rows]

    out = {"split": args.split, "n": len(rows), "n_pos": sum(y), "thresholds": {}}
    preds_path = Path(f"results/baseline_b0_{args.split}_preds.jsonl")
    preds_path.parent.mkdir(parents=True, exist_ok=True)
    preds = {r["alert_id"]: {"alert_id": r["alert_id"], "label": int(r["label"]),
                             "attack_type": r["attack_type"], "severity": int(r["severity"])} for r in rows}
    for th in THRESHOLDS:
        p = [1 if int(r["severity"]) <= th else 0 for r in rows]
        m = metrics(y, p)
        # Recall (tỉ lệ được đánh dấu 1) theo từng loại; với BENIGN đây chính là FPR của nhóm đó
        per = defaultdict(lambda: [0, 0])
        for r, pi in zip(rows, p):
            per[r["attack_type"]][0] += pi
            per[r["attack_type"]][1] += 1
        m["flagged_rate_by_type"] = {t: f"{a}/{b}" for t, (a, b) in sorted(per.items())}
        out["thresholds"][f"severity<={th}"] = m
        for r, pi in zip(rows, p):
            preds[r["alert_id"]][f"decision_sev_le_{th}"] = pi

    best = max(out["thresholds"].items(), key=lambda kv: kv[1]["f1"])
    out["best_by_f1"] = best[0]
    with preds_path.open("w", encoding="utf-8") as fh:
        for v in preds.values():
            fh.write(json.dumps(v, ensure_ascii=False) + "\n")
    Path(f"results/baseline_b0_{args.split}.json").write_text(json.dumps(out, indent=2, ensure_ascii=False), encoding="utf-8")

    print(f"B0 trên split={args.split}: n={out['n']}, dương={out['n_pos']}")
    print(f"{'ngưỡng':12} {'P':>7} {'R':>7} {'F1':>7} {'FPR':>7}   TP   FP    FN    TN")
    for k, m in out["thresholds"].items():
        print(f"{k:12} {m['precision']:7.4f} {m['recall']:7.4f} {m['f1']:7.4f} {m['fpr']:7.4f} "
              f"{m['tp']:4} {m['fp']:4} {m['fn']:5} {m['tn']:5}")
    print("Tốt nhất theo F1:", out["best_by_f1"])
    for k, m in out["thresholds"].items():
        print(f"  {k}: {m['flagged_rate_by_type']}")


if __name__ == "__main__":
    main()
