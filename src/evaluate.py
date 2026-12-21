"""So sánh agent (nhiều lượt chạy) với baseline B0 trên cùng một split.

    python3 src/evaluate.py                                # test, run1 run2 run3
    python3 src/evaluate.py --split dev --runs dev64
    python3 src/evaluate.py --runs anon1 --tag anon       # lượt ẩn danh IP -> eval_test_anon.*

Quy ước: output invalid hoặc lỗi API được tính là decision=0 (alert không được ưu tiên) và đếm riêng,
để mọi phương pháp được chấm trên đúng cùng một tập alert.
Kết quả: results/eval_<split>[_<tag>].json/.md, results/errors_<split>[_<tag>].csv
"""
import argparse
import csv
import json
from collections import Counter
from pathlib import Path
from statistics import mean, stdev

from baseline import THRESHOLDS, load, metrics

KEYS = ("precision", "recall", "f1", "fpr")


def load_run(split: str, run: str, ids: list[str]) -> dict[str, dict]:
    path = Path(f"results/agent_{split}_{run}.jsonl")
    recs = {r["alert_id"]: r for r in map(json.loads, path.read_text(encoding="utf-8").splitlines())}
    missing = set(ids) - set(recs)
    if missing:
        raise SystemExit(f"{path}: thiếu {len(missing)} alert, chạy lại agent với --resume")
    return recs


def decision(rec: dict) -> int:
    return rec["output"]["decision"] if rec["valid"] else 0


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--split", default="test", choices=["test", "dev"])
    ap.add_argument("--runs", nargs="+", default=["run1", "run2", "run3"])
    ap.add_argument("--tag", default="", help="hậu tố tên file kết quả, để không ghi đè kết quả chính")
    args = ap.parse_args()
    sfx = f"{args.split}_{args.tag}" if args.tag else args.split

    rows = load(args.split)
    ids = [r["alert_id"] for r in rows]
    y = [int(r["label"]) for r in rows]
    types = [r["attack_type"] for r in rows]
    runs = {name: load_run(args.split, name, ids) for name in args.runs}

    preds = {f"B0 severity<={t}": [int(int(r["severity"]) <= t) for r in rows] for t in THRESHOLDS}
    for name, recs in runs.items():
        preds[f"Agent {name}"] = [decision(recs[i]) for i in ids]
    votes = [sum(preds[f"Agent {n}"][k] for n in runs) for k in range(len(ids))]
    if len(runs) > 1:
        preds["Agent (đa số phiếu)"] = [int(v * 2 > len(runs)) for v in votes]

    res = {"split": args.split, "n": len(rows), "n_pos": sum(y), "methods": {}}
    for name, p in preds.items():
        m = metrics(y, p)
        m["flagged_by_type"] = {t: f"{sum(pi for pi, ti in zip(p, types) if ti == t)}/{types.count(t)}"
                                for t in sorted(set(types))}
        res["methods"][name] = m

    agent = [res["methods"][f"Agent {n}"] for n in runs]
    res["agent_mean"] = {k: round(mean(m[k] for m in agent), 4) for k in KEYS}
    res["agent_std"] = {k: round(stdev(m[k] for m in agent), 4) if len(agent) > 1 else None for k in KEYS}
    res["stability"] = {
        "all_runs_agree": sum(v in (0, len(runs)) for v in votes),
        "n": len(ids),
        "votes_for_1_by_label": {str(lab): dict(sorted(Counter(v for v, yi in zip(votes, y) if yi == lab).items()))
                                 for lab in (0, 1)},
    }
    res["operations"] = {}
    for name, recs in runs.items():
        ok = [r for r in recs.values() if "usage" in r]
        avg = lambda f: round(mean(f(r) for r in ok), 2)
        res["operations"][name] = {
            "valid_json_rate": round(sum(recs[i]["valid"] for i in ids) / len(ids), 4),
            "api_errors": len(recs) - len(ok), "retried": sum(r["retried"] for r in ok),
            "mean_latency_s": avg(lambda r: r["latency_s"]), "mean_tool_calls": avg(lambda r: r["n_tool_calls"]),
            "mean_output_tokens": avg(lambda r: r["usage"]["output"]),
            "mean_input_tokens_all": avg(lambda r: sum(r["usage"][k] for k in ("input", "cache_write", "cache_read"))),
            "cost_usd": round(sum(r["cost_usd"] for r in ok), 4),
        }

    # Danh sách ca có ít nhất 1 lượt agent sai -> dùng để phân tích lỗi
    err_path = Path(f"results/errors_{sfx}.csv")
    n_err = 0
    with err_path.open("w", encoding="utf-8-sig", newline="") as fh:     # utf-8-sig để Excel đọc đúng tiếng Việt
        w = csv.writer(fh)
        w.writerow(["alert_id", "label", "attack_type", "severity", "signature", "src", "dest",
                    "votes_for_1", "n_runs", "reason_of_a_wrong_run", "technique"])
        for r, yi, v in zip(rows, y, votes):
            wrong = [n for n in runs if decision(runs[n][r["alert_id"]]) != yi]
            if not wrong:
                continue
            n_err += 1
            o = runs[wrong[0]][r["alert_id"]].get("output") or {}
            w.writerow([r["alert_id"], yi, r["attack_type"], r["severity"], r["signature"],
                        f"{r['src_ip']}:{r['src_port']}", f"{r['dest_ip']}:{r['dest_port']}", v, len(runs),
                        o.get("reason", "(invalid)"), o.get("attack_technique")])
    res["n_alerts_wrong_in_any_run"] = n_err

    md = [f"# Kết quả trên {args.split} (n={len(rows)}, dương={sum(y)})", "",
          "| Phương pháp | Precision | Recall | F1 | FPR | TP | FP | FN | TN |", "|---|---|---|---|---|---|---|---|---|"]
    for name, m in res["methods"].items():
        md.append(f"| {name} | " + " | ".join(f"{m[k]:.3f}" for k in KEYS)
                  + " | " + " | ".join(str(m[k]) for k in ("tp", "fp", "fn", "tn")) + " |")
    if len(runs) > 1:
        md.append("| Agent (trung bình ± độ lệch chuẩn) | "
                  + " | ".join(f"{res['agent_mean'][k]:.3f} ± {res['agent_std'][k]:.3f}" for k in KEYS) + " | | | | |")
    cols = sorted(set(types))
    md += ["", "## Số alert được đánh dấu 1 theo loại (BENIGN: càng thấp càng tốt)", "",
           "| Phương pháp | " + " | ".join(cols) + " |", "|---" * (len(cols) + 1) + "|"]
    md += [f"| {name} | " + " | ".join(m["flagged_by_type"][t] for t in cols) + " |"
           for name, m in res["methods"].items()]
    s = res["stability"]
    md += ["", f"Độ ổn định: {s['all_runs_agree']}/{s['n']} alert có cùng quyết định ở mọi lượt chạy."]

    Path(f"results/eval_{sfx}.json").write_text(json.dumps(res, indent=2, ensure_ascii=False), encoding="utf-8")
    Path(f"results/eval_{sfx}.md").write_text("\n".join(md) + "\n", encoding="utf-8")
    print("\n".join(md))
    print(json.dumps({k: res[k] for k in ("stability", "operations", "n_alerts_wrong_in_any_run")},
                     indent=1, ensure_ascii=False))


if __name__ == "__main__":
    main()
