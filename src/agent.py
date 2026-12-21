"""LLM agent triage 1 alert Suricata: vòng lặp tool-use tự viết (Anthropic Messages API), validate JSON.

    .venv/bin/python src/agent.py --split dev --limit 10            # chạy thử, đo token
    .venv/bin/python src/agent.py --split dev --limit 10 --run-id r1 --resume
    .venv/bin/python src/agent.py --split test --allow-test --run-id run1   # CHỈ khi đã chốt prompt

Ghi chú:
  * Credential: ANTHROPIC_API_KEY từ biến môi trường hoặc file .env (đã có trong .gitignore). Không commit key.
  * Agent chỉ thấy thông tin alert (không nhãn) + kết quả tool. Nhãn chỉ được đọc trong summary sau khi chạy.
  * Claude Haiku 5.5 không cho đặt temperature (giá trị khác mặc định trả 400) -> dùng mặc định; độ ổn định đo
    bằng 3 lần chạy.
"""
import argparse
import csv
import json
import os
import random
import sys
import time
from pathlib import Path

import anthropic
import jsonschema

sys.path.insert(0, str(Path(__file__).parent))
from tools import TOOL_SPECS, ToolContext  # noqa: E402

MODEL = "claude-haiku-5-5"
MAX_STEPS = 5               # số lần gọi model tối đa cho 1 alert (lần cuối buộc trả lời, không gọi tool)
MAX_TOKENS = 4096
# Giá Haiku 5.5 ($/1M token, prompt <= 100K). Cache write ~1.25x, cache read ~0.1x giá input (ước lượng).
PRICE = {"input": 0.10, "output": 0.50, "cache_write": 0.125, "cache_read": 0.01}

SYSTEM_PROMPT = f"""You are a SOC analyst assistant triaging Suricata IDS alerts from a corporate network \
(internal hosts are in 192.168.10.0/24). For each alert you decide whether it should be prioritized for \
investigation by a human analyst.

You receive one alert. You may call read-only tools to gather context; all tool data ends at the alert time. \
You can make at most {MAX_STEPS - 1} rounds of tool calls, so be efficient: usually start with get_related_flows, \
then get_related_alerts if it would change your decision.

How to judge:
- Many Suricata alerts are protocol or stream anomalies (e.g. "SURICATA STREAM ...") that also occur in normal \
traffic. The signature alone is weak evidence; judge by the surrounding behaviour: volume and rate of connections \
between the two hosts, number of distinct source ports, many short or one-sided connections, activity across many \
ports or hosts, and signatures that describe a specific exploit or attack.
- decision = 1: the evidence indicates malicious activity (for example brute force, denial of service, \
exploitation, scanning, command-and-control or exfiltration) that warrants priority investigation.
- decision = 0: the evidence is consistent with legitimate or merely noisy traffic.
- attack_technique: a MITRE ATT&CK technique ID (confirm it with lookup_attack_technique) only when \
decision = 1 and the evidence is sufficient; otherwise null.
- reason: 1-3 sentences citing the concrete evidence you saw. recommendation: one short action for the analyst.

Your final answer must be a single JSON object with keys alert_id, decision, reason, attack_technique, \
recommendation."""

# Schema cho structured output của API (đảm bảo JSON hợp lệ về cú pháp)
OUTPUT_SCHEMA = {
    "type": "object",
    "properties": {
        "alert_id": {"type": "string"},
        "decision": {"type": "integer", "enum": [0, 1]},
        "reason": {"type": "string"},
        "attack_technique": {"anyOf": [{"type": "string"}, {"type": "null"}]},
        "recommendation": {"type": "string"},
    },
    "required": ["alert_id", "decision", "reason", "attack_technique", "recommendation"],
    "additionalProperties": False,
}


def load_env(path: Path = Path(__file__).resolve().parent.parent / ".env") -> None:
    """Nạp KEY=VALUE từ .env ở gốc dự án vào biến môi trường; biến đã đặt sẵn được ưu tiên."""
    if not path.exists():
        return
    for line in path.read_text(encoding="utf-8-sig").splitlines():
        k, sep, v = line.strip().partition("=")
        k, v = k.strip(), v.strip().strip("\"'")
        if sep and not k.startswith("#") and v and not os.environ.get(k):
            os.environ[k] = v


def validator_for(alert_id: str) -> jsonschema.Draft202012Validator:
    """Schema kiểm tra chặt hơn ở phía mình: đúng alert_id, technique dạng Txxxx(.xxx) hoặc null."""
    s = json.loads(json.dumps(OUTPUT_SCHEMA))
    s["properties"]["alert_id"] = {"const": alert_id}
    s["properties"]["reason"]["minLength"] = 1
    s["properties"]["recommendation"]["minLength"] = 1
    s["properties"]["attack_technique"] = {"anyOf": [{"type": "string", "pattern": r"^T\d{4}(\.\d{3})?$"},
                                                     {"type": "null"}]}
    return jsonschema.Draft202012Validator(s)


def add_usage(acc: dict, u) -> None:
    acc["input"] += u.input_tokens or 0
    acc["output"] += u.output_tokens or 0
    acc["cache_write"] += getattr(u, "cache_creation_input_tokens", 0) or 0
    acc["cache_read"] += getattr(u, "cache_read_input_tokens", 0) or 0
    acc["calls"] += 1


def cost(u: dict) -> float:
    return sum(u[k] * PRICE[k] for k in PRICE) / 1e6


def parse_final(resp, validator) -> tuple[dict | None, str | None]:
    if resp.stop_reason in ("refusal", "max_tokens"):
        return None, f"stop_reason={resp.stop_reason}"
    text = "".join(b.text for b in resp.content if b.type == "text").strip()
    try:
        obj = json.loads(text)
    except json.JSONDecodeError as e:
        return None, f"JSON parse error: {e}"
    errs = sorted(validator.iter_errors(obj), key=str)
    return (obj, None) if not errs else (None, "; ".join(e.message for e in errs[:3]))


def triage(client: anthropic.Anthropic, alert_id: str, model: str, effort: str) -> dict:
    ctx = ToolContext(alert_id)
    validator = validator_for(alert_id)
    usage = {"input": 0, "output": 0, "cache_write": 0, "cache_read": 0, "calls": 0}
    trace = []
    messages = [{"role": "user", "content": "Triage this alert:\n" + json.dumps(ctx.alert_view(), ensure_ascii=False)}]
    common = dict(
        model=model, max_tokens=MAX_TOKENS,
        # Prompt caching: breakpoint ở system cache cả tools + system; cache_control top-level cache dần hội thoại
        system=[{"type": "text", "text": SYSTEM_PROMPT, "cache_control": {"type": "ephemeral"}}],
        tools=TOOL_SPECS,
        cache_control={"type": "ephemeral"},
        output_config={"effort": effort, "format": {"type": "json_schema", "schema": OUTPUT_SCHEMA}},
    )
    t0 = time.perf_counter()

    def call(last: bool):
        r = client.messages.create(messages=messages, tool_choice={"type": "none" if last else "auto"}, **common)
        add_usage(usage, r.usage)
        messages.append({"role": "assistant", "content": r.content})
        return r

    resp = None
    for step in range(1, MAX_STEPS + 1):
        resp = call(last=(step == MAX_STEPS))
        if resp.stop_reason != "tool_use":
            break
        results = []
        for b in resp.content:
            if b.type != "tool_use":
                continue
            out = ctx.run(b.name, dict(b.input))
            trace.append({"tool": b.name, "input": dict(b.input), "result_chars": len(json.dumps(out, default=str))})
            results.append({"type": "tool_result", "tool_use_id": b.id, "is_error": "error" in out,
                            "content": json.dumps(out, ensure_ascii=False, default=str)})
        messages.append({"role": "user", "content": results})

    obj, err = parse_final(resp, validator)
    retried = False
    if obj is None:   # retry đúng 1 lần, không cho gọi tool nữa
        retried = True
        messages.append({"role": "user", "content": f"Your previous answer was invalid ({err}). "
                                                    f"Reply with only the JSON object for alert_id {alert_id}."})
        first_err = err
        resp = call(last=True)
        obj, err = parse_final(resp, validator)
        err = err and f"{first_err} | retry: {err}"

    return {
        "alert_id": alert_id, "valid": obj is not None, "output": obj, "error": err, "retried": retried,
        "n_tool_calls": len(trace), "n_model_calls": usage["calls"], "tools": trace,
        "usage": usage, "cost_usd": round(cost(usage), 6), "latency_s": round(time.perf_counter() - t0, 2),
        "stop_reason": resp.stop_reason, "model": model, "effort": effort,
    }


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--split", default="dev", choices=["dev", "test"])
    ap.add_argument("--allow-test", action="store_true", help="bắt buộc khi chạy test (chỉ sau khi chốt prompt)")
    ap.add_argument("--limit", type=int, help="chỉ chạy N alert (chọn ngẫu nhiên cố định theo --seed)")
    ap.add_argument("--seed", type=int, default=0)
    ap.add_argument("--run-id", default="trial")
    ap.add_argument("--model", default=MODEL)
    ap.add_argument("--effort", default="medium", choices=["low", "medium", "high"])
    ap.add_argument("--resume", action="store_true", help="bỏ qua alert đã có trong file kết quả")
    args = ap.parse_args()
    if args.split == "test" and not args.allow_test:
        sys.exit("Chạy test cần --allow-test (không chỉnh prompt dựa trên test).")

    load_env()
    if not os.environ.get("ANTHROPIC_API_KEY"):
        sys.exit("Chưa có ANTHROPIC_API_KEY: điền vào file .env ở gốc dự án (xem .env.example).")

    ids = Path(f"data/splits/{args.split}_ids.txt").read_text(encoding="utf-8").split()
    random.Random(args.seed).shuffle(ids)
    if args.limit:
        ids = ids[: args.limit]
    out = Path(f"results/agent_{args.split}_{args.run_id}.jsonl")
    out.parent.mkdir(parents=True, exist_ok=True)
    done = set()
    if args.resume and out.exists():
        done = {json.loads(l)["alert_id"] for l in out.read_text(encoding="utf-8").splitlines() if l.strip()}
    elif out.exists():
        sys.exit(f"{out} đã tồn tại; dùng --resume hoặc --run-id khác.")

    client = anthropic.Anthropic()
    with out.open("a", encoding="utf-8") as fh:
        for i, aid in enumerate(ids, 1):
            if aid in done:
                continue
            try:
                rec = triage(client, aid, args.model, args.effort)
            except anthropic.APIError as e:     # lỗi API: ghi nhận, sang alert tiếp theo
                rec = {"alert_id": aid, "valid": False, "output": None, "error": f"{type(e).__name__}: {e}"}
            fh.write(json.dumps(rec, ensure_ascii=False) + "\n")
            fh.flush()
            o = rec.get("output") or {}
            print(f"[{i}/{len(ids)}] {aid} valid={rec['valid']} decision={o.get('decision')} "
                  f"tools={rec.get('n_tool_calls')} tok_in={rec.get('usage', {}).get('input')} "
                  f"cache_r={rec.get('usage', {}).get('cache_read')} tok_out={rec.get('usage', {}).get('output')} "
                  f"{rec.get('latency_s')}s", flush=True)

    summarize(out, args.split)


def summarize(path: Path, split: str) -> None:
    recs = [json.loads(l) for l in path.read_text(encoding="utf-8").splitlines() if l.strip()]
    ok = [r for r in recs if "usage" in r]
    n = len(recs)
    tot = {k: sum(r["usage"][k] for r in ok) for k in ("input", "output", "cache_write", "cache_read", "calls")}
    summary = {
        "file": str(path), "n": n, "valid_rate": round(sum(r["valid"] for r in recs) / n, 4) if n else 0,
        "retried": sum(r.get("retried", False) for r in recs),
        "tokens_total": tot,
        "tokens_per_alert": {k: round(v / len(ok), 1) for k, v in tot.items()} if ok else {},
        "cost_usd_total": round(sum(r["cost_usd"] for r in ok), 4),
        "cost_usd_per_alert": round(sum(r["cost_usd"] for r in ok) / len(ok), 6) if ok else 0,
        "mean_latency_s": round(sum(r["latency_s"] for r in ok) / len(ok), 2) if ok else 0,
        "mean_tool_calls": round(sum(r["n_tool_calls"] for r in ok) / len(ok), 2) if ok else 0,
    }
    # Chỉ dev: so nhanh với nhãn để chỉnh prompt (nhãn KHÔNG bao giờ đi vào agent)
    if split == "dev":
        with open("data/splits/dev.csv", encoding="utf-8", newline="") as fh:
            lab = {r["alert_id"]: (int(r["label"]), r["attack_type"]) for r in csv.DictReader(fh)}
        rows = [(lab[r["alert_id"]], r["output"]["decision"]) for r in recs if r["valid"]]
        summary["dev_accuracy"] = round(sum(l[0] == d for l, d in rows) / len(rows), 4) if rows else None
        summary["dev_confusion"] = {f"label={a}_pred={b}": sum(l[0] == a and d == b for l, d in rows)
                                    for a in (0, 1) for b in (0, 1)}
    path.with_name(path.stem + "_summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
