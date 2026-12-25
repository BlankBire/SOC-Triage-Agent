"""Demo: triage MỘT alert bằng agent đã chốt, in từng bước ra màn hình (không ghi vào results/).

    .venv/bin/python src/demo.py W014535               # agent có tool
    .venv/bin/python src/demo.py W014535 --no-tool     # cùng alert, bản không tool (để so sánh)
    .venv/bin/python src/demo.py W014535 --hide-label  # không in nhãn thật ở cuối

Dùng nguyên agent.triage (agent.py, tools.py không sửa); chỉ bọc ToolContext.run để in mỗi lần gọi tool.
Nhãn thật chỉ được đọc SAU khi agent trả lời, để người xem so sánh; agent không bao giờ thấy nó.
Mỗi lần chạy gọi API thật: khoảng 10-20 giây và < $0.002 với agent có tool.
"""
import argparse
import csv
import json
import sys
import textwrap
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import agent  # noqa: E402
import tools  # noqa: E402

LABEL_FILES = ["data/splits/test.csv", "data/splits/dev.csv",
               "data/processed/alerts_tuesday_labeled.csv", "data/processed/alerts_wednesday_labeled.csv"]


def wrap(text: str, indent: str = "    ") -> str:
    return textwrap.fill(text, width=100, initial_indent=indent, subsequent_indent=indent)


def summarize_tool(name: str, out: dict) -> str:
    if "error" in out:
        return f"lỗi: {out['error']}"
    if name == "get_related_flows":
        p = out["pair_all_ports"]
        act = ", ".join(f"{ip}: {v['n_flows']} flow/{v['n_peers']} peer" for ip, v in out["activity"].items())
        if not p.get("n_flows"):
            return f"cửa sổ {out['window_seconds']}s: không có flow nào giữa cặp IP | {act}"
        return (f"cửa sổ {out['window_seconds']}s: {p['n_flows']} flow giữa cặp IP, "
                f"{p['distinct_src_ports']} port nguồn khác nhau, port đích {p['dst_ports']}, "
                f"trung vị {p['median_duration_s']}s, {p['flows_with_rst']} flow có RST, "
                f"{p['flows_without_bwd_payload']} flow không có payload chiều về | {act}")
    if name == "get_related_alerts":
        top = "; ".join(f"{s} ({n})" for s, n in list(out["by_signature"].items())[:3])
        return f"{out['n_alerts']} alert khác của {out['ip']} trong {out['window_seconds']}s. Nhiều nhất: {top or '-'}"
    if name == "lookup_attack_technique":
        return "khớp: " + (", ".join(f"{m['id']} {m['name']}" for m in out["matches"]) or "không có")
    return json.dumps(out, ensure_ascii=False, default=str)[:300]


def true_label(alert_id: str):
    for f in LABEL_FILES:
        if Path(f).exists():
            with open(f, encoding="utf-8-sig", newline="") as fh:
                for r in csv.DictReader(fh):
                    if r["alert_id"] == alert_id:
                        return int(r["label"]), r["attack_type"]
    return None


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("alert_id")
    ap.add_argument("--no-tool", action="store_true", help="chạy bản LLM không tool (agent_notool.py)")
    ap.add_argument("--hide-label", action="store_true", help="không in nhãn thật")
    ap.add_argument("--model", default=agent.MODEL)
    ap.add_argument("--effort", default="medium", choices=["low", "medium", "high"])
    args = ap.parse_args()

    agent.load_env()
    import os
    if not os.environ.get("ANTHROPIC_API_KEY"):
        sys.exit("Chưa có ANTHROPIC_API_KEY: điền vào file .env ở gốc dự án (xem .env.example).")
    try:
        ctx = tools.ToolContext(args.alert_id)
    except KeyError:
        sys.exit(f"Không có alert {args.alert_id} trong data/processed/context.db")

    print("=" * 100)
    print(f"ALERT {args.alert_id}  ({'LLM không tool' if args.no_tool else 'agent có tool'}, {args.model})")
    print("=" * 100)
    a = ctx.alert_view()
    print(f"  {a['timestamp']}  {a['proto']}  {a['src_ip']}:{a['src_port']} -> {a['dest_ip']}:{a['dest_port']}")
    print(f"  signature: {a['signature']}  (severity {a['severity']}, {a['category']})")
    print(f"  flow của alert: {a['pkts_toserver']}/{a['pkts_toclient']} gói, "
          f"{a['bytes_toserver']}/{a['bytes_toclient']} byte (tới server/tới client)")
    print()

    # In mỗi lần agent gọi tool, không đổi hành vi
    orig_run = tools.ToolContext.run
    step = {"n": 0}

    def traced_run(self, name, tool_args):
        out = orig_run(self, name, tool_args)
        step["n"] += 1
        print(f"[tool {step['n']}] {name}({json.dumps(tool_args, ensure_ascii=False)})")
        print(wrap("-> " + summarize_tool(name, out)))
        return out

    tools.ToolContext.run = traced_run
    if args.no_tool:
        import agent_notool
        triage = agent_notool.triage_notool
    else:
        triage = agent.triage

    print("Agent đang phân tích...\n")
    t0 = time.perf_counter()
    rec = triage(agent.anthropic.Anthropic(), args.alert_id, args.model, args.effort)
    dt = time.perf_counter() - t0

    o = rec["output"]
    print()
    print("-" * 100)
    if not rec["valid"]:
        print(f"Output không hợp lệ: {rec['error']}")
    else:
        verdict = "1 - CẦN ƯU TIÊN ĐIỀU TRA" if o["decision"] == 1 else "0 - không cần ưu tiên"
        print(f"QUYẾT ĐỊNH: {verdict}")
        print(f"ATT&CK: {o['attack_technique'] or '-'}")
        print("Lý do:")
        print(wrap(o["reason"]))
        print("Khuyến nghị:")
        print(wrap(o["recommendation"]))
    u = rec["usage"]
    print(f"\n({rec['n_tool_calls']} lần gọi tool, {rec['n_model_calls']} lần gọi model, "
          f"{u['input'] + u['cache_read'] + u['cache_write']} token vào / {u['output']} token ra, "
          f"~${rec['cost_usd']:.4f}, {dt:.1f}s)")

    if not args.hide_label:
        lab = true_label(args.alert_id)
        if lab:
            ok = rec["valid"] and o["decision"] == lab[0]
            print(f"Nhãn thật: {lab[0]} - {lab[1]}  => agent {'ĐÚNG' if ok else 'SAI'}")
    print()
    print("JSON output:")
    print(json.dumps(o, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
