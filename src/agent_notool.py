"""Ablation "LLM không tool": cùng alert, cùng model/effort/schema, KHÔNG có tool.

    .venv/bin/python src/agent_notool.py --split test --allow-test --run-id notool1   # mọi cờ như agent.py
    python3 src/evaluate.py --runs notool1 --tag notool

Khác agent.py đúng 2 điểm:
  * System prompt: thay đoạn hướng dẫn dùng tool bằng 1 câu "không có ngữ cảnh thêm"; bỏ yêu cầu xác nhận
    technique bằng lookup_attack_technique. Phần "How to judge" giữ nguyên.
  * Một lần gọi model, không truyền tools. Vẫn validate JSON + retry 1 lần như agent.py.
Đầu vào là IP gốc (không ẩn danh).
"""
import json
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import agent  # noqa: E402
from agent import OUTPUT_SCHEMA, add_usage, cost, parse_final, validator_for  # noqa: E402
from tools import ToolContext  # noqa: E402

TOOL_PARAGRAPH = (
    "You receive one alert. You may call read-only tools to gather context; all tool data ends at the alert time. "
    f"You can make at most {agent.MAX_STEPS - 1} rounds of tool calls, so be efficient: usually start with "
    "get_related_flows, then get_related_alerts if it would change your decision.")
NO_TOOL_PARAGRAPH = ("You receive one alert. No tools or additional context are available; decide from the alert "
                     "fields alone.")
LOOKUP_HINT = " (confirm it with lookup_attack_technique)"

assert TOOL_PARAGRAPH in agent.SYSTEM_PROMPT and LOOKUP_HINT in agent.SYSTEM_PROMPT, "prompt gốc đã đổi"
SYSTEM_PROMPT = agent.SYSTEM_PROMPT.replace(TOOL_PARAGRAPH, NO_TOOL_PARAGRAPH).replace(LOOKUP_HINT, "")


def triage_notool(client, alert_id: str, model: str, effort: str) -> dict:
    ctx = ToolContext(alert_id)          # chỉ dùng để lấy đúng thông tin alert như agent.py đưa vào prompt
    validator = validator_for(alert_id)
    usage = {"input": 0, "output": 0, "cache_write": 0, "cache_read": 0, "calls": 0}
    messages = [{"role": "user", "content": "Triage this alert:\n" + json.dumps(ctx.alert_view(), ensure_ascii=False)}]
    common = dict(model=model, max_tokens=agent.MAX_TOKENS,
                  system=[{"type": "text", "text": SYSTEM_PROMPT, "cache_control": {"type": "ephemeral"}}],
                  output_config={"effort": effort, "format": {"type": "json_schema", "schema": OUTPUT_SCHEMA}})
    t0 = time.perf_counter()

    def call():
        r = client.messages.create(messages=messages, **common)
        add_usage(usage, r.usage)
        messages.append({"role": "assistant", "content": r.content})
        return r

    resp = call()
    obj, err = parse_final(resp, validator)
    retried = False
    if obj is None:   # retry đúng 1 lần, như agent.py
        retried = True
        messages.append({"role": "user", "content": f"Your previous answer was invalid ({err}). "
                                                    f"Reply with only the JSON object for alert_id {alert_id}."})
        first_err = err
        resp = call()
        obj, err = parse_final(resp, validator)
        err = err and f"{first_err} | retry: {err}"
    return {
        "alert_id": alert_id, "valid": obj is not None, "output": obj, "error": err, "retried": retried,
        "n_tool_calls": 0, "n_model_calls": usage["calls"], "tools": [],
        "usage": usage, "cost_usd": round(cost(usage), 6), "latency_s": round(time.perf_counter() - t0, 2),
        "stop_reason": resp.stop_reason, "model": model, "effort": effort, "variant": "no_tool",
    }


if __name__ == "__main__":
    if "--print-prompt" in sys.argv:
        print(SYSTEM_PROMPT)
        sys.exit()
    agent.triage = triage_notool      # agent.main() gọi triage qua biến toàn cục của module agent
    agent.main()
