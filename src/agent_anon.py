"""Chạy agent ĐÃ CHỐT (agent.py, tools.py không sửa) trên DB ngữ cảnh đã ẩn danh IP.

    python3 src/anonymize_ips.py                                                   # tạo context_anon.db
    .venv/bin/python src/agent_anon.py --split test --allow-test --run-id anon1    # mọi cờ như agent.py

Chỉ khác lượt chính ở chỗ ToolContext mở data/processed/context_anon.db: alert đưa vào prompt và mọi kết quả
tool đều dùng IP giả. System prompt, định nghĩa tool, model, effort giữ nguyên.
Kết quả: results/agent_<split>_<run-id>.jsonl, chấm bằng evaluate.py --runs <run-id>.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import agent  # noqa: E402
import tools  # noqa: E402

ANON_DB = Path("data/processed/context_anon.db")

if __name__ == "__main__":
    if not ANON_DB.exists():
        sys.exit(f"Chưa có {ANON_DB}: chạy python3 src/anonymize_ips.py trước.")
    # agent.py dùng chính class tools.ToolContext; đổi DB mặc định của constructor
    tools.ToolContext.__init__.__defaults__ = (ANON_DB,)
    assert agent.ToolContext is tools.ToolContext
    agent.main()
