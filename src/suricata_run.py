"""Chạy Suricata (ET Open) offline trên PCAP CIC-IDS2017 -> eve.json, rồi in thống kê alert.

Chạy trên Linux/WSL2:
    python3 src/suricata_run.py --pcap data/raw/Tuesday-WorkingHours.pcap
    python3 src/suricata_run.py --stats-only   # chỉ đếm lại alert từ eve.json đã có
"""
import argparse
import json
import shutil
import subprocess
import sys
from collections import Counter
from pathlib import Path


def run_suricata(pcap: Path, outdir: Path, config: str) -> None:
    if shutil.which("suricata") is None:
        sys.exit("Không tìm thấy suricata (cài: sudo apt install suricata).")
    outdir.mkdir(parents=True, exist_ok=True)
    # Xoá log cũ để eve.json chỉ chứa kết quả lần chạy này
    for f in ("eve.json", "fast.log", "stats.log", "suricata.log"):
        (outdir / f).unlink(missing_ok=True)
    cmd = [
        "suricata",
        "-c", config,
        "-r", str(pcap),
        "-k", "none",        # PCAP của CIC có checksum offload -> bỏ kiểm tra checksum
        "-l", str(outdir),
        "--runmode", "autofp",
    ]
    print("$", " ".join(cmd), flush=True)
    subprocess.run(cmd, check=True)


def alert_stats(eve: Path, top: int = 15) -> None:
    n = 0
    sev, sig, cat = Counter(), Counter(), Counter()
    with eve.open(encoding="utf-8") as fh:
        for line in fh:
            if '"event_type":"alert"' not in line:   # lọc nhanh trước khi parse
                continue
            ev = json.loads(line)
            a = ev["alert"]
            n += 1
            sev[a.get("severity")] += 1
            sig[(a.get("signature_id"), a.get("signature"))] += 1
            cat[a.get("category")] += 1

    print(f"\nTổng số alert: {n}")
    print("\nTheo severity:")
    for k in sorted(sev, key=lambda x: (x is None, x)):
        print(f"  severity {k}: {sev[k]}")
    print("\nTheo category:")
    for k, v in cat.most_common():
        print(f"  {v:>8}  {k}")
    print(f"\nTop {top} signature:")
    for (sid, name), v in sig.most_common(top):
        print(f"  {v:>8}  [{sid}] {name}")


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--pcap", type=Path, default=Path("data/raw/Tuesday-WorkingHours.pcap"))
    p.add_argument("--outdir", type=Path, default=Path("data/suricata/tuesday"))
    p.add_argument("--config", default="/etc/suricata/suricata.yaml")
    p.add_argument("--stats-only", action="store_true", help="bỏ qua chạy Suricata, chỉ đếm alert")
    args = p.parse_args()

    if not args.stats_only:
        if not args.pcap.exists():
            sys.exit(f"Không thấy PCAP: {args.pcap}")
        run_suricata(args.pcap, args.outdir, args.config)
    alert_stats(args.outdir / "eve.json")


if __name__ == "__main__":
    main()
