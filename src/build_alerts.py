"""Parse eve.json của Suricata -> bảng alert phẳng (CSV), mỗi dòng 1 alert, có alert_id ổn định.

    python3 src/build_alerts.py --day tuesday      # -> data/processed/alerts_tuesday.csv, ID T000001...
    python3 src/build_alerts.py --day wednesday    # -> data/processed/alerts_wednesday.csv, ID W000001...
"""
import argparse
import csv
import json
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

FIELDS = [
    "alert_id", "timestamp", "epoch", "flow_id", "pcap_cnt",
    "src_ip", "src_port", "dest_ip", "dest_port", "proto", "app_proto", "direction",
    "signature_id", "rev", "signature", "category", "severity",
    "flow_start", "pkts_toserver", "pkts_toclient", "bytes_toserver", "bytes_toclient",
]


def to_utc(ts: str) -> datetime:
    # Suricata ghi dạng 2017-07-04T11:53:43.076819+0000
    return datetime.strptime(ts, "%Y-%m-%dT%H:%M:%S.%f%z").astimezone(timezone.utc)


def parse(eve: Path, prefix: str) -> list[dict]:
    rows = []
    with eve.open(encoding="utf-8") as fh:
        for line in fh:
            if '"event_type":"alert"' not in line:
                continue
            e = json.loads(line)
            a, f = e["alert"], e.get("flow", {})
            t = to_utc(e["timestamp"])
            rows.append({
                "timestamp": t.isoformat(timespec="microseconds"),
                "epoch": f"{t.timestamp():.6f}",
                "flow_id": e.get("flow_id"),
                "pcap_cnt": e.get("pcap_cnt"),
                "src_ip": e.get("src_ip"),
                "src_port": e.get("src_port"),     # rỗng với ICMP
                "dest_ip": e.get("dest_ip"),
                "dest_port": e.get("dest_port"),
                "proto": e.get("proto"),
                "app_proto": e.get("app_proto"),
                "direction": e.get("direction"),
                "signature_id": a.get("signature_id"),
                "rev": a.get("rev"),
                "signature": a.get("signature"),
                "category": a.get("category"),
                "severity": a.get("severity"),
                "flow_start": to_utc(f["start"]).isoformat(timespec="microseconds") if f.get("start") else None,
                "pkts_toserver": f.get("pkts_toserver"),
                "pkts_toclient": f.get("pkts_toclient"),
                "bytes_toserver": f.get("bytes_toserver"),
                "bytes_toclient": f.get("bytes_toclient"),
            })
    # Sắp xếp tất định để alert_id ổn định giữa các lần chạy (autofp có thể ghi lệch thứ tự)
    rows.sort(key=lambda r: (float(r["epoch"]), r["pcap_cnt"] or 0, r["signature_id"], str(r["flow_id"])))
    for i, r in enumerate(rows, 1):
        r["alert_id"] = f"{prefix}{i:06d}"     # tiền tố theo ngày để ID không trùng khi gộp nhiều ngày
    return rows


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--day", default="tuesday", help="tuesday | wednesday")
    p.add_argument("--eve", type=Path, help="mặc định data/suricata/<day>/eve.json")
    p.add_argument("--out", type=Path, help="mặc định data/processed/alerts_<day>.csv")
    args = p.parse_args()
    eve = args.eve or Path(f"data/suricata/{args.day}/eve.json")
    out = args.out or Path(f"data/processed/alerts_{args.day}.csv")
    args.out = out

    rows = parse(eve, args.day[0].upper())
    args.out.parent.mkdir(parents=True, exist_ok=True)
    with args.out.open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=FIELDS)
        w.writeheader()
        w.writerows(rows)

    # Tóm tắt nhanh
    flows = Counter(r["flow_id"] for r in rows)
    print(f"Đã ghi {len(rows)} alert -> {args.out}")
    if rows:
        print(f"Khoảng thời gian (UTC): {rows[0]['timestamp']} -> {rows[-1]['timestamp']}")
    print(f"Số flow_id khác nhau: {len(flows)}; flow có >1 alert: {sum(v > 1 for v in flows.values())}")
    print("Theo proto:", dict(Counter(r["proto"] for r in rows)))
    print("Theo severity:", dict(sorted(Counter(r["severity"] for r in rows).items())))
    ipv6 = sum(":" in (r["src_ip"] or "") for r in rows)
    print(f"Alert IPv6: {ipv6}")


if __name__ == "__main__":
    main()
