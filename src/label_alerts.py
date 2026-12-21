"""Gán nhãn ground truth cho alert Suricata dựa trên CIC-IDS2017 (Tuesday).

Quy tắc:
  * label = 1 nếu alert nằm giữa cặp IP kẻ tấn công/nạn nhân (bất kể chiều) VÀ trong khung giờ của một kịch bản.
  * Khớp flow trong CSV có nhãn (5-tuple + thời gian) chỉ dùng để xác nhận và làm ngữ cảnh.
    Alert không khớp được flow nào -> matched=0, sẽ bị loại khỏi test set (make_splits).

Lịch & IP tra từ https://www.unb.ca/cic/datasets/ids-2017.html (tra ngày 2026-12-11), xem DAYS bên dưới.
  Kẻ tấn công Kali 205.174.165.73 đi qua firewall, trong PCAP/CSV xuất hiện dưới IP NAT 172.16.0.1
  (trang ghi Heartbleed là 172.16.0.11 nhưng dòng Reply và CSV đều là 172.16.0.1).
Ghi chú về CSV CIC: Timestamp dạng D/M/YYYY H:MM, giờ địa phương (UTC-3), giờ chiều không có AM/PM
(14:09 ghi là 2:09) -> giờ < 8 được cộng 12 (dữ liệu chỉ trong giờ làm việc ~8h-17h).

    python3 src/label_alerts.py --day tuesday
    python3 src/label_alerts.py --day wednesday
"""
import argparse
import csv
import ipaddress
import json
from bisect import bisect_left, bisect_right
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path

NAT_ATTACKER = "172.16.0.1"     # IP NAT của Kali (205.174.165.73) nhìn từ mạng nạn nhân
WEB = "192.168.10.50"           # WebServer Ubuntu
UBU12 = "192.168.10.51"         # Ubuntu12 (Heartbleed)
# Mỗi kịch bản: (tên = đúng giá trị Label trong CSV, giờ bắt đầu, giờ kết thúc theo trang CIC, kẻ tấn công, nạn nhân)
DAYS = {
    "tuesday": {"date": (2017, 7, 4), "csv": "data/raw/csv/Tuesday-WorkingHours.pcap_ISCX.csv", "scenarios": [
        ("FTP-Patator", "09:20", "10:20", NAT_ATTACKER, WEB),
        ("SSH-Patator", "14:00", "15:00", NAT_ATTACKER, WEB),
    ]},
    "wednesday": {"date": (2017, 7, 5), "csv": "data/raw/csv/Wednesday-workingHours.pcap_ISCX.csv", "scenarios": [
        ("DoS slowloris", "09:47", "10:10", NAT_ATTACKER, WEB),
        ("DoS Slowhttptest", "10:14", "10:35", NAT_ATTACKER, WEB),
        ("DoS Hulk", "10:43", "11:00", NAT_ATTACKER, WEB),
        ("DoS GoldenEye", "11:10", "11:23", NAT_ATTACKER, WEB),
        ("Heartbleed", "15:12", "15:32", NAT_ATTACKER, UBU12),
    ]},
}
# Flow đã nhãn nằm xa lịch công bố hơn ngưỡng này bị coi là ngoại lai (lỗi nhãn) và không dùng để nới khung giờ
OUTLIER_S = 30 * 60
PROTO = {"TCP": 6, "UDP": 17}


def norm_ip(ip: str) -> str:
    try:
        return str(ipaddress.ip_address(ip.strip()))
    except ValueError:
        return ip.strip()


def csv_ts_to_utc(ts: str, tz_hours: int) -> datetime:
    ts = ts.strip()
    fmt = "%d/%m/%Y %H:%M:%S" if ts.count(":") == 2 else "%d/%m/%Y %H:%M"
    t = datetime.strptime(ts, fmt)
    if t.hour < 8:                      # giờ chiều bị ghi kiểu 12h không AM/PM
        t += timedelta(hours=12)
    return (t - timedelta(hours=tz_hours)).replace(tzinfo=timezone.utc)


def load_flows(path: Path, tz_hours: int):
    """Index flow CSV theo (proto, cặp IP:port không phân chiều) -> list (epoch_start, row_no, label, flow_id)."""
    idx = defaultdict(list)
    attack_times = defaultdict(list)
    with path.open(encoding="latin-1", newline="") as fh:
        r = csv.reader(fh)
        hdr = [h.strip() for h in next(r)]
        c = {h: k for k, h in enumerate(hdr)}
        for row_no, row in enumerate(r, start=2):        # row_no = số dòng trong file (dòng 1 là header)
            if len(row) < len(hdr) or not row[c["Timestamp"]].strip():
                continue
            t = csv_ts_to_utc(row[c["Timestamp"]], tz_hours).timestamp()
            a = (norm_ip(row[c["Source IP"]]), row[c["Source Port"]].strip())
            b = (norm_ip(row[c["Destination IP"]]), row[c["Destination Port"]].strip())
            key = (int(float(row[c["Protocol"]])),) + tuple(sorted([a, b]))
            label = row[c["Label"]].strip()
            idx[key].append((t, row_no, label, row[c["Flow ID"]].strip()))
            if label != "BENIGN":
                attack_times[label].append(t)
    for v in idx.values():
        v.sort()
    return idx, attack_times


def windows_utc(cfg, attack_times, tz_hours: int):
    """Khung giờ mỗi kịch bản = hợp của lịch trên trang CIC và khoảng thời gian các flow đã nhãn (+1 phút
    vì timestamp CSV chỉ chính xác đến phút), bỏ flow ngoại lai cách lịch > OUTLIER_S.
    Trả về {name: (start_epoch, end_epoch, {attacker, victim}, info)}."""
    out = {}
    for name, s, e, attacker, victim in cfg["scenarios"]:
        def to_epoch(hm):
            h, m = map(int, hm.split(":"))
            return datetime(*cfg["date"], h, m, tzinfo=timezone.utc).timestamp() - tz_hours * 3600
        s_page, e_page = to_epoch(s), to_epoch(e)
        all_ts = attack_times.get(name, [])
        ts = [t for t in all_ts if s_page - OUTLIER_S <= t <= e_page + OUTLIER_S]
        s_csv, e_csv = (min(ts), max(ts) + 60) if ts else (s_page, e_page)
        out[name] = (min(s_page, s_csv), max(e_page, e_csv), {attacker, victim}, {
            "page_utc": [iso(s_page), iso(e_page)],
            "csv_labelled_flows_utc": [iso(s_csv), iso(e_csv)] if ts else None,
            "csv_outlier_flows_dropped": len(all_ts) - len(ts),
            "pair": [attacker, victim],
        })
    return out


def iso(t: float) -> str:
    return datetime.fromtimestamp(t, tz=timezone.utc).isoformat()


def match_flow(alert, idx, tol: float):
    """Tìm flow CSV cùng proto + cặp IP:port, bắt đầu trong [flow_start - tol, alert_time + tol].
    Chọn flow bắt đầu gần nhất trước/tại thời điểm alert."""
    proto = PROTO.get(alert["proto"])
    if proto is None or not alert["src_port"]:
        return None, 0
    a = (norm_ip(alert["src_ip"]), alert["src_port"])
    b = (norm_ip(alert["dest_ip"]), alert["dest_port"])
    cands = idx.get((proto,) + tuple(sorted([a, b])))
    if not cands:
        return None, 0
    t_alert = float(alert["epoch"])
    t_start = datetime.fromisoformat(alert["flow_start"]).timestamp() if alert["flow_start"] else t_alert
    times = [c[0] for c in cands]
    lo, hi = bisect_left(times, t_start - tol), bisect_right(times, t_alert + tol)
    hits = cands[lo:hi]
    if not hits:
        return None, 0
    best = min(hits, key=lambda c: abs(c[0] - min(t_alert, max(t_start, c[0]))))
    return best, len(hits)


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--day", default="tuesday", choices=list(DAYS))
    p.add_argument("--tz-hours", type=int, default=-3, help="lệch múi giờ của CSV CIC so với UTC")
    p.add_argument("--tol", type=float, default=120, help="dung sai thời gian khi khớp flow (giây)")
    args = p.parse_args()
    cfg = DAYS[args.day]
    args.alerts = Path(f"data/processed/alerts_{args.day}.csv")
    args.out = Path(f"data/processed/alerts_{args.day}_labeled.csv")
    args.report = Path(f"results/label_report_{args.day}.json")

    idx, attack_times = load_flows(Path(cfg["csv"]), args.tz_hours)
    wins = windows_utc(cfg, attack_times, args.tz_hours)

    with args.alerts.open(encoding="utf-8", newline="") as fh:
        alerts = list(csv.DictReader(fh))

    for al in alerts:
        t = float(al["epoch"])
        # Kết nối tấn công kéo dài (vd. Slowhttptest) có thể chỉ sinh alert khi đóng, sau khi khung giờ kết thúc
        # -> tính là trong khung nếu thời điểm alert HOẶC thời điểm bắt đầu flow nằm trong khung.
        t0 = datetime.fromisoformat(al["flow_start"]).timestamp() if al["flow_start"] else t
        ips = {norm_ip(al["src_ip"]), norm_ip(al["dest_ip"])}
        attack = next((n for n, (s, e, pair, _) in wins.items()
                       if ips == pair and (s <= t <= e or s <= t0 <= e)), "")
        flow, n_cand = match_flow(al, idx, args.tol)
        al["label"] = 1 if attack else 0
        al["attack_type"] = attack or "BENIGN"     # chỉ dùng để phân tầng/đánh giá, KHÔNG đưa vào prompt
        al["matched"] = 1 if flow else 0
        al["flow_label"] = flow[2] if flow else ""
        al["flow_row"] = flow[1] if flow else ""
        al["flow_csv_id"] = flow[3] if flow else ""
        al["n_flow_candidates"] = n_cand

    args.out.parent.mkdir(parents=True, exist_ok=True)
    with args.out.open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=list(alerts[0].keys()))
        w.writeheader()
        w.writerows(alerts)

    # ---- báo cáo ----
    n = len(alerts)
    matched = [a for a in alerts if a["matched"] == 1]
    agree = Counter((a["attack_type"], a["flow_label"]) for a in matched)
    unmatched_by = lambda key: dict(Counter(a[key] for a in alerts if a["matched"] == 0).most_common(10))
    rep = {
        "n_alerts": n,
        "tz_hours": args.tz_hours, "tol_s": args.tol,
        "day": args.day,
        "windows": {k: v[3] | {"used_utc": [iso(v[0]), iso(v[1])]} for k, v in wins.items()},
        "label_counts_all": dict(Counter(a["attack_type"] for a in alerts)),
        "n_matched": len(matched), "match_rate": round(len(matched) / n, 4) if n else 0,
        "label_counts_matched": dict(Counter(a["attack_type"] for a in matched)),
        "ip_time_label_vs_flow_label": {f"{k[0]} | flow={k[1]}": v for k, v in agree.most_common()},
        "unmatched_by_proto": unmatched_by("proto"),
        "unmatched_by_signature": unmatched_by("signature"),
        "unmatched_ipv6": sum(":" in a["src_ip"] for a in alerts if a["matched"] == 0),
        "severity_by_label_matched": {
            lab: dict(sorted(Counter(a["severity"] for a in matched if a["attack_type"] == lab).items()))
            for lab in sorted({a["attack_type"] for a in matched})
        },
    }
    args.report.parent.mkdir(parents=True, exist_ok=True)
    args.report.write_text(json.dumps(rep, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps(rep, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
