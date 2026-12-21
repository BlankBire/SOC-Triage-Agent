"""Các tool CHỈ ĐỌC cho agent + DB ngữ cảnh.

Kiểm soát rò rỉ:
  * DB không có cột Label hay cột nào suy ra nhãn (bảng alerts lấy từ alerts_<day>.csv chưa gán nhãn,
    bảng flows chỉ giữ đặc trưng lưu lượng chọn lọc). build_db() assert điều này.
  * Mọi truy vấn bị chặn ở thời điểm <= alert hiện tại (ToolContext.now, do code agent đặt, LLM không sửa được).
    Lưu ý: Timestamp CSV CIC chỉ chính xác đến phút (làm tròn xuống), nên flow bắt đầu trong cùng phút với
    alert có thể muộn hơn alert tối đa ~59 giây -> ghi vào phần giới hạn.

    python3 src/tools.py --build                     # dựng data/processed/context.db (chạy 1 lần)
    python3 src/tools.py --demo W000123              # thử 3 tool trên 1 alert
"""
import argparse
import csv
import json
import sqlite3
from collections import Counter
from datetime import datetime
from pathlib import Path

from label_alerts import DAYS, csv_ts_to_utc, norm_ip

DB = Path("data/processed/context.db")
ATTACK_FILE = Path("data/attack_techniques.json")
MAX_FLOW_WINDOW = 1800      # giây
MAX_ALERT_WINDOW = 3600
TOP_N = 6                   # số dòng chi tiết tối đa trả về

# Cột CSV CIC -> tên cột trong DB (chỉ đặc trưng lưu lượng, KHÔNG có Label/Flow ID)
FLOW_COLS = {
    "Source IP": "src_ip", "Source Port": "src_port", "Destination IP": "dst_ip", "Destination Port": "dst_port",
    "Protocol": "proto", "Flow Duration": "duration_us",
    "Total Fwd Packets": "fwd_pkts", "Total Backward Packets": "bwd_pkts",
    "Total Length of Fwd Packets": "fwd_bytes", "Total Length of Bwd Packets": "bwd_bytes",
    "Flow Bytes/s": "bytes_per_s", "Flow Packets/s": "pkts_per_s",
    "Average Packet Size": "avg_pkt_size",
    "SYN Flag Count": "syn", "FIN Flag Count": "fin", "RST Flag Count": "rst", "PSH Flag Count": "psh",
    "ACK Flag Count": "ack",
    "Init_Win_bytes_forward": "init_win_fwd", "Init_Win_bytes_backward": "init_win_bwd",
}
ALERT_COLS = ["alert_id", "timestamp", "epoch", "src_ip", "src_port", "dest_ip", "dest_port", "proto",
              "app_proto", "signature_id", "signature", "category", "severity",
              "pkts_toserver", "pkts_toclient", "bytes_toserver", "bytes_toclient"]
FORBIDDEN = {"label", "attack_type", "flow_label", "matched", "flow_row", "flow_csv_id"}


# ---------------------------------------------------------------- dựng DB
def build_db(tz_hours: int = -3) -> None:
    DB.parent.mkdir(parents=True, exist_ok=True)
    DB.unlink(missing_ok=True)
    con = sqlite3.connect(DB)
    fcols = list(FLOW_COLS.values())
    assert not FORBIDDEN & set(fcols) and not FORBIDDEN & set(ALERT_COLS), "cột nhãn lọt vào DB"
    con.execute(f"CREATE TABLE flows (ts REAL, {', '.join(fcols)})")
    # epoch phải là REAL, nếu không SQLite so sánh dạng chuỗi và BETWEEN luôn sai
    con.execute(f"CREATE TABLE alerts ({', '.join(c + ' REAL' if c == 'epoch' else c for c in ALERT_COLS)})")
    for day, cfg in DAYS.items():
        with open(cfg["csv"], encoding="latin-1", newline="") as fh:
            r = csv.reader(fh)
            hdr = [h.strip() for h in next(r)]
            idx = [hdr.index(c) for c in FLOW_COLS]
            ts_i = hdr.index("Timestamp")
            batch = []
            for row in r:
                if len(row) < len(hdr) or not row[ts_i].strip():
                    continue
                vals = [row[i].strip() for i in idx]
                vals[0], vals[2] = norm_ip(vals[0]), norm_ip(vals[2])
                batch.append([csv_ts_to_utc(row[ts_i], tz_hours).timestamp()] + vals)
            con.executemany(f"INSERT INTO flows VALUES ({','.join('?' * (len(fcols) + 1))})", batch)
        # bảng alert lấy từ file CHƯA gán nhãn
        with open(f"data/processed/alerts_{day}.csv", encoding="utf-8", newline="") as fh:
            rows = [[float(r[c]) if c == "epoch" else r[c] for c in ALERT_COLS] for r in csv.DictReader(fh)]
            con.executemany(f"INSERT INTO alerts VALUES ({','.join('?' * len(ALERT_COLS))})", rows)
        print(f"{day}: {len(batch)} flows, {len(rows)} alerts")
    con.execute("CREATE INDEX f_src ON flows(src_ip, ts)")
    con.execute("CREATE INDEX f_dst ON flows(dst_ip, ts)")
    con.execute("CREATE INDEX a_src ON alerts(src_ip, epoch)")
    con.execute("CREATE INDEX a_dst ON alerts(dest_ip, epoch)")
    con.execute("CREATE INDEX a_id ON alerts(alert_id)")
    con.commit()
    con.close()


# ---------------------------------------------------------------- tool runtime
class ToolContext:
    """Ngữ cảnh của 1 alert đang được triage. now = epoch của alert: không truy vấn gì sau thời điểm này."""

    def __init__(self, alert_id: str, db: Path = DB):
        self.con = sqlite3.connect(f"file:{db}?mode=ro", uri=True)   # mở chỉ đọc
        self.con.row_factory = sqlite3.Row
        row = self.con.execute("SELECT * FROM alerts WHERE alert_id=?", (alert_id,)).fetchone()
        if row is None:
            raise KeyError(alert_id)
        self.alert = dict(row)
        self.now = float(self.alert["epoch"])

    def alert_view(self) -> dict:
        """Thông tin alert đưa vào prompt (không có nhãn)."""
        a = dict(self.alert)
        a.pop("epoch")
        return a

    # Tool 1 ------------------------------------------------------------
    def get_related_flows(self, alert_id: str, window_seconds: int = 300) -> dict:
        if alert_id != self.alert["alert_id"]:
            return {"error": "chỉ được truy vấn alert đang xét", "alert_id": self.alert["alert_id"]}
        w = max(10, min(int(window_seconds), MAX_FLOW_WINDOW))
        a, b = norm_ip(self.alert["src_ip"]), norm_ip(self.alert["dest_ip"])
        lo, hi = self.now - w, self.now
        q = "SELECT * FROM flows WHERE ts BETWEEN ? AND ? AND ((src_ip=? AND dst_ip=?) OR (src_ip=? AND dst_ip=?))"
        pair = [dict(r) for r in self.con.execute(q, (lo, hi, a, b, b, a))]
        # flow cùng port dịch vụ (port nhỏ hơn của alert, vd. 21/80/443) giữa đúng cặp IP
        ports = [int(p) for p in (self.alert["src_port"], self.alert["dest_port"]) if str(p).isdigit()]
        svc = str(min(ports)) if ports else None
        same_port = [f for f in pair if svc in (f["src_port"], f["dst_port"])]

        def num(f, k):
            try:
                return float(f[k])
            except (TypeError, ValueError):
                return 0.0

        def summ(fs):
            if not fs:
                return {"n_flows": 0}
            return {
                "n_flows": len(fs),
                "dst_ports": dict(Counter(f["dst_port"] for f in fs).most_common(5)),
                "distinct_src_ports": len({f["src_port"] for f in fs}),
                "sum_fwd_pkts": int(sum(num(f, "fwd_pkts") for f in fs)),
                "sum_bwd_pkts": int(sum(num(f, "bwd_pkts") for f in fs)),
                "median_duration_s": round(sorted(num(f, "duration_us") for f in fs)[len(fs) // 2] / 1e6, 3),
                "median_fwd_bytes": sorted(num(f, "fwd_bytes") for f in fs)[len(fs) // 2],
                "flows_with_rst": sum(num(f, "rst") > 0 for f in fs),
                "flows_without_bwd_payload": sum(num(f, "bwd_bytes") == 0 for f in fs),
            }

        # tổng số flow mỗi IP tham gia (với mọi peer) trong cửa sổ -> đo fan-in/fan-out
        def ip_activity(ip):
            r = self.con.execute(
                "SELECT COUNT(*), COUNT(DISTINCT CASE WHEN src_ip=? THEN dst_ip ELSE src_ip END) FROM flows "
                "WHERE ts BETWEEN ? AND ? AND (src_ip=? OR dst_ip=?)", (ip, lo, hi, ip, ip)).fetchone()
            return {"n_flows": r[0], "n_peers": r[1]}

        def compact(f):
            flags = "".join(c for c, k in zip("SFRPA", ("syn", "fin", "rst", "psh", "ack")) if num(f, k) > 0)
            return {"start": datetime.utcfromtimestamp(f["ts"]).strftime("%H:%M"),   # CSV chỉ chính xác đến phút
                    "src": f"{f['src_ip']}:{f['src_port']}", "dst": f"{f['dst_ip']}:{f['dst_port']}",
                    "dur_s": round(num(f, "duration_us") / 1e6, 3),
                    "fwd_pkts": int(num(f, "fwd_pkts")), "bwd_pkts": int(num(f, "bwd_pkts")),
                    "fwd_bytes": int(num(f, "fwd_bytes")), "bwd_bytes": int(num(f, "bwd_bytes")),
                    "flags": flags or "-"}

        recent = [compact(f) for f in sorted(same_port, key=lambda f: -f["ts"])[:TOP_N]]
        return {
            "window_seconds": w,
            "note": "flow timestamps have minute resolution; only flows starting at or before the alert are included",
            "ip_pair": [a, b],
            "service_port": svc,
            "pair_all_ports": summ(pair),
            "pair_service_port": summ(same_port) if len(same_port) != len(pair) else "same as pair_all_ports",
            "activity": {a: ip_activity(a), b: ip_activity(b)},
            "recent_service_port_flows": recent,
        }

    # Tool 2 ------------------------------------------------------------
    def get_related_alerts(self, ip: str, time_window: int = 600) -> dict:
        w = max(10, min(int(time_window), MAX_ALERT_WINDOW))
        ip = norm_ip(ip)
        q = ("SELECT * FROM alerts WHERE epoch BETWEEN ? AND ? AND (src_ip=? OR dest_ip=?) AND alert_id != ? "
             "ORDER BY epoch DESC")
        rows = [dict(r) for r in self.con.execute(q, (self.now - w, self.now, ip, ip, self.alert["alert_id"]))]
        peer = lambda r: r["dest_ip"] if r["src_ip"] == ip else r["src_ip"]
        return {
            "ip": ip, "window_seconds": w, "n_alerts": len(rows),
            "by_signature": dict(Counter(r["signature"] for r in rows).most_common(8)),
            "by_severity": dict(Counter(str(r["severity"]) for r in rows)),
            "by_peer_ip": dict(Counter(peer(r) for r in rows).most_common(5)),
            "by_dest_port": dict(Counter(str(r["dest_port"]) for r in rows).most_common(5)),
            "latest": [{k: r[k] for k in ("timestamp", "src_ip", "src_port", "dest_ip", "dest_port", "signature",
                                          "severity")} for r in rows[:5]],
        }

    # Tool 3 ------------------------------------------------------------
    @staticmethod
    def lookup_attack_technique(keyword: str) -> dict:
        items = json.loads(ATTACK_FILE.read_text(encoding="utf-8"))
        kw = keyword.lower().strip()
        terms = kw.split()
        scored = []
        for it in items:
            hay = " ".join([it["id"], it["name"], it["description"], " ".join(it["keywords"])]).lower()
            s = (5 if kw == it["id"].lower() else 0) + (3 if kw in hay else 0) + sum(t in hay for t in terms)
            if s:
                scored.append((s, it))
        scored.sort(key=lambda x: -x[0])
        return {"keyword": keyword, "matches": [{k: it[k] for k in ("id", "name", "tactic", "description")}
                                                 for _, it in scored[:5]]}

    def run(self, name: str, args: dict) -> dict:
        fn = {"get_related_flows": self.get_related_flows, "get_related_alerts": self.get_related_alerts,
              "lookup_attack_technique": self.lookup_attack_technique}.get(name)
        if fn is None:
            return {"error": f"unknown tool {name}"}
        try:
            return fn(**args)
        except Exception as e:     # trả lỗi cho LLM thay vì làm sập vòng lặp
            return {"error": f"{type(e).__name__}: {e}"}


# Định nghĩa tool cho Anthropic tool-use API
TOOL_SPECS = [
    {
        "name": "get_related_flows",
        "description": "Network flows (CICFlowMeter features) between the alert's two IPs in a time window ending "
                     "at the alert time. Returns aggregate stats, per-IP activity and recent flows on the alert's "
                     "ports. Read-only; never returns data after the alert time.",
        "input_schema": {"type": "object", "properties": {
            "alert_id": {"type": "string"},
            "window_seconds": {"type": "integer", "description": f"look-back window, 10-{MAX_FLOW_WINDOW}, default 300"},
        }, "required": ["alert_id"]},
    },
    {
        "name": "get_related_alerts",
        "description": "Other Suricata alerts involving an IP (as source or destination) in a look-back window "
                       "ending at the current alert time. Returns counts by signature/severity/peer and latest alerts.",
        "input_schema": {"type": "object", "properties": {
            "ip": {"type": "string"},
            "time_window": {"type": "integer", "description": f"look-back seconds, 10-{MAX_ALERT_WINDOW}, default 600"},
        }, "required": ["ip"]},
    },
    {
        "name": "lookup_attack_technique",
        "description": "Search a small local list of MITRE ATT&CK techniques by keyword or technique ID.",
        "input_schema": {"type": "object", "properties": {"keyword": {"type": "string"}}, "required": ["keyword"]},
    },
]


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--build", action="store_true")
    ap.add_argument("--demo", metavar="ALERT_ID")
    args = ap.parse_args()
    if args.build:
        build_db()
    if args.demo:
        ctx = ToolContext(args.demo)
        print(json.dumps({"alert": ctx.alert_view(),
                          "get_related_flows": ctx.run("get_related_flows", {"alert_id": args.demo}),
                          "get_related_alerts": ctx.run("get_related_alerts", {"ip": ctx.alert["src_ip"]}),
                          "lookup_attack_technique": ctx.run("lookup_attack_technique", {"keyword": "brute force"})},
                         indent=1, ensure_ascii=False, default=str))
