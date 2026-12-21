"""Tạo bản sao ẩn danh IP của DB ngữ cảnh.

    python3 src/anonymize_ips.py            # data/processed/context.db -> context_anon.db + ip_map_anon.json

Quy tắc (ánh xạ 1-1, nhất quán trên mọi bảng, seed cố định):
  * IP nội bộ 192.168.10.x -> 192.168.10.y (xáo số máy) để câu "internal hosts are in 192.168.10.0/24"
    trong system prompt vẫn đúng, nhưng .50/.51 (nạn nhân nổi tiếng) không còn nhận ra được.
  * Mọi IPv4 unicast khác (cả 172.16.0.1 - IP NAT của kẻ tấn công) -> IP công cộng ngẫu nhiên, không trùng
    IP gốc nào. Hệ quả: mất luôn manh mối hợp lệ như dải IP Google (172.217.x) -> ghi vào báo cáo.
  * Giữ nguyên multicast/broadcast/IPv6 (không định danh máy nào của kịch bản).
File ánh xạ chỉ để kiểm tra lại, agent không bao giờ đọc nó.
"""
import ipaddress
import json
import random
import shutil
import sqlite3
from pathlib import Path

SRC = Path("data/processed/context.db")
DST = Path("data/processed/context_anon.db")
MAP_FILE = Path("data/processed/ip_map_anon.json")
INTERNAL = ipaddress.ip_network("192.168.10.0/24")
COLS = {"flows": ("src_ip", "dst_ip"), "alerts": ("src_ip", "dest_ip")}


def keep(ip) -> bool:
    return ip.version == 6 or ip.is_multicast or ip == ipaddress.ip_address("255.255.255.255") \
        or ip.is_unspecified or ip.is_loopback


def random_public(rng: random.Random, used: set) -> str:
    while True:
        ip = ipaddress.ip_address(rng.getrandbits(32))
        if ip.is_global and not ip.is_multicast and str(ip) not in used:
            used.add(str(ip))
            return str(ip)


def build_map(ips: list[str], seed: int = 42) -> dict:
    rng = random.Random(seed)
    used = set(ips)
    parsed = {}
    for s in ips:
        try:
            parsed[s] = ipaddress.ip_address(s)
        except ValueError:
            parsed[s] = None
    internal = [s for s, ip in parsed.items() if ip is not None and ip in INTERNAL and ip.version == 4]
    # số máy mới không trùng số máy gốc nào -> IP gốc (vd. .50/.51) không còn xuất hiện trong DB ẩn danh
    orig_hosts = {int(s.rsplit(".", 1)[1]) for s in internal}
    hosts = rng.sample([h for h in range(1, 255) if h not in orig_hosts], len(internal))
    m = {s: f"192.168.10.{h}" for s, h in zip(internal, hosts)}
    for s, ip in parsed.items():
        if s in m:
            continue
        m[s] = s if ip is None or keep(ip) else random_public(rng, used)
    return m


def main() -> None:
    shutil.copyfile(SRC, DST)
    con = sqlite3.connect(DST)
    ips = set()
    for t, cols in COLS.items():
        for c in cols:
            ips |= {r[0] for r in con.execute(f"SELECT DISTINCT {c} FROM {t}") if r[0]}
    m = build_map(sorted(ips))
    con.execute("CREATE TEMP TABLE ipmap (old TEXT PRIMARY KEY, new TEXT)")
    con.executemany("INSERT INTO ipmap VALUES (?, ?)", m.items())
    for t, cols in COLS.items():
        for c in cols:
            con.execute(f"UPDATE {t} SET {c} = (SELECT new FROM ipmap WHERE old = {t}.{c}) "
                        f"WHERE {c} IN (SELECT old FROM ipmap)")
    con.commit()
    # kiểm tra: không còn IP gốc nào đã bị đổi xuất hiện trong DB mới
    changed = {o for o, n in m.items() if o != n}
    left = set()
    for t, cols in COLS.items():
        for c in cols:
            left |= {r[0] for r in con.execute(f"SELECT DISTINCT {c} FROM {t}")} & changed
    remapped_to_old = {n for o, n in m.items() if o != n} & changed
    con.execute("VACUUM")
    con.close()
    assert not remapped_to_old, "IP giả trùng IP gốc"
    MAP_FILE.write_text(json.dumps(m, indent=0), encoding="utf-8")
    n_int = sum(o.startswith("192.168.10.") for o in changed)
    print(f"{len(m)} IP, đổi {len(changed)} (nội bộ {n_int}), giữ nguyên {len(m) - len(changed)}; "
          f"IP gốc đã đổi còn sót trong DB mới: {len(left)}")
    for k in ("172.16.0.1", "192.168.10.50", "192.168.10.51"):
        print(f"  {k} -> {m.get(k)}")


if __name__ == "__main__":
    main()
