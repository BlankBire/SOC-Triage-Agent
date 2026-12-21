"""Phân tích ca lỗi của agent trên test.

    python3 src/error_analysis.py          # cần results/agent_test_run{1,2,3}.jsonl (+ anon1 nếu có)

Kết quả: results/error_analysis_test.json (số liệu cho plots.py) và results/error_analysis_test.md.
Quyết định của agent = đa số phiếu 3 lượt; invalid/lỗi API tính là 0 (giống evaluate.py).
B0 so sánh = ngưỡng tốt nhất theo F1 (severity <= 3).
"""
import csv
import json
from collections import Counter, defaultdict
from pathlib import Path

RUNS = ["run1", "run2", "run3"]
ANON = "anon1"
B0_THRESHOLD = 3
N_EXAMPLES = 3


def sig_group(sig: str) -> str:
    """Gom signature thành nhóm để đọc lỗi; thứ tự kiểm tra quan trọng."""
    s = sig.lower()
    if "kerberos" in s:
        return "Kerberos weak encryption"
    if "heartbleed" in s or sig.startswith("ET EXPLOIT"):
        return "Exploit (Heartbleed)"
    if "tls handshake failure" in s:
        return "TLS handshake failure"
    if sig.startswith("ET") and any(k in s for k in ("dns", "domain", "tld", " sni", "*.tw")):
        return "Tên miền / DNS (ET)"
    if sig.startswith("SURICATA STREAM"):
        return "SURICATA STREAM"
    if sig.startswith("SURICATA Applayer") or sig.startswith("SURICATA HTTP"):
        return "SURICATA Applayer/HTTP"
    return "ET INFO khác"


def load_decisions(run: str) -> dict | None:
    p = Path(f"results/agent_test_{run}.jsonl")
    if not p.exists():
        return None
    out = {}
    for r in map(json.loads, p.read_text(encoding="utf-8").splitlines()):
        out[r["alert_id"]] = (r["output"]["decision"] if r["valid"] else 0, (r.get("output") or {}).get("reason", ""))
    return out


def main() -> None:
    with open("data/splits/test.csv", encoding="utf-8-sig", newline="") as fh:
        alerts = {r["alert_id"]: r for r in csv.DictReader(fh)}
    runs = [load_decisions(r) for r in RUNS]
    anon = load_decisions(ANON)
    rows = []
    for aid, a in alerts.items():
        votes = sum(r[aid][0] for r in runs)
        maj = int(votes >= 2)
        # lý do đại diện: của một lượt có quyết định giống đa số
        reason = next(r[aid][1] for r in runs if r[aid][0] == maj)
        rows.append({
            "alert_id": aid, "label": int(a["label"]), "attack_type": a["attack_type"],
            "severity": int(a["severity"]), "signature": a["signature"], "group": sig_group(a["signature"]),
            "src": f"{a['src_ip']}:{a['src_port']}", "dest": f"{a['dest_ip']}:{a['dest_port']}",
            "votes": votes, "agent": maj, "anon": anon[aid][0] if anon else None,
            "b0": int(int(a["severity"]) <= B0_THRESHOLD), "reason": reason,
        })

    # 1) theo nhóm signature
    groups = defaultdict(lambda: Counter())
    for r in rows:
        g = groups[r["group"]]
        cls = "benign" if r["label"] == 0 else "attack"
        g[f"{cls}_n"] += 1
        wrong = r["agent"] != r["label"]
        g[f"{cls}_wrong"] += wrong
        g[f"{cls}_unstable"] += r["votes"] in (1, 2)
        if anon:
            g[f"{cls}_wrong_anon"] += r["anon"] != r["label"]
    by_group = {k: dict(v) for k, v in sorted(groups.items(), key=lambda kv: -kv[1]["benign_wrong"])}

    # 2) báo nhầm có dính tới máy chủ hạ tầng nội bộ (DNS/AD) không
    fps = [r for r in rows if r["label"] == 0 and r["agent"] == 1]
    infra_ports = {"53", "88", "389", "445", "139"}
    infra = [r for r in fps if r["src"].rsplit(":", 1)[1] in infra_ports or r["dest"].rsplit(":", 1)[1] in infra_ports]

    # 3) so với B0
    b0_wrong_agent_right = [r for r in rows if r["b0"] != r["label"] and r["agent"] == r["label"]]
    agent_wrong_b0_right = [r for r in rows if r["agent"] != r["label"] and r["b0"] == r["label"]]
    both_wrong = [r for r in rows if r["agent"] != r["label"] and r["b0"] != r["label"]]

    # 4) ổn định gốc vs ẩn danh
    anon_cmp = None
    if anon:
        anon_cmp = {
            "agree_with_majority": sum(r["anon"] == r["agent"] for r in rows),
            "fp_both": sum(r["label"] == 0 and r["agent"] == 1 and r["anon"] == 1 for r in rows),
            "fp_only_original": sum(r["label"] == 0 and r["agent"] == 1 and r["anon"] == 0 for r in rows),
            "fp_only_anon": sum(r["label"] == 0 and r["agent"] == 0 and r["anon"] == 1 for r in rows),
            "fn_anon": sum(r["label"] == 1 and r["anon"] == 0 for r in rows),
        }

    def pick(rs, k=N_EXAMPLES):
        """Ví dụ đa dạng: lần lượt mỗi nhóm signature một ca (thứ tự alert_id, tất định)."""
        seen, out = set(), []
        for r in sorted(rs, key=lambda r: r["alert_id"]):
            if r["group"] not in seen:
                seen.add(r["group"])
                out.append(r)
            if len(out) == k:
                break
        return out

    res = {
        "n": len(rows), "agent": "majority of " + ",".join(RUNS), "b0": f"severity<={B0_THRESHOLD}",
        "by_group": by_group,
        "fp_total": len(fps), "fp_infra_ports": len(infra),
        "fp_by_votes": dict(Counter(r["votes"] for r in fps)),
        "vs_b0": {"b0_wrong_agent_right": len(b0_wrong_agent_right),
                  "agent_wrong_b0_right": len(agent_wrong_b0_right), "both_wrong": len(both_wrong)},
        "anon_vs_original": anon_cmp,
    }
    Path("results/error_analysis_test.json").write_text(json.dumps(res, indent=2, ensure_ascii=False),
                                                       encoding="utf-8")

    # ---- markdown
    md = [f"# Phân tích ca lỗi trên test (n={len(rows)})", "",
          f"Agent = đa số phiếu {', '.join(RUNS)}; B0 = severity <= {B0_THRESHOLD} (ngưỡng tốt nhất theo F1).", "",
          "## Lỗi theo nhóm signature", "",
          "| Nhóm | Lành tính: báo nhầm | (ẩn danh) | Tấn công: bỏ sót | (ẩn danh) | Ca dao động giữa 3 lượt |",
          "|---|---|---|---|---|---|"]
    for g, c in by_group.items():
        def frac(cls, key):
            n = c.get(f"{cls}_n", 0)
            return f"{c.get(f'{cls}_{key}', 0)}/{n}" if n else "-"
        md.append(f"| {g} | {frac('benign', 'wrong')} | {frac('benign', 'wrong_anon') if anon else '-'} | "
                  f"{frac('attack', 'wrong')} | {frac('attack', 'wrong_anon') if anon else '-'} | "
                  f"{c.get('benign_unstable', 0) + c.get('attack_unstable', 0)} |")
    md += ["", f"Báo nhầm (FP): {len(fps)}; trong đó {len(infra)} ca có port hạ tầng nội bộ "
               f"(53 DNS, 88 Kerberos, 389 LDAP, 139/445 SMB). Phân bố số phiếu cho 1 ở các FP: "
               f"{dict(sorted(Counter(r['votes'] for r in fps).items()))}.", "",
           "## So với B0", "",
           f"- B0 sai, agent đúng: {len(b0_wrong_agent_right)} ca (toàn bộ là alert lành tính B0 báo động).",
           f"- Agent sai, B0 đúng: {len(agent_wrong_b0_right)} ca (alert tấn công agent bỏ sót).",
           f"- Cả hai cùng sai: {len(both_wrong)} ca (alert lành tính cả hai cùng báo động).", ""]
    if anon_cmp:
        md += ["## Lượt ẩn danh IP so với lượt gốc", "",
               f"- Trùng quyết định với đa số phiếu: {anon_cmp['agree_with_majority']}/{len(rows)}.",
               f"- Báo nhầm ở cả hai: {anon_cmp['fp_both']}; chỉ ở gốc: {anon_cmp['fp_only_original']}; "
               f"chỉ ở ẩn danh: {anon_cmp['fp_only_anon']}. Bỏ sót ở ẩn danh: {anon_cmp['fn_anon']}.", ""]

    def section(title, rs):
        out = [f"## {title}", ""]
        for r in rs:
            out += [f"**{r['alert_id']}** - nhãn {r['label']} ({r['attack_type']}), severity {r['severity']}, "
                    f"phiếu cho 1: {r['votes']}/3  ",
                    f"`{r['signature']}` {r['src']} -> {r['dest']}  ",
                    f"> {r['reason']}", ""]
        return out

    md += section("Ví dụ: agent đúng, B0 sai", pick(b0_wrong_agent_right))
    md += section("Ví dụ: agent sai, B0 đúng (bỏ sót)", sorted(agent_wrong_b0_right, key=lambda r: r["alert_id"]))
    md += section("Ví dụ: báo nhầm điển hình", pick(fps, 4))
    Path("results/error_analysis_test.md").write_text("\n".join(md) + "\n", encoding="utf-8")
    print("\n".join(md[:30]))


if __name__ == "__main__":
    main()
