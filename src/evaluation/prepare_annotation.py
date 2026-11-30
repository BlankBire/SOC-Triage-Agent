import csv
import sqlite3

from pathlib import Path
from datetime import datetime

ROOT_DIR = Path(__file__).resolve().parents[2]

SOC_DB = ROOT_DIR / "data/database/soc_triage.db"

INPUT_PATH = (
    ROOT_DIR / "data/ground_truth"
    / "evaluation_candidates.csv"
)

OUTPUT_PATH = (
    ROOT_DIR / "data/ground_truth"
    / "annotation_dataset.csv"
)


CONTEXT_QUERY = """
    SELECT
        a.src_ip,
        a.src_port,
        a.dest_ip,
        a.dest_port,
        a.protocol,
        f.start_time,
        f.end_time,
        f.pkts_toserver,
        f.pkts_toclient,
        f.bytes_toserver,
        f.bytes_toclient,
        f.state
    FROM alerts a
    JOIN suricata_flows f
        ON a.flow_id = f.flow_id
    WHERE a.alert_id = ?
"""


CONTEXT_FIELDS = [
    "src_ip",
    "src_port",
    "dest_ip",
    "dest_port",
    "protocol",
    "flow_start",
    "flow_end",
    "pkts_toserver",
    "pkts_toclient",
    "bytes_toserver",
    "bytes_toclient",
    "flow_state"
]


def calculate_duration(start, end):
    start_dt = datetime.fromisoformat(start)
    end_dt = datetime.fromisoformat(end)

    return round(
        (end_dt - start_dt).total_seconds(),
        6
    )


def main():
    if OUTPUT_PATH.exists():
        raise FileExistsError(OUTPUT_PATH)

    prepared = []
    unresolved = 0

    with INPUT_PATH.open(
        encoding="utf-8-sig",
        newline=""
    ) as file:
        reader = csv.DictReader(file)
        candidates = list(reader)
        original_fields = reader.fieldnames

    with sqlite3.connect(SOC_DB) as conn:
        conn.execute("PRAGMA query_only = ON")

        for candidate in candidates:

            alert_id = int(candidate["alert_id"])

            rows = conn.execute(
                CONTEXT_QUERY,
                (alert_id,)
            ).fetchall()

            if len(rows) != 1:
                unresolved += 1
                continue

            context = dict(
                zip(CONTEXT_FIELDS, rows[0])
            )

            context["flow_duration_seconds"] = (
                calculate_duration(
                    context["flow_start"],
                    context["flow_end"]
                )
            )

            prepared.append({
                **candidate,
                **context
            })

    fields = (
        original_fields
        + CONTEXT_FIELDS
        + ["flow_duration_seconds"]
    )

    with OUTPUT_PATH.open(
        "w",
        encoding="utf-8-sig",
        newline=""
    ) as file:

        writer = csv.DictWriter(
            file,
            fieldnames=fields
        )

        writer.writeheader()
        writer.writerows(prepared)

    print("=" * 60)
    print("ANNOTATION PREPARATION SUMMARY")
    print("=" * 60)

    print(f"Input candidates: {len(candidates):,}")
    print(f"Prepared records: {len(prepared):,}")
    print(f"Unresolved records: {unresolved:,}")

    print(f"Output: {OUTPUT_PATH}")


if __name__ == "__main__":
    main()
