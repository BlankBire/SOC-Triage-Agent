import sqlite3
import time

from pathlib import Path
from datetime import datetime, timedelta
from collections import defaultdict, Counter

ROOT_DIR = Path(__file__).resolve().parents[2]
DB_DIR = ROOT_DIR / "data/database"

SOC_DB = DB_DIR / "soc_triage.db"
EVAL_DB = DB_DIR / "evaluation.db"

PROTOCOL_MAP = {
    "TCP": 6,
    "UDP": 17
}


def canonical_key(
    src_ip, src_port,
    dest_ip, dest_port,
    protocol
):
    first, second = sorted([
        (src_ip, src_port),
        (dest_ip, dest_port)
    ])

    return protocol, first, second


def load_cic_index():
    index = defaultdict(list)

    with sqlite3.connect(EVAL_DB) as conn:
        rows = conn.execute("""
            SELECT
                c.id,
                c.source_ip,
                c.source_port,
                c.destination_ip,
                c.destination_port,
                c.protocol,
                n.timestamp_utc,
                n.duration_us,
                c.original_label
            FROM cic_flows c
            JOIN cic_flows_normalized n
                ON c.id = n.cic_flow_id
            WHERE c.protocol IN (6, 17)
              AND n.quality_status = 'valid'
        """)

        for row in rows:
            (
                cic_id,
                src_ip, src_port,
                dest_ip, dest_port,
                protocol,
                timestamp,
                duration,
                label
            ) = row

            key = canonical_key(
                src_ip, src_port,
                dest_ip, dest_port,
                protocol
            )

            start = datetime.fromisoformat(timestamp)

            end = start + timedelta(
                seconds=60,
                microseconds=duration
            )

            index[key].append(
                (cic_id, start, end, label)
            )

    return index


def load_alert_flows():
    with sqlite3.connect(SOC_DB) as conn:
        return conn.execute("""
            SELECT
                s.id,
                s.flow_id,
                s.src_ip,
                s.src_port,
                s.dest_ip,
                s.dest_port,
                s.protocol,
                s.start_time,
                s.end_time
            FROM suricata_flows s
            WHERE EXISTS (
                SELECT 1
                FROM alerts a
                WHERE a.flow_id = s.flow_id
            )
            ORDER BY s.id
        """).fetchall()


def find_matches(index, row):
    (
        record_id,
        flow_id,
        src_ip, src_port,
        dest_ip, dest_port,
        protocol,
        start_time, end_time
    ) = row

    if protocol not in PROTOCOL_MAP:
        return "unsupported_protocol", []

    key = canonical_key(
        src_ip, src_port,
        dest_ip, dest_port,
        PROTOCOL_MAP[protocol]
    )

    candidates = index.get(key, [])

    if not candidates:
        return "no_tuple_match", []

    start = datetime.fromisoformat(start_time)
    end = datetime.fromisoformat(end_time)

    matches = []

    for cic_id, cic_start, cic_end, label in candidates:
        if start <= cic_end and end >= cic_start:
            matches.append((cic_id, label))

    if not matches:
        return "no_time_match", []

    if len(matches) == 1:
        return "unique", matches

    labels = {label for _, label in matches}

    if len(labels) == 1:
        return "ambiguous_consistent", matches

    return "ambiguous_conflicting", matches


def main():
    start = time.perf_counter()

    print("Building CIC index...")
    index = load_cic_index()

    print("Loading Suricata alert flows...")
    flows = load_alert_flows()

    status_counts = Counter()
    unique_labels = Counter()
    consistent_labels = Counter()

    candidate_counts = Counter()
    conflicting_examples = Counter()

    print(f"Alert flow records: {len(flows):,}")

    unique_flow_ids = {
        row[1] for row in flows
    }

    print(
        f"Distinct alert flow IDs: "
        f"{len(unique_flow_ids):,}"
    )

    for row in flows:
        status, matches = find_matches(index, row)

        status_counts[status] += 1

        candidate_counts[len(matches)] += 1

        if status == "unique":
            unique_labels[matches[0][1]] += 1

        elif status == "ambiguous_consistent":
            consistent_labels[matches[0][1]] += 1

        elif status == "ambiguous_conflicting":
            labels = tuple(sorted({
                label for _, label in matches
            }))

            conflicting_examples[labels] += 1

    total = len(flows)

    print("\n" + "=" * 60)
    print("ALERT FLOW MATCHING SUMMARY")
    print("=" * 60)

    print("\n1. Matching status:")

    for status, count in status_counts.most_common():
        print(
            f"  {status}: {count:,}"
            f" ({count / total:.2%})"
        )

    print("\n2. Unique match labels:")

    for label, count in unique_labels.most_common():
        print(f"  {label}: {count:,}")

    print("\n3. Ambiguous consistent labels:")

    for label, count in consistent_labels.most_common():
        print(f"  {label}: {count:,}")

    print("\n4. Conflicting label combinations:")

    for labels, count in conflicting_examples.most_common(10):
        print(f"  {labels}: {count:,}")

    print("\n5. Candidate count distribution:")

    for count, frequency in candidate_counts.most_common(10):
        print(
            f"  {count} candidate(s): "
            f"{frequency:,} flows"
        )

    matched = (
        status_counts["unique"]
        + status_counts["ambiguous_consistent"]
        + status_counts["ambiguous_conflicting"]
    )

    consistent = (
        status_counts["unique"]
        + status_counts["ambiguous_consistent"]
    )

    print("\n6. Overall statistics:")

    print(f"Matching coverage: {matched / total:.2%}")

    print(
        f"Label-consistent candidate coverage: "
        f"{consistent / total:.2%}"
    )

    elapsed = time.perf_counter() - start

    print(f"\nElapsed time: {elapsed:.2f} seconds")


if __name__ == "__main__":
    main()
