import sqlite3
import random
import time

from pathlib import Path
from datetime import datetime, timedelta
from collections import defaultdict, Counter

ROOT_DIR = Path(__file__).resolve().parents[2]
DB_DIR = ROOT_DIR / "data/database"

SOC_DB = DB_DIR / "soc_triage.db"
EVAL_DB = DB_DIR / "evaluation.db"

SAMPLE_SIZE = 10000
RANDOM_SEED = 42

PROTOCOL_MAP = {
    "TCP": 6,
    "UDP": 17
}

# Adjustments relative to normalized UTC-3 hypothesis
TIME_OFFSETS = [-2, -1, 0, 1, 2]


def canonical_key(
    src_ip, src_port,
    dest_ip, dest_port,
    protocol
):
    endpoint_a = (src_ip, src_port)
    endpoint_b = (dest_ip, dest_port)

    first, second = sorted(
        [endpoint_a, endpoint_b]
    )

    return (protocol, first, second)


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
                n.duration_us
            FROM cic_flows c
            JOIN cic_flows_normalized n
                ON c.id = n.cic_flow_id
            WHERE c.protocol IN (6, 17)
              AND n.quality_status = 'valid'
        """)

        count = 0

        for row in rows:
            (
                flow_id,
                src_ip, src_port,
                dest_ip, dest_port,
                protocol,
                timestamp,
                duration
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
                (flow_id, start, end)
            )

            count += 1

    print(f"Indexed CIC flows: {count:,}")
    print(f"Unique tuple keys: {len(index):,}")

    return index


def load_suricata_sample():
    with sqlite3.connect(SOC_DB) as conn:
        rows = conn.execute("""
            SELECT
                id,
                src_ip,
                src_port,
                dest_ip,
                dest_port,
                protocol,
                start_time,
                end_time
            FROM suricata_flows
            WHERE protocol IN ('TCP', 'UDP')
            ORDER BY id
        """).fetchall()

    rng = random.Random(RANDOM_SEED)

    sample = rng.sample(
        rows,
        min(SAMPLE_SIZE, len(rows))
    )

    print(f"Eligible Suricata flows: {len(rows):,}")
    print(f"Sample size: {len(sample):,}")

    return sample


def evaluate_offset(index, sample, offset_hours):
    counts = Counter()
    adjustment = timedelta(hours=offset_hours)

    for row in sample:
        (
            flow_id,
            src_ip, src_port,
            dest_ip, dest_port,
            protocol,
            start_time, end_time
        ) = row

        key = canonical_key(
            src_ip, src_port,
            dest_ip, dest_port,
            PROTOCOL_MAP[protocol]
        )

        candidates = index.get(key, [])

        if not candidates:
            counts["no_tuple_match"] += 1
            continue

        start = datetime.fromisoformat(start_time)
        end = datetime.fromisoformat(end_time)

        matches = []

        for cic_id, cic_start, cic_end in candidates:

            adjusted_start = cic_start + adjustment
            adjusted_end = cic_end + adjustment

            if (
                start <= adjusted_end
                and end >= adjusted_start
            ):
                matches.append(cic_id)

        if len(matches) == 1:
            counts["unique"] += 1

        elif len(matches) > 1:
            counts["ambiguous"] += 1

        else:
            counts["no_time_match"] += 1

    return counts


def main():
    start = time.perf_counter()

    print("Building CIC flow index...")
    index = load_cic_index()

    print("\nLoading Suricata sample...")
    sample = load_suricata_sample()

    for offset in TIME_OFFSETS:
        counts = evaluate_offset(
            index, sample, offset
        )

        total = len(sample)

        matched = (
            counts["unique"]
            + counts["ambiguous"]
        )

        print("\n" + "=" * 60)
        print(f"TIME OFFSET: {offset:+d} hour(s)")
        print("=" * 60)

        print(f"Unique matches : {counts['unique']:,}")
        print(f"Ambiguous      : {counts['ambiguous']:,}")
        print(f"No tuple match : {counts['no_tuple_match']:,}")
        print(f"No time match  : {counts['no_time_match']:,}")

        print(
            f"Matching coverage: "
            f"{matched / total:.2%}"
        )

        print(
            f"Unique match rate: "
            f"{counts['unique'] / total:.2%}"
        )

    elapsed = time.perf_counter() - start

    print(f"\nElapsed time: {elapsed:.2f} seconds")


if __name__ == "__main__":
    main()
