import csv
import random
import sqlite3

from pathlib import Path
from collections import Counter

ROOT_DIR = Path(__file__).resolve().parents[2]

DB_DIR = ROOT_DIR / "data/database"

SOC_DB = DB_DIR / "soc_triage.db"
EVAL_DB = DB_DIR / "evaluation.db"

OUTPUT_DIR = ROOT_DIR / "data/ground_truth"
OUTPUT_PATH = OUTPUT_DIR / "evaluation_candidates.csv"

RANDOM_SEED = 42

BENIGN_QUOTAS = {
    1: 40,
    2: 40,
    3: 87
}


def load_candidates(conn, benign, severity=None):
    operator = "=" if benign else "!="

    query = f"""
        SELECT
            a.alert_id,
            a.flow_id,
            a.timestamp,
            a.signature_id,
            a.signature,
            a.severity,
            a.category,
            m.reference_label,
            m.match_status,
            m.candidate_count
        FROM alerts a
        JOIN eval.flow_matches m
            ON a.flow_id = m.flow_id
        WHERE m.reference_label {operator} 'BENIGN'
          AND m.reference_label IS NOT NULL
    """

    params = []

    if severity is not None:
        query += " AND a.severity = ?"
        params.append(severity)

    query += " ORDER BY a.alert_id"

    return conn.execute(query, params)


def group_by_flow(rows, rng):
    representatives = {}
    counts = Counter()

    # Reservoir sampling:
    # select one random alert per flow
    for row in rows:
        flow_id = row[1]

        counts[flow_id] += 1

        if rng.randrange(counts[flow_id]) == 0:
            representatives[flow_id] = row

    return list(representatives.values())


def main():
    rng = random.Random(RANDOM_SEED)

    selected = []
    used_flows = set()

    with sqlite3.connect(SOC_DB) as conn:

        conn.execute(
            "ATTACH DATABASE ? AS eval",
            (str(EVAL_DB),)
        )

        conn.execute("PRAGMA query_only = ON")

        # Select attack-labeled candidates
        attack_rows = group_by_flow(
            load_candidates(conn, benign=False),
            rng
        )

        for row in attack_rows:
            selected.append(row)
            used_flows.add(row[1])

        print(
            f"Attack-labeled candidates: "
            f"{len(attack_rows):,}"
        )

        # Select benign-labeled candidates
        for severity, quota in BENIGN_QUOTAS.items():

            pool = group_by_flow(
                load_candidates(
                    conn,
                    benign=True,
                    severity=severity
                ),
                rng
            )

            pool = [
                row for row in pool
                if row[1] not in used_flows
            ]

            chosen = rng.sample(
                pool,
                min(quota, len(pool))
            )

            for row in chosen:
                selected.append(row)
                used_flows.add(row[1])

            print(
                f"Benign severity {severity}: "
                f"{len(chosen):,} / {quota}"
            )

    rng.shuffle(selected)

    OUTPUT_DIR.mkdir(
        parents=True,
        exist_ok=True
    )

    if OUTPUT_PATH.exists():
        raise FileExistsError(
            f"Output already exists: {OUTPUT_PATH}"
        )

    headers = [
        "alert_id",
        "flow_id",
        "timestamp",
        "signature_id",
        "signature",
        "severity",
        "category",
        "reference_label",
        "match_status",
        "candidate_count",
        "triage_decision",
        "verification_status",
        "reviewer_reason"
    ]

    with OUTPUT_PATH.open(
        "w",
        encoding="utf-8-sig",
        newline=""
    ) as file:

        writer = csv.writer(file)
        writer.writerow(headers)

        for row in selected:
            writer.writerow(
                list(row) + [
                    "",
                    "pending",
                    ""
                ]
            )

    label_counts = Counter(
        row[7] for row in selected
    )

    severity_counts = Counter(
        row[5] for row in selected
    )

    print("\n" + "=" * 60)
    print("EVALUATION CANDIDATE SUMMARY")
    print("=" * 60)

    print(f"Total candidates: {len(selected):,}")
    print(f"Unique flow IDs: {len(used_flows):,}")

    print("\nReference label distribution:")

    for label, count in label_counts.most_common():
        print(f"  {label}: {count:,}")

    print("\nSeverity distribution:")

    for severity, count in sorted(
        severity_counts.items()
    ):
        print(f"  Severity {severity}: {count:,}")

    print("\nGround truth status: pending")
    print(f"Output: {OUTPUT_PATH}")


if __name__ == "__main__":
    main()
