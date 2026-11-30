import sqlite3
import time

from collections import Counter

from match_alert_flows import (
    EVAL_DB,
    load_cic_index,
    load_alert_flows,
    find_matches
)


def main():
    start = time.perf_counter()

    print("Building CIC index...")
    index = load_cic_index()

    print("Loading alert flows...")
    flows = load_alert_flows()

    conn = sqlite3.connect(EVAL_DB)

    conn.execute("PRAGMA foreign_keys = ON")

    status_counts = Counter()

    match_rows = []
    candidate_rows = []

    try:
        conn.execute("BEGIN")

        conn.execute("""
            CREATE TABLE IF NOT EXISTS flow_matches (
                suricata_flow_record_id INTEGER PRIMARY KEY,
                flow_id INTEGER NOT NULL,
                match_status TEXT NOT NULL,
                candidate_count INTEGER NOT NULL,
                reference_label TEXT
            )
        """)

        conn.execute("""
            CREATE TABLE IF NOT EXISTS flow_match_candidates (
                suricata_flow_record_id INTEGER NOT NULL,
                cic_flow_id INTEGER NOT NULL,

                PRIMARY KEY (
                    suricata_flow_record_id,
                    cic_flow_id
                ),

                FOREIGN KEY (suricata_flow_record_id)
                    REFERENCES flow_matches(
                        suricata_flow_record_id
                    ),

                FOREIGN KEY (cic_flow_id)
                    REFERENCES cic_flows(id)
            )
        """)

        existing = conn.execute("""
            SELECT COUNT(*) FROM flow_matches
        """).fetchone()[0]

        if existing:
            raise RuntimeError(
                "Matching results already exist."
            )

        for row in flows:
            record_id = row[0]
            flow_id = row[1]

            status, matches = find_matches(index, row)

            status_counts[status] += 1

            reference_label = None

            if status in (
                "unique",
                "ambiguous_consistent"
            ):
                reference_label = matches[0][1]

            match_rows.append((
                record_id,
                flow_id,
                status,
                len(matches),
                reference_label
            ))

            for cic_id, label in matches:
                candidate_rows.append((
                    record_id,
                    cic_id
                ))

        conn.executemany("""
            INSERT INTO flow_matches
            VALUES (?, ?, ?, ?, ?)
        """, match_rows)

        conn.executemany("""
            INSERT INTO flow_match_candidates
            VALUES (?, ?)
        """, candidate_rows)

        conn.execute("""
            CREATE INDEX IF NOT EXISTS idx_match_flow_id
            ON flow_matches(flow_id)
        """)

        conn.execute("""
            CREATE INDEX IF NOT EXISTS idx_match_label
            ON flow_matches(reference_label)
        """)

        conn.commit()

    except Exception:
        conn.rollback()
        raise

    finally:
        conn.close()

    print("\n" + "=" * 60)
    print("FLOW MATCH SAVE SUMMARY")
    print("=" * 60)

    print(f"Saved flow matches: {len(match_rows):,}")
    print(f"Saved candidate links: {len(candidate_rows):,}")

    print("\nStatus distribution:")

    for status, count in status_counts.most_common():
        print(f"  {status}: {count:,}")

    elapsed = time.perf_counter() - start

    print(f"\nElapsed time: {elapsed:.2f} seconds")
    print("Matching results saved successfully.")


if __name__ == "__main__":
    main()
