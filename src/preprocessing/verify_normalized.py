import sqlite3
from pathlib import Path
from datetime import datetime, timedelta, timezone

ROOT_DIR = Path(__file__).resolve().parents[2]
DB_PATH = ROOT_DIR / "data/database/evaluation.db"


def main():
    total = 0
    mismatches = 0

    with sqlite3.connect(DB_PATH) as conn:
        rows = conn.execute("""
            SELECT
                c.id,
                c.timestamp,
                c.duration,
                n.timestamp_utc,
                n.duration_us,
                n.session
            FROM cic_flows c
            JOIN cic_flows_normalized n
                ON c.id = n.cic_flow_id
        """)

        for row in rows:
            flow_id, raw_ts, raw_duration, \
                normalized_ts, duration, session = row

            expected = datetime.strptime(
                raw_ts.strip(),
                "%d/%m/%Y %H:%M"
            )

            if session == "afternoon":
                expected += timedelta(hours=12)

            expected = expected.replace(
                tzinfo=timezone(timedelta(hours=-3))
            ).astimezone(timezone.utc)

            actual = datetime.fromisoformat(
                normalized_ts
            )

            total += 1

            if expected != actual or raw_duration != duration:
                mismatches += 1

                if mismatches <= 5:
                    print("Mismatch:", flow_id)

        print("=" * 60)
        print("NORMALIZED DATA VERIFICATION")
        print("=" * 60)

        print(f"Verified records: {total:,}")
        print(f"Mismatched records: {mismatches:,}")

        print("\nOrphan normalized records:")

        print(conn.execute("""
            SELECT COUNT(*)
            FROM cic_flows_normalized n
            LEFT JOIN cic_flows c
                ON n.cic_flow_id = c.id
            WHERE c.id IS NULL
        """).fetchone()[0])

        print("\nMissing normalized records:")

        print(conn.execute("""
            SELECT COUNT(*)
            FROM cic_flows c
            LEFT JOIN cic_flows_normalized n
                ON c.id = n.cic_flow_id
            WHERE n.cic_flow_id IS NULL
        """).fetchone()[0])


if __name__ == "__main__":
    main()
