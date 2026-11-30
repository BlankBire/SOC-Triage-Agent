import sqlite3
from pathlib import Path
from collections import Counter

ROOT_DIR = Path(__file__).resolve().parents[2]
DB_DIR = ROOT_DIR / "data" / "database"

SOC_DB = DB_DIR / "soc_triage.db"
EVAL_DB = DB_DIR / "evaluation.db"


def inspect_cic():
    print("\n" + "=" * 60)
    print("CIC TIMESTAMP INSPECTION")
    print("=" * 60)

    with sqlite3.connect(EVAL_DB) as conn:
        rows = conn.execute("""
            SELECT timestamp, COUNT(*)
            FROM cic_flows
            GROUP BY timestamp
        """).fetchall()

        hour_counts = Counter()
        date_counts = Counter()
        format_counts = Counter()

        for timestamp, count in rows:
            parts = timestamp.strip().split()

            if len(parts) < 2:
                format_counts["unexpected"] += count
                continue

            date, clock = parts[:2]

            date_counts[date] += count

            hour = int(clock.split(":")[0])
            hour_counts[hour] += count

            format_counts[
                len(clock.split(":"))
            ] += count

        print("\nDate distribution:")
        for date, count in date_counts.items():
            print(f"  {date}: {count:,}")

        print("\nHour distribution:")
        for hour, count in sorted(hour_counts.items()):
            print(f"  Hour {hour:02d}: {count:,}")

        print("\nTimestamp format distribution:")
        print(format_counts)

        print("\nFirst 5 imported records:")
        for row in conn.execute("""
            SELECT id, timestamp
            FROM cic_flows
            ORDER BY id
            LIMIT 5
        """):
            print(row)

        print("\nLast 5 imported records:")
        for row in conn.execute("""
            SELECT id, timestamp
            FROM cic_flows
            ORDER BY id DESC
            LIMIT 5
        """):
            print(row)


def inspect_suricata():
    print("\n" + "=" * 60)
    print("SURICATA TIMESTAMP INSPECTION")
    print("=" * 60)

    with sqlite3.connect(SOC_DB) as conn:
        print("\nAlert timestamp range:")
        print(conn.execute("""
            SELECT MIN(timestamp), MAX(timestamp)
            FROM alerts
        """).fetchone())

        print("\nFlow start time range:")
        print(conn.execute("""
            SELECT MIN(start_time), MAX(start_time)
            FROM suricata_flows
        """).fetchone())

        print("\nFlow end time range:")
        print(conn.execute("""
            SELECT MIN(end_time), MAX(end_time)
            FROM suricata_flows
        """).fetchone())

        print("\nMissing flow timestamps:")
        print(conn.execute("""
            SELECT COUNT(*)
            FROM suricata_flows
            WHERE start_time IS NULL
               OR end_time IS NULL
        """).fetchone())

        print("\nSample timestamps:")
        for row in conn.execute("""
            SELECT timestamp, start_time, end_time
            FROM suricata_flows
            LIMIT 5
        """):
            print(row)


if __name__ == "__main__":
    inspect_cic()
    inspect_suricata()
