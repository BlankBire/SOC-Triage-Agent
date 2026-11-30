import csv
import sqlite3
from pathlib import Path
from datetime import datetime, timedelta, timezone
from decimal import Decimal
from collections import Counter

ROOT_DIR = Path(__file__).resolve().parents[2]

DATA_DIR = ROOT_DIR / "data" / "processed"
DB_PATH = ROOT_DIR / "data" / "database" / "evaluation.db"

LOCAL_TZ = timezone(timedelta(hours=-3))
BATCH_SIZE = 10000


def normalize_timestamp(value, session):
    dt = datetime.strptime(
        value.strip(),
        "%d/%m/%Y %H:%M"
    )

    if session == "afternoon":
        if not 1 <= dt.hour <= 5:
            raise ValueError(
                f"Unexpected afternoon hour: {value}"
            )

        dt += timedelta(hours=12)

    elif session == "morning":
        if not 8 <= dt.hour <= 12:
            raise ValueError(
                f"Unexpected morning hour: {value}"
            )

    dt = dt.replace(tzinfo=LOCAL_TZ)

    return dt.astimezone(timezone.utc)


def main():
    files = sorted(
        DATA_DIR.glob("Thursday*_clean.csv")
    )

    if len(files) != 2:
        raise RuntimeError(
            "Expected two cleaned Thursday CSV files."
        )

    conn = sqlite3.connect(DB_PATH)

    counters = Counter()
    batch = []

    min_time = None
    max_time = None
    source_id = 0

    try:
        conn.execute("BEGIN")

        conn.execute("""
            CREATE TABLE IF NOT EXISTS
            cic_flows_normalized (
                cic_flow_id INTEGER PRIMARY KEY,
                source_file TEXT NOT NULL,
                session TEXT NOT NULL,
                timestamp_utc TEXT NOT NULL,
                duration_us INTEGER NOT NULL,
                time_precision TEXT NOT NULL,
                quality_status TEXT NOT NULL,
                FOREIGN KEY (cic_flow_id)
                    REFERENCES cic_flows(id)
            )
        """)

        existing = conn.execute("""
            SELECT COUNT(*)
            FROM cic_flows_normalized
        """).fetchone()[0]

        if existing:
            raise RuntimeError(
                "Normalized table already contains data."
            )

        insert_sql = """
            INSERT INTO cic_flows_normalized
            VALUES (?, ?, ?, ?, ?, ?, ?)
        """

        for path in files:
            session = (
                "afternoon"
                if "Afternoon" in path.name
                else "morning"
            )

            print(f"\nProcessing: {path.name}")

            with path.open(
                encoding="utf-8-sig",
                newline=""
            ) as file:

                reader = csv.DictReader(file)

                for row in reader:
                    source_id += 1

                    dt = normalize_timestamp(
                        row["Timestamp"],
                        session
                    )

                    duration = int(
                        Decimal(row["Flow Duration"])
                    )

                    quality = (
                        "negative_duration"
                        if duration < 0
                        else "valid"
                    )

                    counters[quality] += 1
                    counters[session] += 1

                    if min_time is None or dt < min_time:
                        min_time = dt

                    if max_time is None or dt > max_time:
                        max_time = dt

                    batch.append((
                        source_id,
                        path.name,
                        session,
                        dt.isoformat(
                            timespec="microseconds"
                        ),
                        duration,
                        "minute",
                        quality
                    ))

                    if len(batch) >= BATCH_SIZE:
                        conn.executemany(
                            insert_sql, batch
                        )
                        batch.clear()

        if batch:
            conn.executemany(insert_sql, batch)

        original_count = conn.execute("""
            SELECT COUNT(*) FROM cic_flows
        """).fetchone()[0]

        if source_id != original_count:
            raise RuntimeError(
                "Source record count mismatch."
            )

        conn.commit()

    except Exception:
        conn.rollback()
        raise

    finally:
        conn.close()

    print("\n" + "=" * 60)
    print("NORMALIZATION SUMMARY")
    print("=" * 60)

    print(f"Total records: {source_id:,}")

    for key, count in counters.items():
        print(f"{key}: {count:,}")

    print(f"\nEarliest UTC: {min_time}")
    print(f"Latest UTC:   {max_time}")

    print("\nNormalization completed.")


if __name__ == "__main__":
    main()
