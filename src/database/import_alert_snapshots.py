import json
import sqlite3
import time

from pathlib import Path
from datetime import datetime

ROOT_DIR = Path(__file__).resolve().parents[2]

DB_PATH = ROOT_DIR / "data/database/soc_triage.db"

EVE_PATH = (
    ROOT_DIR / "data/suricata"
    / "thursday/eve.json"
)

BATCH_SIZE = 10000

COUNTER_FIELDS = (
    "pkts_toserver",
    "pkts_toclient",
    "bytes_toserver",
    "bytes_toclient"
)

CREATE_TABLE = """
    CREATE TABLE IF NOT EXISTS alert_flow_snapshots (
        alert_id INTEGER PRIMARY KEY,
        start_time TEXT NOT NULL,

        pkts_toserver INTEGER NOT NULL
            CHECK(pkts_toserver >= 0),

        pkts_toclient INTEGER NOT NULL
            CHECK(pkts_toclient >= 0),

        bytes_toserver INTEGER NOT NULL
            CHECK(bytes_toserver >= 0),

        bytes_toclient INTEGER NOT NULL
            CHECK(bytes_toclient >= 0),

        FOREIGN KEY(alert_id)
            REFERENCES alerts(alert_id)
    )
"""

INSERT_QUERY = """
    INSERT INTO alert_flow_snapshots (
        alert_id,
        start_time,
        pkts_toserver,
        pkts_toclient,
        bytes_toserver,
        bytes_toclient
    )
    VALUES (?, ?, ?, ?, ?, ?)
"""


def verify_alert(event, db_row):

    alert = event.get("alert", {})

    expected = (
        event.get("flow_id"),
        event.get("timestamp"),
        event.get("src_ip"),
        event.get("src_port"),
        event.get("dest_ip"),
        event.get("dest_port"),
        event.get("proto"),
        alert.get("signature_id"),
        alert.get("signature"),
        alert.get("severity"),
        alert.get("category")
    )

    actual = tuple(db_row[1:])

    if expected != actual:
        raise ValueError(
            f"Alert mismatch at ID {db_row[0]}\n"
            f"EVE: {expected}\n"
            f"DB:  {actual}"
        )


def main():

    if not DB_PATH.is_file():
        raise FileNotFoundError(DB_PATH)

    if not EVE_PATH.is_file():
        raise FileNotFoundError(EVE_PATH)

    start = time.perf_counter()

    processed = 0
    imported = 0
    missing = 0
    invalid = 0

    batch = []

    conn = sqlite3.connect(DB_PATH)

    try:

        conn.execute("PRAGMA foreign_keys = ON")
        conn.execute("BEGIN")

        conn.execute(CREATE_TABLE)

        existing = conn.execute("""
            SELECT COUNT(*)
            FROM alert_flow_snapshots
        """).fetchone()[0]

        if existing:
            raise RuntimeError(
                "Snapshot table already contains data."
            )

        db_alerts = conn.execute("""
            SELECT
                alert_id,
                flow_id,
                timestamp,
                src_ip,
                src_port,
                dest_ip,
                dest_port,
                protocol,
                signature_id,
                signature,
                severity,
                category
            FROM alerts
            ORDER BY alert_id
        """)

        print("Importing alert flow snapshots...")

        with EVE_PATH.open(
            encoding="utf-8"
        ) as file:

            for line in file:

                event = json.loads(line)

                if event.get("event_type") != "alert":
                    continue

                processed += 1

                db_row = db_alerts.fetchone()

                if db_row is None:
                    raise RuntimeError(
                        "More EVE alerts than DB alerts."
                    )

                verify_alert(event, db_row)

                alert_id = db_row[0]

                flow = event.get("flow")

                if not isinstance(flow, dict) or not flow:
                    missing += 1
                    continue

                start_time = flow.get("start")

                counters = [
                    flow.get(field)
                    for field in COUNTER_FIELDS
                ]

                valid = (
                    isinstance(start_time, str)
                    and all(
                        type(value) is int
                        and value >= 0
                        for value in counters
                    )
                )

                if valid:
                    try:
                        flow_start = datetime.fromisoformat(
                            start_time
                        )

                        alert_time = datetime.fromisoformat(
                            event["timestamp"]
                        )

                        valid = flow_start <= alert_time

                    except (ValueError, TypeError):
                        valid = False

                if not valid:
                    invalid += 1
                    continue

                batch.append((
                    alert_id,
                    start_time,
                    *counters
                ))

                imported += 1

                if len(batch) >= BATCH_SIZE:

                    conn.executemany(
                        INSERT_QUERY,
                        batch
                    )

                    batch.clear()

                if processed % 250000 == 0:

                    print(
                        f"Processed: {processed:,}"
                        f" | Imported: {imported:,}"
                    )

        if db_alerts.fetchone() is not None:
            raise RuntimeError(
                "More DB alerts than EVE alerts."
            )

        if batch:
            conn.executemany(
                INSERT_QUERY,
                batch
            )

        saved_count = conn.execute("""
            SELECT COUNT(*)
            FROM alert_flow_snapshots
        """).fetchone()[0]

        if saved_count != imported:
            raise RuntimeError("Snapshot count mismatch.")

        conn.commit()

    except Exception:
        conn.rollback()
        raise

    finally:
        conn.close()

    elapsed = time.perf_counter() - start

    print("\n" + "=" * 60)
    print("ALERT SNAPSHOT IMPORT SUMMARY")
    print("=" * 60)

    print(f"Processed alerts: {processed:,}")
    print(f"Verified alert mappings: {processed:,}")
    print(f"Imported snapshots: {imported:,}")
    print(f"Missing snapshots: {missing:,}")
    print(f"Invalid snapshots: {invalid:,}")

    print(
        f"Snapshot coverage: "
        f"{imported / processed:.5%}"
    )

    print(f"\nElapsed time: {elapsed:.2f} seconds")
    print("Import completed successfully.")


if __name__ == "__main__":
    main()
