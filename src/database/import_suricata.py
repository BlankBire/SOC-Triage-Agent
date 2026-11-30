import json
import sqlite3
import time
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parents[2]

EVE_PATH = (
    ROOT_DIR / "data" / "suricata"
    / "thursday" / "eve.json"
)

DB_PATH = (
    ROOT_DIR / "data" / "database"
    / "soc_triage.db"
)

BATCH_SIZE = 10000

INSERT_ALERT = """
    INSERT INTO alerts (
        flow_id, timestamp,
        src_ip, src_port,
        dest_ip, dest_port,
        protocol, signature_id,
        signature, severity, category
    )
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
"""

INSERT_FLOW = """
    INSERT INTO suricata_flows (
        flow_id, timestamp,
        start_time, end_time,
        src_ip, src_port,
        dest_ip, dest_port,
        protocol,
        pkts_toserver, pkts_toclient,
        bytes_toserver, bytes_toclient,
        state
    )
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
"""


def parse_alert(event):
    alert = event.get("alert", {})

    return (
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


def parse_flow(event):
    flow = event.get("flow", {})

    return (
        event.get("flow_id"),
        event.get("timestamp"),
        flow.get("start"),
        flow.get("end"),
        event.get("src_ip"),
        event.get("src_port"),
        event.get("dest_ip"),
        event.get("dest_port"),
        event.get("proto"),
        flow.get("pkts_toserver"),
        flow.get("pkts_toclient"),
        flow.get("bytes_toserver"),
        flow.get("bytes_toclient"),
        flow.get("state")
    )


def main():
    if not EVE_PATH.is_file():
        raise FileNotFoundError(EVE_PATH)

    if not DB_PATH.is_file():
        raise FileNotFoundError(DB_PATH)

    start = time.perf_counter()

    alert_batch = []
    flow_batch = []

    total_events = 0
    total_alerts = 0
    total_flows = 0
    skipped_events = 0

    conn = sqlite3.connect(DB_PATH)

    try:
        # Prevent accidental duplicate imports
        existing_alerts = conn.execute(
            "SELECT COUNT(*) FROM alerts"
        ).fetchone()[0]

        existing_flows = conn.execute(
            "SELECT COUNT(*) FROM suricata_flows"
        ).fetchone()[0]

        if existing_alerts or existing_flows:
            raise RuntimeError(
                "Database already contains data. "
                "Import cancelled to prevent duplicates."
            )

        print(f"Input: {EVE_PATH}")
        print(f"Database: {DB_PATH}")
        print("Import started...\n")

        conn.execute("BEGIN")

        with EVE_PATH.open(encoding="utf-8") as file:
            for line in file:
                event = json.loads(line)
                event_type = event.get("event_type")

                total_events += 1

                if event_type == "alert":
                    alert_batch.append(parse_alert(event))
                    total_alerts += 1

                elif event_type == "flow":
                    flow_batch.append(parse_flow(event))
                    total_flows += 1

                else:
                    skipped_events += 1

                if len(alert_batch) >= BATCH_SIZE:
                    conn.executemany(
                        INSERT_ALERT, alert_batch
                    )
                    alert_batch.clear()

                if len(flow_batch) >= BATCH_SIZE:
                    conn.executemany(
                        INSERT_FLOW, flow_batch
                    )
                    flow_batch.clear()

                if total_events % 100000 == 0:
                    print(
                        f"Processed: {total_events:,} events"
                        f" | Alerts: {total_alerts:,}"
                        f" | Flows: {total_flows:,}"
                    )

        # Insert remaining records
        if alert_batch:
            conn.executemany(INSERT_ALERT, alert_batch)

        if flow_batch:
            conn.executemany(INSERT_FLOW, flow_batch)

        conn.commit()

    except Exception:
        conn.rollback()
        raise

    finally:
        conn.close()

    elapsed = time.perf_counter() - start

    print("\n" + "=" * 60)
    print("SURICATA IMPORT SUMMARY")
    print("=" * 60)
    print(f"Total events  : {total_events:,}")
    print(f"Alerts        : {total_alerts:,}")
    print(f"Flows         : {total_flows:,}")
    print(f"Skipped events: {skipped_events:,}")
    print(f"Elapsed time  : {elapsed:.2f} seconds")
    print("Import completed successfully.")


if __name__ == "__main__":
    main()
