import json
import sqlite3
import time

from pathlib import Path
from collections import Counter

ROOT_DIR = Path(__file__).resolve().parents[2]

EVE_PATH = (
    ROOT_DIR / "data/suricata"
    / "thursday/eve.json"
)

DB_PATH = ROOT_DIR / "data/database/soc_triage.db"

BATCH_SIZE = 10000

INSERT_QUERIES = {
    "http": """
        INSERT INTO http_events (
            flow_id, timestamp, hostname,
            http_method, status, protocol,
            content_type, length
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    """,

    "dns": """
        INSERT INTO dns_events (
            flow_id, timestamp, dns_type,
            rcode, rrtype, answer_count
        )
        VALUES (?, ?, ?, ?, ?, ?)
    """,

    "tls": """
        INSERT INTO tls_events (
            flow_id, timestamp, version, sni
        )
        VALUES (?, ?, ?, ?)
    """
}


def parse_http(event):
    http = event.get("http", {})

    return (
        event.get("flow_id"),
        event.get("timestamp"),
        http.get("hostname"),
        http.get("http_method"),
        http.get("status"),
        http.get("protocol"),
        http.get("http_content_type"),
        http.get("length")
    )


def parse_dns(event):
    dns = event.get("dns", {})

    answers = dns.get("answers")

    answer_count = (
        len(answers)
        if isinstance(answers, list)
        else None
    )

    return (
        event.get("flow_id"),
        event.get("timestamp"),
        dns.get("type"),
        dns.get("rcode"),
        dns.get("rrtype"),
        answer_count
    )


def parse_tls(event):
    tls = event.get("tls", {})

    return (
        event.get("flow_id"),
        event.get("timestamp"),
        tls.get("version"),
        tls.get("sni")
    )


PARSERS = {
    "http": parse_http,
    "dns": parse_dns,
    "tls": parse_tls
}


def main():
    if not EVE_PATH.is_file():
        raise FileNotFoundError(EVE_PATH)

    if not DB_PATH.is_file():
        raise FileNotFoundError(DB_PATH)

    start = time.perf_counter()

    batches = {
        "http": [],
        "dns": [],
        "tls": []
    }

    counts = Counter()
    missing_flow_ids = Counter()

    total_events = 0

    conn = sqlite3.connect(DB_PATH)

    try:
        conn.execute("BEGIN")

        # Prevent duplicate imports
        for table in (
            "http_events",
            "dns_events",
            "tls_events"
        ):
            existing = conn.execute(
                f"SELECT COUNT(*) FROM {table}"
            ).fetchone()[0]

            if existing:
                raise RuntimeError(
                    f"{table} already contains data."
                )

        print("Importing application context...")

        with EVE_PATH.open(encoding="utf-8") as file:
            for line in file:

                event = json.loads(line)
                event_type = event.get("event_type")

                total_events += 1

                if event_type in PARSERS:

                    row = PARSERS[event_type](event)

                    batches[event_type].append(row)
                    counts[event_type] += 1

                    if event.get("flow_id") is None:
                        missing_flow_ids[event_type] += 1

                    if len(batches[event_type]) >= BATCH_SIZE:

                        conn.executemany(
                            INSERT_QUERIES[event_type],
                            batches[event_type]
                        )

                        batches[event_type].clear()

                if total_events % 250000 == 0:
                    print(
                        f"Processed: {total_events:,}"
                        f" | HTTP: {counts['http']:,}"
                        f" | DNS: {counts['dns']:,}"
                        f" | TLS: {counts['tls']:,}"
                    )

        # Insert remaining records
        for event_type, batch in batches.items():

            if batch:
                conn.executemany(
                    INSERT_QUERIES[event_type],
                    batch
                )

        conn.commit()

    except Exception:
        conn.rollback()
        raise

    finally:
        conn.close()

    elapsed = time.perf_counter() - start

    print("\n" + "=" * 60)
    print("APPLICATION CONTEXT IMPORT SUMMARY")
    print("=" * 60)

    print(f"Total EVE events: {total_events:,}")

    for event_type in PARSERS:
        print(f"{event_type.upper()}: {counts[event_type]:,}")

    print(f"Total imported: {sum(counts.values()):,}")

    print("\nEvents without flow ID:")

    for event_type in PARSERS:
        print(
            f"  {event_type.upper()}: "
            f"{missing_flow_ids[event_type]:,}"
        )

    print(f"\nElapsed time: {elapsed:.2f} seconds")
    print("Import completed successfully.")


if __name__ == "__main__":
    main()
