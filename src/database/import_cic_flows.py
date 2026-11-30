import csv
import sqlite3
import time
from pathlib import Path
from decimal import Decimal

ROOT_DIR = Path(__file__).resolve().parents[2]

DATA_DIR = ROOT_DIR / "data" / "processed"

DB_PATH = (
    ROOT_DIR / "data" / "database"
    / "evaluation.db"
)

BATCH_SIZE = 10000

INSERT_FLOW = """
    INSERT INTO cic_flows (
        original_flow_id,
        source_ip,
        source_port,
        destination_ip,
        destination_port,
        protocol,
        timestamp,
        duration,
        original_label
    )
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
"""


def parse_integer(value):
    number = Decimal(value)

    if not number.is_finite():
        raise ValueError(f"Invalid number: {value}")

    if number != number.to_integral_value():
        raise ValueError(f"Non-integer value: {value}")

    return int(number)


def parse_flow(row):
    return (
        row["Flow ID"],
        row["Source IP"],
        parse_integer(row["Source Port"]),
        row["Destination IP"],
        parse_integer(row["Destination Port"]),
        parse_integer(row["Protocol"]),
        row["Timestamp"],
        parse_integer(row["Flow Duration"]),
        row["Label"]
    )


def main():
    files = sorted(DATA_DIR.glob("Thursday*_clean.csv"))

    if not files:
        raise FileNotFoundError("No cleaned CSV files found.")

    if not DB_PATH.is_file():
        raise FileNotFoundError(DB_PATH)

    start = time.perf_counter()

    total_records = 0
    conn = sqlite3.connect(DB_PATH)

    try:
        existing = conn.execute(
            "SELECT COUNT(*) FROM cic_flows"
        ).fetchone()[0]

        if existing:
            raise RuntimeError(
                "cic_flows already contains data. "
                "Import cancelled to prevent duplicates."
            )

        conn.execute("BEGIN")

        for file_path in files:
            print(f"\nImporting: {file_path.name}")

            batch = []
            file_records = 0

            with file_path.open(
                encoding="utf-8-sig",
                newline=""
            ) as file:

                reader = csv.DictReader(file)

                for row in reader:
                    batch.append(parse_flow(row))
                    file_records += 1
                    total_records += 1

                    if len(batch) >= BATCH_SIZE:
                        conn.executemany(
                            INSERT_FLOW, batch
                        )
                        batch.clear()

                    if file_records % 50000 == 0:
                        print(
                            f"  Processed: "
                            f"{file_records:,}"
                        )

            if batch:
                conn.executemany(INSERT_FLOW, batch)

            print(f"  Imported: {file_records:,}")

        conn.commit()

    except Exception:
        conn.rollback()
        raise

    finally:
        conn.close()

    elapsed = time.perf_counter() - start

    print("\n" + "=" * 60)
    print("CIC FLOW IMPORT SUMMARY")
    print("=" * 60)

    print(f"Files imported: {len(files)}")
    print(f"Total records : {total_records:,}")
    print(f"Elapsed time  : {elapsed:.2f} seconds")
    print("Import completed successfully.")


if __name__ == "__main__":
    main()
