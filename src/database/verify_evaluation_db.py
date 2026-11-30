import sqlite3
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parents[2]
DB_PATH = ROOT_DIR / "data/database/evaluation.db"

QUERIES = {
    "Total CIC flows": """
        SELECT COUNT(*) FROM cic_flows
    """,

    "Label distribution": """
        SELECT original_label, COUNT(*)
        FROM cic_flows
        GROUP BY original_label
        ORDER BY COUNT(*) DESC
    """,

    "Protocol distribution": """
        SELECT protocol, COUNT(*)
        FROM cic_flows
        GROUP BY protocol
    """,

    "Negative flow durations": """
        SELECT COUNT(*)
        FROM cic_flows
        WHERE duration < 0
    """,

    "Timestamp samples": """
        SELECT timestamp, duration
        FROM cic_flows
        LIMIT 10
    """,

    "Ground truth records": """
        SELECT COUNT(*) FROM ground_truth
    """,

    "Database integrity": """
        PRAGMA integrity_check
    """
}


def main():
    with sqlite3.connect(DB_PATH) as conn:
        print("=" * 60)
        print("EVALUATION DATABASE VERIFICATION")
        print("=" * 60)

        for name, query in QUERIES.items():
            print(f"\n{name}:")

            for row in conn.execute(query):
                print(row)


if __name__ == "__main__":
    main()
