import sqlite3
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parents[2]
DB_PATH = ROOT_DIR / "data/database/soc_triage.db"

QUERIES = {
    "Total alerts": """
        SELECT COUNT(*) FROM alerts
    """,

    "Total flows": """
        SELECT COUNT(*) FROM suricata_flows
    """,

    "Unique alert flow IDs": """
        SELECT COUNT(DISTINCT flow_id) FROM alerts
    """,

    "Unique flow event IDs": """
        SELECT COUNT(DISTINCT flow_id)
        FROM suricata_flows
    """,

    "Severity distribution": """
        SELECT severity, COUNT(*)
        FROM alerts
        GROUP BY severity
        ORDER BY severity
    """,

    "Alerts without flow ID": """
        SELECT COUNT(*)
        FROM alerts
        WHERE flow_id IS NULL
    """,

    "Database integrity": """
        PRAGMA integrity_check
    """
}


def main():
    with sqlite3.connect(DB_PATH) as conn:
        print("=" * 60)
        print("DATABASE VERIFICATION")
        print("=" * 60)

        for name, query in QUERIES.items():
            result = conn.execute(query).fetchall()

            print(f"\n{name}:")
            for row in result:
                print(row)


if __name__ == "__main__":
    main()
