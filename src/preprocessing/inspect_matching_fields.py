import sqlite3
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parents[2]
DB_DIR = ROOT_DIR / "data/database"


def inspect(db_name, queries):
    path = DB_DIR / db_name

    with sqlite3.connect(path) as conn:
        print("\n" + "=" * 60)
        print(db_name.upper())
        print("=" * 60)

        for name, query in queries.items():
            print(f"\n{name}:")

            for row in conn.execute(query):
                print(row)


def main():
    inspect("soc_triage.db", {
        "Flow protocol distribution": """
            SELECT protocol, COUNT(*)
            FROM suricata_flows
            GROUP BY protocol
            ORDER BY COUNT(*) DESC
        """,

        "TCP/UDP flows with missing tuple fields": """
            SELECT COUNT(*)
            FROM suricata_flows
            WHERE protocol IN ('TCP', 'UDP')
              AND (
                  src_ip IS NULL
                  OR dest_ip IS NULL
                  OR src_port IS NULL
                  OR dest_port IS NULL
              )
        """,

        "Flows with negative time interval": """
            SELECT COUNT(*)
            FROM suricata_flows
            WHERE end_time < start_time
        """,

        "Repeated flow ID groups": """
            SELECT COUNT(*)
            FROM (
                SELECT flow_id
                FROM suricata_flows
                WHERE flow_id IS NOT NULL
                GROUP BY flow_id
                HAVING COUNT(*) > 1
            )
        """
    })

    inspect("evaluation.db", {
        "Normalized quality distribution": """
            SELECT quality_status, COUNT(*)
            FROM cic_flows_normalized
            GROUP BY quality_status
        """,

        "Eligible TCP/UDP flows": """
            SELECT COUNT(*)
            FROM cic_flows c
            JOIN cic_flows_normalized n
                ON c.id = n.cic_flow_id
            WHERE c.protocol IN (6, 17)
              AND n.quality_status = 'valid'
        """,

        "Timestamp precision distribution": """
            SELECT time_precision, COUNT(*)
            FROM cic_flows_normalized
            GROUP BY time_precision
        """
    })


if __name__ == "__main__":
    main()
