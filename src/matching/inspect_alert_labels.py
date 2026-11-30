import sqlite3
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parents[2]

DB_DIR = ROOT_DIR / "data/database"

SOC_DB = DB_DIR / "soc_triage.db"
EVAL_DB = DB_DIR / "evaluation.db"


QUERIES = {
    "Flow-level reference labels": """
        SELECT reference_label, COUNT(*)
        FROM eval.flow_matches
        GROUP BY reference_label
        ORDER BY COUNT(*) DESC
    """,

    "Alert-level reference labels": """
        SELECT
            m.reference_label,
            COUNT(*) AS alert_count,
            COUNT(DISTINCT a.flow_id) AS flow_count
        FROM alerts a
        JOIN eval.flow_matches m
            ON a.flow_id = m.flow_id
        WHERE m.reference_label IS NOT NULL
        GROUP BY m.reference_label
        ORDER BY alert_count DESC
    """,

    "Severity by reference label": """
        SELECT
            m.reference_label,
            a.severity,
            COUNT(*) AS alert_count
        FROM alerts a
        JOIN eval.flow_matches m
            ON a.flow_id = m.flow_id
        WHERE m.reference_label IS NOT NULL
        GROUP BY m.reference_label, a.severity
        ORDER BY m.reference_label, a.severity
    """,

    "Distinct signatures by reference label": """
        SELECT
            m.reference_label,
            COUNT(DISTINCT a.signature_id)
        FROM alerts a
        JOIN eval.flow_matches m
            ON a.flow_id = m.flow_id
        WHERE m.reference_label IS NOT NULL
        GROUP BY m.reference_label
    """,

    "Alert counts by matching status": """
        SELECT
            m.match_status,
            COUNT(*) AS alert_count
        FROM alerts a
        JOIN eval.flow_matches m
            ON a.flow_id = m.flow_id
        GROUP BY m.match_status
        ORDER BY alert_count DESC
    """,

    "Alerts without matching records": """
        SELECT COUNT(*)
        FROM alerts a
        LEFT JOIN eval.flow_matches m
            ON a.flow_id = m.flow_id
        WHERE m.flow_id IS NULL
    """,

    "Ground truth records": """
        SELECT COUNT(*)
        FROM eval.ground_truth
    """
}


def main():
    with sqlite3.connect(SOC_DB) as conn:

        conn.execute(
            "ATTACH DATABASE ? AS eval",
            (str(EVAL_DB),)
        )

        conn.execute("PRAGMA query_only = ON")

        print("=" * 60)
        print("ALERT LABEL DISTRIBUTION")
        print("=" * 60)

        for name, query in QUERIES.items():
            print(f"\n{name}:")

            for row in conn.execute(query):
                print(row)


if __name__ == "__main__":
    main()
