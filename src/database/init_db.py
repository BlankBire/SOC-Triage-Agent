import sqlite3
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parents[2]

DB_DIR = ROOT_DIR / "data" / "database"

SOC_DB = DB_DIR / "soc_triage.db"
EVALUATION_DB = DB_DIR / "evaluation.db"


def init_soc_database():
    with sqlite3.connect(SOC_DB) as conn:
        conn.executescript("""
            CREATE TABLE IF NOT EXISTS alerts (
                alert_id INTEGER PRIMARY KEY,
                flow_id INTEGER,
                timestamp TEXT NOT NULL,
                src_ip TEXT,
                src_port INTEGER,
                dest_ip TEXT,
                dest_port INTEGER,
                protocol TEXT,
                signature_id INTEGER,
                signature TEXT,
                severity INTEGER,
                category TEXT
            );

            CREATE TABLE IF NOT EXISTS suricata_flows (
                id INTEGER PRIMARY KEY,
                flow_id INTEGER,
                timestamp TEXT,
                start_time TEXT,
                end_time TEXT,
                src_ip TEXT,
                src_port INTEGER,
                dest_ip TEXT,
                dest_port INTEGER,
                protocol TEXT,
                pkts_toserver INTEGER,
                pkts_toclient INTEGER,
                bytes_toserver INTEGER,
                bytes_toclient INTEGER,
                state TEXT
            );

            CREATE INDEX IF NOT EXISTS idx_alert_flow
            ON alerts(flow_id);

            CREATE INDEX IF NOT EXISTS idx_alert_severity
            ON alerts(severity);

            CREATE INDEX IF NOT EXISTS idx_flow_id
            ON suricata_flows(flow_id);
        """)

    print(f"SOC database initialized: {SOC_DB}")


def init_evaluation_database():
    with sqlite3.connect(EVALUATION_DB) as conn:
        conn.executescript("""
            CREATE TABLE IF NOT EXISTS cic_flows (
                id INTEGER PRIMARY KEY,
                original_flow_id TEXT,
                source_ip TEXT,
                source_port INTEGER,
                destination_ip TEXT,
                destination_port INTEGER,
                protocol INTEGER,
                timestamp TEXT,
                duration INTEGER,
                original_label TEXT
            );

            CREATE TABLE IF NOT EXISTS ground_truth (
                alert_id INTEGER PRIMARY KEY,
                cic_flow_id INTEGER,
                decision INTEGER CHECK (
                    decision IN (0, 1)
                ),
                reference_label TEXT,
                verification_status TEXT DEFAULT 'pending'
            );
        """)

    print(f"Evaluation database initialized: {EVALUATION_DB}")


def main():
    DB_DIR.mkdir(parents=True, exist_ok=True)

    init_soc_database()
    init_evaluation_database()

    print("\nDatabase initialization completed.")


if __name__ == "__main__":
    main()
