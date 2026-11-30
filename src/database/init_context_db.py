import sqlite3
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parents[2]

DB_PATH = ROOT_DIR / "data/database/soc_triage.db"


def main():
    if not DB_PATH.is_file():
        raise FileNotFoundError(DB_PATH)

    with sqlite3.connect(DB_PATH) as conn:
        conn.executescript("""
            CREATE TABLE IF NOT EXISTS http_events (
                id INTEGER PRIMARY KEY,
                flow_id INTEGER,
                timestamp TEXT NOT NULL,
                hostname TEXT,
                http_method TEXT,
                status INTEGER,
                protocol TEXT,
                content_type TEXT,
                length INTEGER
            );

            CREATE TABLE IF NOT EXISTS dns_events (
                id INTEGER PRIMARY KEY,
                flow_id INTEGER,
                timestamp TEXT NOT NULL,
                dns_type TEXT,
                rcode TEXT,
                rrtype TEXT,
                answer_count INTEGER
            );

            CREATE TABLE IF NOT EXISTS tls_events (
                id INTEGER PRIMARY KEY,
                flow_id INTEGER,
                timestamp TEXT NOT NULL,
                version TEXT,
                sni TEXT
            );

            CREATE INDEX IF NOT EXISTS idx_http_flow
            ON http_events(flow_id);

            CREATE INDEX IF NOT EXISTS idx_dns_flow
            ON dns_events(flow_id);

            CREATE INDEX IF NOT EXISTS idx_tls_flow
            ON tls_events(flow_id);
        """)

        print("Tables in SOC database:")

        for row in conn.execute("""
            SELECT name
            FROM sqlite_master
            WHERE type = 'table'
            ORDER BY name
        """):
            print(f"  {row[0]}")

    print("\nContext database initialized.")


if __name__ == "__main__":
    main()
