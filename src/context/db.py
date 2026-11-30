import sqlite3

from pathlib import Path
from contextlib import contextmanager

ROOT_DIR = Path(__file__).resolve().parents[2]

DB_PATH = ROOT_DIR / "data/database/soc_triage.db"


@contextmanager
def get_connection():
    if not DB_PATH.is_file():
        raise FileNotFoundError(DB_PATH)

    database_uri = DB_PATH.resolve().as_uri() + "?mode=ro"

    conn = sqlite3.connect(
        database_uri,
        uri=True,
        timeout=10
    )

    conn.row_factory = sqlite3.Row

    try:
        conn.execute("PRAGMA query_only = ON")

        yield conn

    finally:
        conn.close()
