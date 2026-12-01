from .db import get_connection


def get_alert_snapshot(alert_id: int):

    query = """
        SELECT
            start_time,
            pkts_toserver,
            pkts_toclient,
            bytes_toserver,
            bytes_toclient
        FROM alert_flow_snapshots
        WHERE alert_id = ?
    """

    with get_connection() as conn:

        row = conn.execute(
            query,
            (alert_id,)
        ).fetchone()

    if row is None:
        return None

    return dict(row)
