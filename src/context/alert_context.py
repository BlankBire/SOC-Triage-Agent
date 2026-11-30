from .db import get_connection


def get_alert(alert_id: int) -> dict:
    """
    Retrieve basic information about a Suricata alert.
    """

    query = """
        SELECT
            alert_id,
            flow_id,
            timestamp,
            src_ip,
            src_port,
            dest_ip,
            dest_port,
            protocol,
            signature_id,
            signature,
            severity,
            category
        FROM alerts
        WHERE alert_id = ?
    """

    with get_connection() as conn:

        row = conn.execute(
            query,
            (alert_id,)
        ).fetchone()

    if row is None:
        return {
            "status": "not_found",
            "alert_id": alert_id,
            "data": None
        }

    return {
        "status": "success",
        "alert_id": alert_id,
        "data": dict(row)
    }
