from .db import get_connection
from .alert_context import get_alert


MAX_LIMIT = 20

APPLICATION_QUERIES = {
    "http": """
        SELECT
            timestamp,
            hostname,
            http_method,
            status,
            protocol,
            content_type,
            length
        FROM http_events
        WHERE flow_id = ?
          AND timestamp < ?
        ORDER BY timestamp DESC, id DESC
        LIMIT ?
    """,

    "dns": """
        SELECT
            timestamp,
            dns_type,
            rcode,
            rrtype,
            answer_count
        FROM dns_events
        WHERE flow_id = ?
          AND timestamp < ?
        ORDER BY timestamp DESC, id DESC
        LIMIT ?
    """,

    "tls": """
        SELECT
            timestamp,
            version,
            sni
        FROM tls_events
        WHERE flow_id = ?
          AND timestamp < ?
        ORDER BY timestamp DESC, id DESC
        LIMIT ?
    """
}

TABLE_MAP = {
    "http": "http_events",
    "dns": "dns_events",
    "tls": "tls_events"
}


def get_application_context(
    alert_id: int,
    limit: int = 5
) -> dict:

    if (
        type(limit) is not int
        or not 1 <= limit <= MAX_LIMIT
    ):
        return {
            "status": "invalid_limit",
            "alert_id": alert_id,
            "data": None
        }

    alert_result = get_alert(alert_id)

    if alert_result["status"] != "success":
        return alert_result

    alert = alert_result["data"]

    flow_id = alert["flow_id"]
    timestamp = alert["timestamp"]

    if flow_id is None:
        return {
            "status": "missing_flow_id",
            "alert_id": alert_id,
            "data": None
        }

    data = {
        "flow_id": flow_id,
        "cutoff_timestamp": timestamp
    }

    with get_connection() as conn:

        for event_type, query in (
            APPLICATION_QUERIES.items()
        ):

            table = TABLE_MAP[event_type]

            count_query = f"""
                SELECT COUNT(*)
                FROM {table}
                WHERE flow_id = ?
                  AND timestamp < ?
            """

            total_events = conn.execute(
                count_query,
                (flow_id, timestamp)
            ).fetchone()[0]

            rows = conn.execute(
                query,
                (flow_id, timestamp, limit)
            ).fetchall()

            events = [
                dict(row) for row in rows
            ]

            data[event_type] = {
                "total_events": total_events,
                "returned_events": len(events),
                "omitted_events": (
                    total_events - len(events)
                ),
                "events": events
            }

    data["has_application_context"] = any(
        data[event_type]["total_events"] > 0
        for event_type in APPLICATION_QUERIES
    )

    return {
        "status": "success",
        "alert_id": alert_id,
        "data": data
    }
