from .db import get_connection
from .alert_context import get_alert


MAX_LIMIT = 20


def get_related_alerts(
    alert_id: int,
    limit: int = 10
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

    base_filter = """
        WHERE flow_id = ?
          AND timestamp < ?
          AND alert_id != ?
    """

    params = (
        flow_id,
        timestamp,
        alert_id
    )

    summary_query = """
        SELECT
            COUNT(*) AS total_alerts,
            COUNT(DISTINCT signature_id)
                AS unique_signatures
        FROM alerts
    """ + base_filter

    group_query = """
        SELECT
            signature_id,
            signature,
            category,
            severity,
            COUNT(*) AS alert_count,
            MIN(timestamp) AS first_seen,
            MAX(timestamp) AS last_seen
        FROM alerts
    """ + base_filter + """
        GROUP BY
            signature_id,
            signature,
            category,
            severity
        ORDER BY
            alert_count DESC,
            signature_id ASC,
            signature ASC,
            category ASC,
            severity ASC
        LIMIT ?
    """

    with get_connection() as conn:

        summary = conn.execute(
            summary_query,
            params
        ).fetchone()

        rows = conn.execute(
            group_query,
            (*params, limit)
        ).fetchall()

    groups = [dict(row) for row in rows]

    returned_alerts = sum(
        row["alert_count"]
        for row in groups
    )

    return {
        "status": "success",
        "alert_id": alert_id,
        "data": {
            "flow_id": flow_id,
            "cutoff_timestamp": timestamp,
            "total_related_alerts":
                summary["total_alerts"],
            "unique_signatures":
                summary["unique_signatures"],
            "returned_groups": len(groups),
            "omitted_alerts": (
                summary["total_alerts"]
                - returned_alerts
            ),
            "signature_groups": groups
        }
    }
