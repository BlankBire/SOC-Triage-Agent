from datetime import datetime

from .db import get_connection
from .alert_context import get_alert


VALID_MODES = {
    "as_of_alert",
    "retrospective"
}


def get_flow_context(
    alert_id: int,
    mode: str = "as_of_alert"
) -> dict:

    if mode not in VALID_MODES:
        return {
            "status": "invalid_mode",
            "alert_id": alert_id,
            "data": None
        }

    alert_result = get_alert(alert_id)

    if alert_result["status"] != "success":
        return alert_result

    alert = alert_result["data"]
    flow_id = alert["flow_id"]

    if flow_id is None:
        return {
            "status": "missing_flow_id",
            "alert_id": alert_id,
            "data": None
        }

    query = """
        SELECT
            id,
            flow_id,
            timestamp,
            start_time,
            end_time,
            src_ip,
            src_port,
            dest_ip,
            dest_port,
            protocol,
            pkts_toserver,
            pkts_toclient,
            bytes_toserver,
            bytes_toclient,
            state
        FROM suricata_flows
        WHERE flow_id = ?
    """

    with get_connection() as conn:
        rows = conn.execute(
            query,
            (flow_id,)
        ).fetchall()

    if not rows:
        return {
            "status": "not_found",
            "alert_id": alert_id,
            "data": None
        }

    alert_time = datetime.fromisoformat(
        alert["timestamp"]
    )

    candidates = []

    for row in rows:
        flow = dict(row)

        start = datetime.fromisoformat(
            flow["start_time"]
        )

        end = datetime.fromisoformat(
            flow["end_time"]
        )

        if start <= alert_time <= end:
            candidates.append(flow)

    if len(candidates) != 1:
        return {
            "status": (
                "ambiguous"
                if candidates
                else "no_temporal_match"
            ),
            "alert_id": alert_id,
            "candidate_count": len(candidates),
            "data": None
        }

    flow = candidates[0]

    start = datetime.fromisoformat(
        flow["start_time"]
    )

    end = datetime.fromisoformat(
        flow["end_time"]
    )

    if mode == "retrospective":

        data = flow.copy()

        data["duration_seconds"] = round(
            (end - start).total_seconds(),
            6
        )

    else:

        data = {
            "flow_id": flow_id,
            "start_time": flow["start_time"],
            "src_ip": alert["src_ip"],
            "src_port": alert["src_port"],
            "dest_ip": alert["dest_ip"],
            "dest_port": alert["dest_port"],
            "protocol": alert["protocol"],
            "elapsed_seconds": round(
                (alert_time - start).total_seconds(),
                6
            )
        }

    return {
        "status": "success",
        "alert_id": alert_id,
        "mode": mode,
        "data": data
    }
