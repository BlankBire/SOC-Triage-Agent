import csv
import json
import time

from pathlib import Path
from collections import Counter, defaultdict
from datetime import datetime
from statistics import mean, median

from src.context.alert_context import get_alert
from src.context.flow_context import get_flow_context
from src.context.related_alerts import get_related_alerts
from src.context.application_context import (
    get_application_context
)


ROOT_DIR = Path(__file__).resolve().parents[2]

DATA_DIR = ROOT_DIR / "data/ground_truth"

INPUT_PATH = DATA_DIR / "pilot_annotation.csv"
OUTPUT_PATH = DATA_DIR / "pilot_context_v1.json"


TOOLS = {
    "alert": get_alert,
    "flow": get_flow_context,
    "related_alerts": get_related_alerts,
    "application": get_application_context
}


def validate_temporal_context(context):

    alert = context["alert"]["data"]

    if alert is None:
        return ["Missing input alert"]

    cutoff = datetime.fromisoformat(
        alert["timestamp"]
    )

    violations = []

    flow = context["flow"].get("data")

    if flow is not None:

        start = datetime.fromisoformat(
            flow["start_time"]
        )

        if start > cutoff:
            violations.append(
                "Flow starts after alert"
            )

        forbidden_fields = {
            "end_time",
            "pkts_toserver",
            "pkts_toclient",
            "bytes_toserver",
            "bytes_toclient",
            "state"
        }

        if forbidden_fields.intersection(flow):
            violations.append(
                "Retrospective flow fields exposed"
            )

        snapshot = flow.get("snapshot")

        if snapshot is not None:

            if flow.get("context_source") != "alert_snapshot":
                violations.append(
                    "Invalid snapshot provenance"
                )

            for field in (
                "pkts_toserver",
                "pkts_toclient",
                "bytes_toserver",
                "bytes_toclient"
            ):

                value = snapshot.get(field)

                if type(value) is not int or value < 0:
                    violations.append(
                        f"Invalid snapshot counter: {field}"
                    )

    related = context["related_alerts"].get("data")

    if related is not None:

        for group in related["signature_groups"]:

            last_seen = datetime.fromisoformat(
                group["last_seen"]
            )

            if last_seen >= cutoff:
                violations.append(
                    "Future related alert"
                )

    application = context["application"].get("data")

    if application is not None:

        for event_type in ("http", "dns", "tls"):

            for event in application[event_type]["events"]:

                event_time = datetime.fromisoformat(
                    event["timestamp"]
                )

                if event_time >= cutoff:
                    violations.append(
                        f"Future {event_type} event"
                    )

    return violations


def main():

    with INPUT_PATH.open(
        encoding="utf-8-sig",
        newline=""
    ) as file:

        pilot = list(csv.DictReader(file))

    status_counts = defaultdict(Counter)
    latencies = defaultdict(list)

    availability = Counter()
    total_context_events = Counter()

    context_sizes = []
    temporal_violations = []

    results = []

    print("=" * 60)
    print("CONTEXT RETRIEVAL INTEGRATION TEST")
    print("=" * 60)

    print(f"Pilot alerts: {len(pilot)}\n")

    for position, row in enumerate(pilot, 1):

        alert_id = int(row["alert_id"])

        context = {}

        for tool_name, tool in TOOLS.items():

            start = time.perf_counter()

            result = tool(alert_id)

            elapsed_ms = (
                time.perf_counter() - start
            ) * 1000

            latencies[tool_name].append(elapsed_ms)

            status_counts[tool_name][
                result["status"]
            ] += 1

            context[tool_name] = result

        # Related alert availability
        related = context["related_alerts"].get("data")

        related_count = 0

        if related is not None:

            related_count = related[
                "total_related_alerts"
            ]

            if related_count > 0:
                availability["related_alerts"] += 1

            total_context_events[
                "related_alerts"
            ] += related_count

        # Application context availability
        app = context["application"].get("data")

        app_counts = {
            "http": 0,
            "dns": 0,
            "tls": 0
        }

        if app is not None:

            if app["has_application_context"]:
                availability["application"] += 1

            for event_type in app_counts:

                count = app[event_type]["total_events"]

                app_counts[event_type] = count

                if count > 0:
                    availability[event_type] += 1

                total_context_events[
                    event_type
                ] += count

        # Temporal validation
        violations = validate_temporal_context(context)

        for violation in violations:

            temporal_violations.append({
                "alert_id": alert_id,
                "violation": violation
            })

        # JSON serialization and context size
        serialized = json.dumps(
            context,
            ensure_ascii=False,
            separators=(",", ":"),
            allow_nan=False
        )

        size_bytes = len(
            serialized.encode("utf-8")
        )

        context_sizes.append(size_bytes)

        results.append({
            "alert_id": alert_id,
            "context": context,
            "temporal_violations": violations
        })

        print(
            f"[{position:02d}/{len(pilot)}] "
            f"Alert {alert_id} "
            f"| Flow: {context['flow']['status']} "
            f"| Related: {related_count:,} "
            f"| HTTP: {app_counts['http']:,} "
            f"| DNS: {app_counts['dns']:,} "
            f"| TLS: {app_counts['tls']:,} "
            f"| Size: {size_bytes:,} bytes"
        )

    print("\n" + "=" * 60)
    print("INTEGRATION TEST SUMMARY")
    print("=" * 60)

    print("\n1. Tool status distribution:")

    for tool_name, counts in status_counts.items():

        print(f"\n  {tool_name}:")

        for status, count in counts.items():
            print(f"    {status}: {count}")

    print("\n2. Context availability:")

    for name in (
        "related_alerts",
        "application",
        "http",
        "dns",
        "tls"
    ):

        count = availability[name]

        print(
            f"  {name}: {count}/{len(pilot)} "
            f"({count / len(pilot):.2%})"
        )

    print("\n3. Total available context events:")

    for name in (
        "related_alerts",
        "http",
        "dns",
        "tls"
    ):
        print(
            f"  {name}: "
            f"{total_context_events[name]:,}"
        )

    print("\n4. Tool latency:")

    for name, values in latencies.items():

        print(
            f"  {name}: "
            f"mean={mean(values):.3f} ms, "
            f"median={median(values):.3f} ms, "
            f"max={max(values):.3f} ms"
        )

    print("\n5. Context size:")

    print(f"  Minimum: {min(context_sizes):,} bytes")
    print(f"  Maximum: {max(context_sizes):,} bytes")
    print(f"  Average: {mean(context_sizes):,.2f} bytes")

    print("\n6. Temporal violations:")

    print(f"  Total: {len(temporal_violations)}")

    for violation in temporal_violations:
        print(violation)

    if OUTPUT_PATH.exists():
        raise FileExistsError(OUTPUT_PATH)

    with OUTPUT_PATH.open(
        "w",
        encoding="utf-8"
    ) as file:

        json.dump(
            results,
            file,
            indent=4,
            ensure_ascii=False,
            allow_nan=False
        )

    print("\n7. JSON serialization: SUCCESS")
    print(f"Output: {OUTPUT_PATH}")


if __name__ == "__main__":
    main()
