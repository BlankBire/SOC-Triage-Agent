import json
from pathlib import Path
from collections import Counter

ROOT_DIR = Path(__file__).resolve().parents[2]

EVE_PATH = (
    ROOT_DIR / "data" / "suricata"
    / "thursday" / "eve.json"
)


def main():
    event_counts = Counter()
    severity_counts = Counter()

    total_events = 0
    invalid_events = 0
    alerts_with_flow_id = 0

    first_alert_keys = None
    first_flow_keys = None

    print(f"Inspecting: {EVE_PATH}")

    with EVE_PATH.open(
        encoding="utf-8"
    ) as file:

        for line in file:
            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                invalid_events += 1
                continue

            total_events += 1

            event_type = event.get(
                "event_type", "unknown"
            )

            event_counts[event_type] += 1

            if event_type == "alert":
                alert = event.get("alert", {})

                severity = alert.get(
                    "severity", "unknown"
                )

                severity_counts[severity] += 1

                if event.get("flow_id") is not None:
                    alerts_with_flow_id += 1

                if first_alert_keys is None:
                    first_alert_keys = list(event.keys())

            elif event_type == "flow":
                if first_flow_keys is None:
                    first_flow_keys = list(event.keys())

    print("\n" + "=" * 60)
    print("EVE JSON INSPECTION")
    print("=" * 60)

    print(f"Total valid events: {total_events:,}")
    print(f"Invalid events: {invalid_events:,}")

    print("\n1. Event type distribution:")
    for name, count in event_counts.most_common():
        print(f"  {name}: {count:,}")

    print("\n2. Alert severity distribution:")
    for severity, count in severity_counts.most_common():
        print(f"  Severity {severity}: {count:,}")

    print("\n3. Alert flow ID coverage:")

    total_alerts = event_counts["alert"]

    print(f"  Total alerts: {total_alerts:,}")
    print(f"  Alerts with flow_id: {alerts_with_flow_id:,}")

    if total_alerts:
        coverage = alerts_with_flow_id / total_alerts
        print(f"  Coverage: {coverage:.2%}")

    print("\n4. Alert fields:")
    print(first_alert_keys)

    print("\n5. Flow fields:")
    print(first_flow_keys)


if __name__ == "__main__":
    main()
