import json
from pathlib import Path
from collections import Counter

ROOT_DIR = Path(__file__).resolve().parents[2]

EVE_PATH = (
    ROOT_DIR / "data" / "suricata"
    / "thursday" / "eve.json"
)


def main():
    severity_counts = Counter()
    category_counts = Counter()
    signature_ids = set()
    unique_alert_flows = set()
    unique_flow_events = set()

    total_alerts = 0
    missing_flow_id = 0

    with EVE_PATH.open(encoding="utf-8") as file:
        for line in file:
            event = json.loads(line)
            event_type = event.get("event_type")
            flow_id = event.get("flow_id")

            if event_type == "flow":
                if flow_id is not None:
                    unique_flow_events.add(flow_id)

            if event_type != "alert":
                continue

            total_alerts += 1
            alert = event.get("alert", {})

            severity_counts[
                alert.get("severity", "unknown")
            ] += 1

            category_counts[
                alert.get("category", "unknown")
            ] += 1

            signature_id = alert.get("signature_id")

            if signature_id is not None:
                signature_ids.add(signature_id)

            if flow_id is None:
                missing_flow_id += 1
            else:
                unique_alert_flows.add(flow_id)

    matched_flows = (
        unique_alert_flows & unique_flow_events
    )

    print("\n" + "=" * 60)
    print("ALERT DISTRIBUTION INSPECTION")
    print("=" * 60)

    print(f"Total alerts: {total_alerts:,}")
    print(f"Unique signatures: {len(signature_ids):,}")
    print(f"Unique alert flows: {len(unique_alert_flows):,}")
    print(f"Unique flow events: {len(unique_flow_events):,}")
    print(f"Alerts without flow ID: {missing_flow_id:,}")
    print(f"Matched flow IDs: {len(matched_flows):,}")

    if unique_alert_flows:
        coverage = (
            len(matched_flows)
            / len(unique_alert_flows)
        )
        print(f"Flow matching coverage: {coverage:.2%}")

    print("\nSeverity distribution:")
    for severity, count in severity_counts.most_common():
        print(f"  {severity}: {count:,}")

    print("\nCategory distribution:")
    for category, count in category_counts.most_common():
        print(f"  {category}: {count:,}")


if __name__ == "__main__":
    main()
