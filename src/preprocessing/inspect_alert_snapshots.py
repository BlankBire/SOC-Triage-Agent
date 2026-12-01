import json
from pathlib import Path
from collections import Counter

ROOT_DIR = Path(__file__).resolve().parents[2]

EVE_PATH = (
    ROOT_DIR / "data/suricata"
    / "thursday/eve.json"
)

EXPECTED_FIELDS = [
    "start",
    "pkts_toserver",
    "pkts_toclient",
    "bytes_toserver",
    "bytes_toclient"
]


def main():
    total_alerts = 0
    alerts_with_snapshot = 0
    complete_snapshots = 0

    field_counts = Counter()
    sample_snapshots = []

    with EVE_PATH.open(encoding="utf-8") as file:

        for line in file:
            event = json.loads(line)

            if event.get("event_type") != "alert":
                continue

            total_alerts += 1

            flow = event.get("flow")

            if not isinstance(flow, dict) or not flow:
                continue

            alerts_with_snapshot += 1

            field_counts.update(flow.keys())

            if all(
                flow.get(field) is not None
                for field in EXPECTED_FIELDS
            ):
                complete_snapshots += 1

            if len(sample_snapshots) < 3:
                sample_snapshots.append({
                    "timestamp": event.get("timestamp"),
                    "flow": {
                        field: flow.get(field)
                        for field in EXPECTED_FIELDS
                    }
                })

    print("=" * 60)
    print("ALERT FLOW SNAPSHOT INSPECTION")
    print("=" * 60)

    print(f"Total alerts: {total_alerts:,}")

    print(
        f"Alerts with snapshot: "
        f"{alerts_with_snapshot:,}"
    )

    if total_alerts:
        print(
            f"Snapshot coverage: "
            f"{alerts_with_snapshot / total_alerts:.2%}"
        )

    print(
        f"Complete snapshots: "
        f"{complete_snapshots:,}"
    )

    print("\nSnapshot field distribution:")

    for field, count in field_counts.most_common():
        print(f"  {field}: {count:,}")

    print("\nSample snapshots:")

    for sample in sample_snapshots:
        print(json.dumps(sample, indent=4))


if __name__ == "__main__":
    main()
