import json
import unittest

from datetime import datetime

from src.context.alert_context import get_alert
from src.context.alert_snapshot import get_alert_snapshot
from src.context.flow_context import get_flow_context
from src.context.db import get_connection


ALERT_ID = 707018


class TestAlertSnapshot(unittest.TestCase):

    def test_snapshot_exists(self):

        snapshot = get_alert_snapshot(ALERT_ID)

        self.assertIsNotNone(snapshot)

        print("\nAlert snapshot:")
        print(json.dumps(snapshot, indent=4))

    def test_nonexistent_snapshot(self):

        self.assertIsNone(
            get_alert_snapshot(-1)
        )

    def test_snapshot_counters(self):

        snapshot = get_alert_snapshot(ALERT_ID)

        fields = [
            "pkts_toserver",
            "pkts_toclient",
            "bytes_toserver",
            "bytes_toclient"
        ]

        for field in fields:

            self.assertIsInstance(
                snapshot[field], int
            )

            self.assertGreaterEqual(
                snapshot[field], 0
            )

    def test_snapshot_timestamp(self):

        alert = get_alert(ALERT_ID)["data"]
        snapshot = get_alert_snapshot(ALERT_ID)

        alert_time = datetime.fromisoformat(
            alert["timestamp"]
        )

        start_time = datetime.fromisoformat(
            snapshot["start_time"]
        )

        self.assertLessEqual(
            start_time,
            alert_time
        )

    def test_snapshot_integration(self):

        result = get_flow_context(ALERT_ID)

        print("\nEnhanced flow context:")
        print(json.dumps(result, indent=4))

        self.assertEqual(
            result["status"], "success"
        )

        data = result["data"]

        self.assertEqual(
            data["context_source"],
            "alert_snapshot"
        )

        snapshot = get_alert_snapshot(ALERT_ID)

        for field in (
            "pkts_toserver",
            "pkts_toclient",
            "bytes_toserver",
            "bytes_toclient"
        ):

            self.assertEqual(
                data["snapshot"][field],
                snapshot[field]
            )

        self.assertNotIn("end_time", data)
        self.assertNotIn("state", data)

    def test_snapshot_coverage(self):

        with get_connection() as conn:

            total_alerts = conn.execute("""
                SELECT COUNT(*)
                FROM alerts
            """).fetchone()[0]

            total_snapshots = conn.execute("""
                SELECT COUNT(*)
                FROM alert_flow_snapshots
            """).fetchone()[0]

            orphan_snapshots = conn.execute("""
                SELECT COUNT(*)
                FROM alert_flow_snapshots s
                LEFT JOIN alerts a
                    ON s.alert_id = a.alert_id
                WHERE a.alert_id IS NULL
            """).fetchone()[0]

        self.assertEqual(orphan_snapshots, 0)

        self.assertLessEqual(
            total_snapshots,
            total_alerts
        )

        self.assertGreater(
            total_snapshots / total_alerts,
            0.99
        )

        print(
            f"\nSnapshot coverage: "
            f"{total_snapshots / total_alerts:.5%}"
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
