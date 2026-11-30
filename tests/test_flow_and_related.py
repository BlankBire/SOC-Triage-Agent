import json
import unittest
from datetime import datetime

from src.context.alert_context import get_alert
from src.context.flow_context import get_flow_context
from src.context.related_alerts import get_related_alerts
from src.context.db import get_connection


ALERT_ID = 707018


class TestFlowContext(unittest.TestCase):

    def test_as_of_alert(self):
        result = get_flow_context(ALERT_ID)

        print("\nAs-of-alert context:")
        print(json.dumps(result, indent=4))

        self.assertEqual(
            result["status"], "success"
        )

        data = result["data"]

        self.assertGreaterEqual(
            data["elapsed_seconds"], 0
        )

        for field in [
            "end_time",
            "pkts_toserver",
            "pkts_toclient",
            "bytes_toserver",
            "bytes_toclient",
            "state"
        ]:
            self.assertNotIn(field, data)

    def test_retrospective(self):
        result = get_flow_context(
            ALERT_ID,
            mode="retrospective"
        )

        print("\nRetrospective context:")
        print(json.dumps(result, indent=4))

        self.assertEqual(
            result["status"], "success"
        )

        self.assertIn(
            "duration_seconds",
            result["data"]
        )

    def test_nonexistent_alert(self):
        result = get_flow_context(-1)

        self.assertEqual(
            result["status"], "not_found"
        )

    def test_invalid_mode(self):
        result = get_flow_context(
            ALERT_ID,
            mode="invalid"
        )

        self.assertEqual(
            result["status"], "invalid_mode"
        )


class TestRelatedAlerts(unittest.TestCase):

    def test_related_alerts(self):
        result = get_related_alerts(ALERT_ID)

        print("\nRelated alerts:")
        print(json.dumps(result, indent=4))

        self.assertEqual(
            result["status"], "success"
        )

        data = result["data"]

        self.assertLessEqual(
            len(data["signature_groups"]), 10
        )

        represented = sum(
            group["alert_count"]
            for group in data["signature_groups"]
        )

        self.assertEqual(
            represented + data["omitted_alerts"],
            data["total_related_alerts"]
        )

    def test_no_future_alerts(self):
        result = get_related_alerts(ALERT_ID)

        self.assertEqual(
            result["status"], "success"
        )

        data = result["data"]

        cutoff = datetime.fromisoformat(
            data["cutoff_timestamp"]
        )

        for group in data["signature_groups"]:

            last_seen = datetime.fromisoformat(
                group["last_seen"]
            )

            self.assertLess(
                last_seen, cutoff
            )

    def test_related_alert_count(self):
        alert = get_alert(ALERT_ID)["data"]

        with get_connection() as conn:
            expected = conn.execute("""
                SELECT COUNT(*)
                FROM alerts
                WHERE flow_id = ?
                  AND timestamp < ?
                  AND alert_id != ?
            """, (
                alert["flow_id"],
                alert["timestamp"],
                ALERT_ID
            )).fetchone()[0]

        result = get_related_alerts(ALERT_ID)

        self.assertEqual(
            result["data"]["total_related_alerts"],
            expected
        )

    def test_nonexistent_alert(self):
        result = get_related_alerts(-1)

        self.assertEqual(
            result["status"], "not_found"
        )

    def test_invalid_limit(self):
        result = get_related_alerts(
            ALERT_ID,
            limit=1000
        )

        self.assertEqual(
            result["status"], "invalid_limit"
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
