import json
import unittest

from datetime import datetime

from src.context.db import get_connection
from src.context.alert_context import get_alert

from src.context.application_context import (
    get_application_context
)


ALERT_ID = 707018

EVENT_TABLES = {
    "http": "http_events",
    "dns": "dns_events",
    "tls": "tls_events"
}


class TestApplicationContext(unittest.TestCase):

    def test_existing_alert(self):

        result = get_application_context(ALERT_ID)

        print("\nApplication context:")
        print(json.dumps(
            result,
            indent=4,
            ensure_ascii=False
        ))

        self.assertEqual(
            result["status"], "success"
        )

        for event_type in EVENT_TABLES:

            self.assertIn(
                event_type,
                result["data"]
            )

    def test_event_limits(self):

        result = get_application_context(
            ALERT_ID,
            limit=3
        )

        self.assertEqual(
            result["status"], "success"
        )

        for event_type in EVENT_TABLES:

            context = result["data"][event_type]

            self.assertLessEqual(
                len(context["events"]),
                3
            )

    def test_no_future_events(self):

        result = get_application_context(ALERT_ID)

        self.assertEqual(
            result["status"], "success"
        )

        data = result["data"]

        cutoff = datetime.fromisoformat(
            data["cutoff_timestamp"]
        )

        for event_type in EVENT_TABLES:

            for event in data[event_type]["events"]:

                event_time = datetime.fromisoformat(
                    event["timestamp"]
                )

                self.assertLess(
                    event_time,
                    cutoff
                )

    def test_event_counts(self):

        alert = get_alert(ALERT_ID)["data"]

        result = get_application_context(ALERT_ID)

        with get_connection() as conn:

            for event_type, table in (
                EVENT_TABLES.items()
            ):

                expected = conn.execute(
                    f"""
                    SELECT COUNT(*)
                    FROM {table}
                    WHERE flow_id = ?
                      AND timestamp < ?
                    """,
                    (
                        alert["flow_id"],
                        alert["timestamp"]
                    )
                ).fetchone()[0]

                context = result["data"][event_type]

                self.assertEqual(
                    context["total_events"],
                    expected
                )

                self.assertEqual(
                    context["returned_events"]
                    + context["omitted_events"],
                    expected
                )

    def test_nonexistent_alert(self):

        result = get_application_context(-1)

        self.assertEqual(
            result["status"], "not_found"
        )

    def test_invalid_limit(self):

        for limit in [0, -1, 100, None]:

            result = get_application_context(
                ALERT_ID,
                limit=limit
            )

            self.assertEqual(
                result["status"],
                "invalid_limit"
            )


if __name__ == "__main__":
    unittest.main(verbosity=2)
