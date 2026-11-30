import json
import unittest

from src.context.alert_context import get_alert
from src.context.db import get_connection


class TestAlertContext(unittest.TestCase):

    def test_existing_alert(self):
        result = get_alert(707018)

        print("\nExisting alert:")
        print(json.dumps(
            result,
            indent=4,
            ensure_ascii=False
        ))

        self.assertEqual(
            result["status"], "success"
        )

        self.assertEqual(
            result["data"]["alert_id"], 707018
        )

    def test_nonexistent_alert(self):
        result = get_alert(-1)

        print("\nNonexistent alert:")
        print(json.dumps(result, indent=4))

        self.assertEqual(
            result["status"], "not_found"
        )

        self.assertIsNone(result["data"])

    def test_read_only_connection(self):
        with get_connection() as conn:

            mode = conn.execute(
                "PRAGMA query_only"
            ).fetchone()[0]

            self.assertEqual(mode, 1)

            print("\nRead-only mode:", mode)


if __name__ == "__main__":
    unittest.main(verbosity=2)
