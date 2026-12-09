import unittest
from datetime import datetime, timezone

from aegis_soar.freshness import (
    InvalidEventTime,
    StaleAlert,
    validate_event_time,
)


class EventFreshnessTests(unittest.TestCase):
    def setUp(self):
        self.now = datetime(2026, 12, 2, 12, 0, 0, tzinfo=timezone.utc)

    def validate(self, value):
        return validate_event_time(
            value,
            max_age_seconds=300,
            max_future_skew_seconds=300,
            now=self.now,
        )

    def test_recent_event_is_accepted(self):
        result = self.validate("2026-12-02T11:58:00Z")
        self.assertEqual(result, datetime(
            2026, 12, 2, 11, 58, 0, tzinfo=timezone.utc
        ))

    def test_stale_event_is_rejected(self):
        with self.assertRaises(StaleAlert):
            self.validate("2026-12-02T11:54:59Z")

    def test_missing_event_time_is_rejected(self):
        with self.assertRaises(InvalidEventTime):
            self.validate("")

    def test_invalid_event_time_is_rejected(self):
        with self.assertRaises(InvalidEventTime):
            self.validate("not-a-timestamp")

    def test_timezone_naive_event_is_rejected(self):
        with self.assertRaises(InvalidEventTime):
            self.validate("2026-12-02T11:59:00")

    def test_excessively_future_dated_event_is_rejected(self):
        with self.assertRaises(StaleAlert):
            self.validate("2026-12-02T12:05:01Z")


if __name__ == "__main__":
    unittest.main()
