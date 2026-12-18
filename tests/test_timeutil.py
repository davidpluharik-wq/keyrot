from __future__ import annotations

import unittest
from datetime import datetime, timedelta, timezone

from keyrot.errors import InputError
from keyrot.timeutil import (
    days_between,
    format_timestamp,
    parse_cert_time,
    parse_timestamp,
    utc_now,
)


class FormatTests(unittest.TestCase):
    def test_format_converts_to_utc(self):
        value = datetime(2026, 12, 18, 2, 30, 5, tzinfo=timezone(timedelta(hours=2)))
        self.assertEqual(format_timestamp(value), "2026-12-18T00:30:05Z")

    def test_format_drops_microseconds(self):
        value = datetime(2026, 1, 2, 3, 4, 5, 999999, tzinfo=timezone.utc)
        self.assertEqual(format_timestamp(value), "2026-01-02T03:04:05Z")


class ParseTimestampTests(unittest.TestCase):
    def test_date_only_is_utc_midnight(self):
        parsed = parse_timestamp("2026-12-18")
        self.assertEqual(parsed, datetime(2026, 12, 18, tzinfo=timezone.utc))

    def test_zulu_and_offset_forms_match(self):
        expected = datetime(2026, 12, 18, 10, 0, tzinfo=timezone.utc)
        for text in (
            "2026-12-18T10:00Z",
            "2026-12-18T10:00:00Z",
            "2026-12-18T12:00:00+02:00",
            "2026-12-18T12:00:00+0200",
            "2026-12-18 10:00:00Z",
            "  2026-12-18T10:00:00Z  ",
            "2026-12-18T05:00:00-05:00",
        ):
            with self.subTest(text=text):
                self.assertEqual(parse_timestamp(text), expected)

    def test_fractional_seconds_are_preserved(self):
        parsed = parse_timestamp("2026-12-18T10:00:00.5Z")
        self.assertEqual(parsed.microsecond, 500000)

    def test_naive_datetime_is_rejected(self):
        with self.assertRaises(InputError) as caught:
            parse_timestamp("2026-12-18 10:00")
        self.assertIn("needs a timezone or a date", str(caught.exception))

    def test_invalid_values_are_rejected(self):
        for text in (
            "",
            "   ",
            "today",
            "2026-13-01",
            "2026-02-30",
            "2026-12-18T25:00Z",
            "2026-12-18T10:00+25:00",
        ):
            with self.subTest(text=text):
                with self.assertRaises(InputError):
                    parse_timestamp(text)


class DaysBetweenTests(unittest.TestCase):
    def test_whole_days_are_floored(self):
        now = datetime(2026, 12, 18, 12, 0, tzinfo=timezone.utc)
        self.assertEqual(days_between(now, now + timedelta(days=3)), 3)
        self.assertEqual(days_between(now, now + timedelta(days=3) - timedelta(seconds=1)), 2)
        self.assertEqual(days_between(now, now - timedelta(seconds=1)), -1)
        self.assertEqual(days_between(now, now), 0)

    def test_different_zones_are_compared_in_utc(self):
        now = datetime(2026, 12, 18, 12, 0, tzinfo=timezone.utc)
        later = datetime(2026, 12, 20, 14, 0, tzinfo=timezone(timedelta(hours=2)))
        self.assertEqual(days_between(now, later), 2)


class CertTimeTests(unittest.TestCase):
    def test_utc_time_two_digit_year(self):
        self.assertEqual(
            parse_cert_time(23, b"261218000000Z"),
            datetime(2026, 12, 18, tzinfo=timezone.utc),
        )
        self.assertEqual(parse_cert_time(23, b"491231235959Z").year, 2049)
        self.assertEqual(parse_cert_time(23, b"500101000000Z").year, 1950)

    def test_utc_time_without_seconds(self):
        self.assertEqual(
            parse_cert_time(23, b"2612180000Z"),
            datetime(2026, 12, 18, 0, 0, tzinfo=timezone.utc),
        )

    def test_generalized_time_variants(self):
        self.assertEqual(
            parse_cert_time(24, b"20261218000000Z"),
            datetime(2026, 12, 18, tzinfo=timezone.utc),
        )
        self.assertEqual(
            parse_cert_time(24, b"202612180000Z"),
            datetime(2026, 12, 18, tzinfo=timezone.utc),
        )
        self.assertEqual(
            parse_cert_time(24, b"20261218000000.75Z"),
            datetime(2026, 12, 18, tzinfo=timezone.utc),
        )

    def test_invalid_time_values_return_none(self):
        cases = [
            (22, b"261218000000Z"),
            (23, b"261218000000"),
            (23, b"261218000000+0000"),
            (23, b"261318000000Z"),
            (23, b"abc"),
            (23, b"\xff\xfe"),
            (24, b"20261301000000Z"),
            (24, b"20261218000000"),
            (24, b"20261218000000.5+00:00"),
            (24, b""),
        ]
        for tag, raw in cases:
            with self.subTest(tag=tag, raw=raw):
                self.assertIsNone(parse_cert_time(tag, raw))


class UtcNowTests(unittest.TestCase):
    def test_utc_now_is_aware(self):
        value = utc_now()
        self.assertIsNotNone(value.tzinfo)
        self.assertEqual(value.utcoffset(), timedelta(0))


if __name__ == "__main__":
    unittest.main()
