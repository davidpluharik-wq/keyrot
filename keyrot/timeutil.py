"""UTC timestamp parsing and formatting without Python 3.10+ shortcuts."""

from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone
from typing import Optional

from keyrot.errors import InputError

_DATE_ONLY = re.compile(r"^(\d{4})-(\d{2})-(\d{2})$")
_DATETIME = re.compile(
    r"^(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2})(?::(\d{2})(?:\.(\d{1,6}))?)?"
    r"(Z|[+-]\d{2}:?\d{2})?$"
)


def format_timestamp(value: datetime) -> str:
    """Format an aware datetime as ``YYYY-MM-DDTHH:MM:SSZ`` in UTC."""

    utc = value.astimezone(timezone.utc)
    return utc.strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_timestamp(text: str) -> datetime:
    """Parse an ISO 8601 date or datetime; a time without a zone is rejected."""

    raw = text.strip()
    if not raw:
        raise InputError("invalid timestamp: empty")
    match = _DATE_ONLY.match(raw)
    if match:
        try:
            return datetime(
                int(match.group(1)),
                int(match.group(2)),
                int(match.group(3)),
                tzinfo=timezone.utc,
            )
        except ValueError:
            raise InputError("invalid timestamp: {}".format(text)) from None
    match = _DATETIME.match(raw)
    if not match:
        raise InputError("invalid timestamp: {}".format(text))
    zone = match.group(8)
    if zone is None:
        raise InputError("timestamp needs a timezone or a date: {}".format(text))
    if zone == "Z":
        offset = timedelta(0)
    else:
        sign = 1 if zone[0] == "+" else -1
        digits = zone[1:].replace(":", "")
        offset = sign * timedelta(hours=int(digits[:2]), minutes=int(digits[2:]))
    micro = 0
    if match.group(7):
        micro = int(match.group(7).ljust(6, "0"))
    try:
        value = datetime(
            int(match.group(1)),
            int(match.group(2)),
            int(match.group(3)),
            int(match.group(4)),
            int(match.group(5)),
            int(match.group(6) or 0),
            micro,
            tzinfo=timezone(offset),
        )
    except ValueError:
        raise InputError("invalid timestamp: {}".format(text)) from None
    return value.astimezone(timezone.utc)


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def days_between(now: datetime, moment: datetime) -> int:
    """Whole days from ``now`` until ``moment``, floored toward negative infinity."""

    delta = moment.astimezone(timezone.utc) - now.astimezone(timezone.utc)
    return delta // timedelta(days=1)


def parse_cert_time(tag_number: int, raw: bytes) -> Optional[datetime]:
    """Parse an ASN.1 UTCTime (23) or GeneralizedTime (24) value into UTC."""

    try:
        text = raw.decode("ascii")
    except UnicodeDecodeError:
        return None
    if tag_number == 23:
        match = re.match(r"^(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})?Z$", text)
        if not match:
            return None
        year = int(match.group(1))
        year += 1900 if year >= 50 else 2000
        month, day, hour, minute = (int(match.group(i)) for i in range(2, 6))
        second = int(match.group(6) or 0)
    elif tag_number == 24:
        match = re.match(r"^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})?(?:\.(\d+))?Z$", text)
        if not match:
            return None
        year, month, day, hour, minute = (int(match.group(i)) for i in range(1, 6))
        second = int(match.group(6) or 0)
    else:
        return None
    try:
        return datetime(year, month, day, hour, minute, second, tzinfo=timezone.utc)
    except ValueError:
        return None
