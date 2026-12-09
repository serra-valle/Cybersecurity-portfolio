from __future__ import annotations

from datetime import datetime, timezone


class InvalidEventTime(ValueError):
    """Raised when an alert has no valid timezone-aware event timestamp."""


class StaleAlert(ValueError):
    """Raised when an alert is outside the permitted event-age window."""


def validate_event_time(
    event_time: str,
    *,
    max_age_seconds: int,
    max_future_skew_seconds: int,
    now: datetime | None = None,
) -> datetime:
    if not isinstance(event_time, str) or not event_time.strip():
        raise InvalidEventTime("Original event timestamp is missing")

    try:
        parsed = datetime.fromisoformat(
            event_time.strip().replace("Z", "+00:00")
        )
    except (ValueError, OverflowError) as exc:
        raise InvalidEventTime("Original event timestamp is invalid") from exc

    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise InvalidEventTime("Original event timestamp must include a timezone")

    parsed = parsed.astimezone(timezone.utc)
    current = now or datetime.now(timezone.utc)

    if current.tzinfo is None or current.utcoffset() is None:
        raise ValueError("Validation clock must be timezone-aware")

    current = current.astimezone(timezone.utc)
    age_seconds = (current - parsed).total_seconds()

    if age_seconds > max_age_seconds:
        raise StaleAlert("Alert exceeds the configured maximum event age")

    if age_seconds < -max_future_skew_seconds:
        raise StaleAlert("Alert event timestamp is too far in the future")

    return parsed
