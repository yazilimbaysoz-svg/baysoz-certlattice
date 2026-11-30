"""Baysöz Labs <baysozlabs@proton.me> — bounded five-field cron evaluation."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

_MONTHS = {
    "JAN": 1, "FEB": 2, "MAR": 3, "APR": 4, "MAY": 5, "JUN": 6,
    "JUL": 7, "AUG": 8, "SEP": 9, "OCT": 10, "NOV": 11, "DEC": 12,
}
_DAYS = {
    "SUN": 0, "MON": 1, "TUE": 2, "WED": 3, "THU": 4, "FRI": 5, "SAT": 6,
}
_RANGES = (
    (0, 59),
    (0, 23),
    (1, 31),
    (1, 12),
    (0, 7),
)
_MAX_SCAN_DAYS = 3660


@dataclass(frozen=True)
class CronExpression:
    """Parsed cron expression with explicit wildcard tracking."""

    fields: tuple[
        frozenset[int], frozenset[int], frozenset[int], frozenset[int], frozenset[int]
    ]
    wildcard: tuple[bool, bool, bool, bool, bool]

    def matches(self, moment: datetime) -> bool:
        """Return True when a wall-clock moment matches this expression."""
        minute, hour, day_of_month, month, day_of_week = self._values(moment)
        if minute not in self.fields[0] or hour not in self.fields[1]:
            return False
        if month not in self.fields[3]:
            return False
        dom_ok = day_of_month in self.fields[2]
        dow_ok = day_of_week in self.fields[4]
        dom_any, dow_any = self.wildcard[2], self.wildcard[4]
        if dom_any and dow_any:
            return True
        if dom_any:
            return dow_ok
        if dow_any:
            return dom_ok
        return dom_ok or dow_ok

    @staticmethod
    def _values(moment: datetime) -> tuple[int, int, int, int, int]:
        return (
            moment.minute,
            moment.hour,
            moment.day,
            moment.month,
            (moment.weekday() + 1) % 7,
        )


def parse_cron(expression: object) -> CronExpression | None:
    """Parse a five-field cron expression without executing shell commands."""
    if not isinstance(expression, str):
        return None
    parts = expression.strip().split()
    if len(parts) != 5:
        return None
    fields: list[frozenset[int]] = []
    wildcard: list[bool] = []
    for index, part in enumerate(parts):
        low, high = _RANGES[index]
        names = _MONTHS if index == 3 else _DAYS if index == 4 else {}
        parsed = _parse_field(part, low, high, names)
        if parsed is None:
            return None
        values, is_wildcard = parsed
        fields.append(frozenset(values))
        wildcard.append(is_wildcard)
    if 7 in fields[4]:
        fields[4] = frozenset({0 if value == 7 else value for value in fields[4]})
    return CronExpression(tuple(fields), tuple(wildcard))  # type: ignore[arg-type]


def _parse_field(
    part: str,
    low: int,
    high: int,
    names: dict[str, int],
) -> tuple[set[int], bool] | None:
    normalized = part.upper()
    is_wildcard = normalized == "*" or normalized.startswith("*/")
    values: set[int] = set()
    for chunk in normalized.split(","):
        if not chunk:
            return None
        body, _, step_text = chunk.partition("/")
        step = 1
        if step_text:
            if not step_text.isdigit() or int(step_text) < 1:
                return None
            step = int(step_text)
        if body == "*":
            start, end = low, high
        elif "-" in body:
            left, _, right = body.partition("-")
            start = _named(left, names)
            end = _named(right, names)
            if start is None or end is None or start > end:
                return None
        else:
            single = _named(body, names)
            if single is None:
                return None
            if step_text:
                start, end = single, high
            else:
                start = end = single
        if start < low or end > high:
            return None
        values.update(range(start, end + 1, step))
    if not values:
        return None
    return values, is_wildcard


def _named(token: str, names: dict[str, int]) -> int | None:
    if token in names:
        return names[token]
    if token.isdigit():
        return int(token)
    return None


def load_timezone(name: object) -> ZoneInfo | None:
    """Load an IANA timezone, returning None for invalid names."""
    if name in (None, ""):
        return ZoneInfo("UTC")
    if not isinstance(name, str):
        return None
    try:
        return ZoneInfo(name)
    except (ZoneInfoNotFoundError, ValueError):
        return None


def iter_window_starts_iter(
    expression: CronExpression,
    zone: ZoneInfo,
    start: datetime,
    end: datetime,
):
    """Yield cron start times in [start, end] in UTC, bounded and deterministic."""
    if end < start:
        return
    cursor = start.astimezone(zone).date()
    last = end.astimezone(zone).date()
    if (last - cursor).days > _MAX_SCAN_DAYS:
        last = cursor + timedelta(days=_MAX_SCAN_DAYS)
    hours = sorted(expression.fields[1])
    minutes = sorted(expression.fields[0])
    current = cursor
    while current <= last:
        for hour in hours:
            for minute in minutes:
                naive = datetime(
                    current.year, current.month, current.day, hour, minute, tzinfo=zone
                )
                if not expression.matches(naive):
                    continue
                utc = naive.astimezone(timezone.utc)
                if utc.astimezone(zone).replace(tzinfo=None) != naive.replace(tzinfo=None):
                    continue
                if start <= utc <= end:
                    yield utc
        current += timedelta(days=1)


def iter_window_starts(
    expression: CronExpression,
    zone: ZoneInfo,
    start: datetime,
    end: datetime,
) -> list[datetime]:
    """Materialize the bounded cron start times for reporting."""
    return list(iter_window_starts_iter(expression, zone, start, end))
