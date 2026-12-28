"""Clocks and client-approved time-of-day windows."""

from __future__ import annotations

import datetime as dt
import re
import time
from typing import Optional, Set

try:
    from zoneinfo import ZoneInfo, ZoneInfoNotFoundError
except ImportError:  # pragma: no cover - Python < 3.9
    ZoneInfo = None
    ZoneInfoNotFoundError = Exception


class RealClock:
    virtual = False

    def now(self) -> float:
        return time.time()

    def sleep(self, seconds: float) -> None:
        if seconds > 0:
            time.sleep(seconds)

    def advance(self, seconds: float) -> None:
        pass


class VirtualClock:
    """Dry-run clock: waits complete instantly but timestamps move forward."""

    virtual = True

    def __init__(self, start: Optional[float] = None):
        self.t = time.time() if start is None else start

    def now(self) -> float:
        return self.t

    def sleep(self, seconds: float) -> None:
        if seconds > 0:
            self.t += seconds

    def advance(self, seconds: float) -> None:
        self.sleep(seconds)


DAY_NAMES = ["mon", "tue", "wed", "thu", "fri", "sat", "sun"]


def parse_days(spec: Optional[str]) -> Set[int]:
    """Parse ``mon-fri``, ``mon,wed,fri``, ``sat-sun`` etc.  Empty means all days."""
    if not spec:
        return set()
    days: Set[int] = set()
    for part in spec.lower().replace(" ", "").split(","):
        if not part:
            continue
        if "-" in part:
            a, b = part.split("-", 1)
            if a not in DAY_NAMES or b not in DAY_NAMES:
                raise ValueError(f"unknown day range {part!r}")
            i, j = DAY_NAMES.index(a), DAY_NAMES.index(b)
            k = i
            while True:
                days.add(k)
                if k == j:
                    break
                k = (k + 1) % 7
        else:
            if part not in DAY_NAMES:
                raise ValueError(f"unknown day {part!r}")
            days.add(DAY_NAMES.index(part))
    return days


def get_tz(name: Optional[str]):
    if not name:
        return None
    if ZoneInfo is None:
        raise ValueError("--tz needs Python 3.9+ zoneinfo")
    try:
        return ZoneInfo(name)
    except (ZoneInfoNotFoundError, ValueError) as exc:
        raise ValueError(f"unknown time zone {name!r} (example: America/New_York)") from exc


class Window:
    """Time-of-day window in a given zone, e.g. 08:00-17:00 Mon-Fri America/New_York.

    Presets: ``business-hours`` (09:00-17:00 Mon-Fri) and ``off-hours``
    (everything outside business hours, including weekends).
    """

    def __init__(self, spec: str, tz: Optional[str] = None, days: Optional[str] = None):
        self.spec = spec.strip().lower()
        self.tzname = tz
        self.tz = get_tz(tz)
        self.days = parse_days(days)
        self.invert = False
        if self.spec == "business-hours":
            self.start, self.end = 9 * 60, 17 * 60
            self.days = self.days or {0, 1, 2, 3, 4}
        elif self.spec == "off-hours":
            if days:
                raise ValueError("off-hours cannot be combined with --days")
            self.start, self.end = 9 * 60, 17 * 60
            self.days = {0, 1, 2, 3, 4}
            self.invert = True
        else:
            m = re.fullmatch(r"(\d{1,2})(?::(\d{2}))?-(\d{1,2})(?::(\d{2}))?", self.spec.replace(" ", ""))
            if not m:
                raise ValueError("window must be business-hours, off-hours, or HH:MM-HH:MM")
            sh, sm, eh, em = int(m.group(1)), int(m.group(2) or 0), int(m.group(3)), int(m.group(4) or 0)
            if not (0 <= sh <= 23 and 0 <= eh <= 24 and 0 <= sm <= 59 and 0 <= em <= 59) or (eh == 24 and em):
                raise ValueError("window hours must be 00-23 (end may be 24:00)")
            self.start, self.end = sh * 60 + sm, eh * 60 + em
            if self.start == self.end:
                raise ValueError("window start and end must differ")

    def _local(self, ts: float) -> dt.datetime:
        if self.tz is not None:
            return dt.datetime.fromtimestamp(ts, tz=self.tz)
        return dt.datetime.fromtimestamp(ts)

    def _base_open(self, local: dt.datetime) -> bool:
        minute = local.hour * 60 + local.minute
        wd = local.weekday()
        days = self.days or set(range(7))
        if self.start < self.end:
            return wd in days and self.start <= minute < self.end
        # overnight window: belongs to the day it started on
        if minute >= self.start:
            return wd in days
        if minute < self.end:
            return (wd - 1) % 7 in days
        return False

    def is_open(self, ts: float) -> bool:
        is_base = self._base_open(self._local(ts))
        return (not is_base) if self.invert else is_base

    def seconds_until_open(self, ts: float) -> float:
        if self.is_open(ts):
            return 0.0
        # Scan forward minute by minute (max 8 days): simple and DST-proof.
        t = (int(ts) // 60 + 1) * 60
        for _ in range(8 * 24 * 60):
            if self.is_open(t):
                return float(t - ts)
            t += 60
        raise ValueError("window never opens")

    def describe(self) -> str:
        zone = f" {self.tzname}" if self.tzname else " (box local time)"
        if self.spec == "off-hours":
            return "outside Mon-Fri 09:00-17:00" + zone
        days = ",".join(DAY_NAMES[d] for d in sorted(self.days)) if self.days else "every day"
        return f"{self.start // 60:02d}:{self.start % 60:02d}-{self.end // 60:02d}:{self.end % 60:02d} {days}{zone}"


def fmt_ts(ts: Optional[float], tz=None, with_date: bool = True, seconds: bool = True, label: bool = True) -> str:
    """A timestamp in UTC (``2026-12-28 17:45:09 UTC``), or in TZ when given (labelled with its abbreviation).
    ``label=False`` leaves the zone off, for table columns whose header says it."""
    if not ts:
        return "-"
    d = dt.datetime.fromtimestamp(ts, tz=tz or dt.timezone.utc)
    text = d.strftime(("%Y-%m-%d " if with_date else "") + ("%H:%M:%S" if seconds else "%H:%M"))
    if label:
        text += " UTC" if tz is None else f" {d.tzname()}"
    return text


def fmt_duration(seconds: float) -> str:
    seconds = int(max(0, seconds))
    d, rem = divmod(seconds, 86400)
    h, rem = divmod(rem, 3600)
    m, s = divmod(rem, 60)
    if d:
        return f"{d}d {h}h {m}m"
    if h:
        return f"{h}h {m}m"
    if m:
        return f"{m}m {s}s"
    return f"{s}s"
