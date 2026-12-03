"""Условия числовых и календарных диапазонов запросов к внутренней базе."""
from __future__ import annotations

from datetime import date, datetime, time, timezone


def range_where(column, lower=None, upper=None) -> list:
    w = []
    if lower is not None:
        w.append(column >= lower)
    if upper is not None:
        w.append(column <= upper)
    return w


def utc_date_range(column, lower: date | None, upper: date | None) -> list:
    return range_where(column, datetime.combine(lower, time.min, timezone.utc) if lower else None,
                       datetime.combine(upper, time.max, timezone.utc) if upper else None)
