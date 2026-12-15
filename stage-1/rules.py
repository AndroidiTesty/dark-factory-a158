"""Pure rules of the Exposure stage-1 spec: grammar (§3), ranges, fix-by bands (§9), weights (§11).

Nothing here touches state or I/O, so the planner, the store and the tests share one copy.
"""
from __future__ import annotations

import re

VERSION_RE = re.compile(r"(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})")
PACKAGE_RE = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")
ID_RE = re.compile(r"[A-Za-z0-9_.:-]{1,64}")

EXPLOITED_FACTOR = 10
OVERDUE_FACTOR = 5
BANDS = ((90, 7), (70, 30), (40, 90), (0, 180))

_VERSION_CACHE: dict[str, tuple[int, int, int]] = {}


def parse_version(text) -> tuple[int, int, int] | None:
    """The version as a comparable tuple, or None when `text` is not a version (§3)."""
    if not isinstance(text, str):
        return None
    cached = _VERSION_CACHE.get(text)
    if cached is not None:
        return cached
    found = VERSION_RE.fullmatch(text)
    if not found:
        return None
    value = (int(found.group(1)), int(found.group(2)), int(found.group(3)))
    if len(_VERSION_CACHE) < 200_000:
        _VERSION_CACHE[text] = value
    return value


def is_package(text) -> bool:
    return isinstance(text, str) and PACKAGE_RE.fullmatch(text) is not None


def is_id(text) -> bool:
    return isinstance(text, str) and ID_RE.fullmatch(text) is not None


def inside(v: tuple, ranges: list) -> bool:
    """Whether parsed version `v` lies inside any of `ranges`; each range is a pair of parsed
    versions or None (introduced, fixed)."""
    for introduced, fixed in ranges:
        if (introduced is None or v >= introduced) and (fixed is None or v < fixed):
            return True
    return False


def fix_by(opened_day: int, severity: int) -> int:
    for floor, days in BANDS:
        if severity >= floor:
            return opened_day + days
    return opened_day + BANDS[-1][1]


def weight(criticality: int, severity: int, exploited_day, day: int, due: int) -> int:
    """An open exposure's weight on `day` (§11)."""
    w = criticality * severity
    if exploited_day is not None and exploited_day <= day:
        w *= EXPLOITED_FACTOR
    if day > due:
        w *= OVERDUE_FACTOR
    return w
