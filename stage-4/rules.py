"""Pure rules of the Exposure spec: names and ids (§3), the four ecosystems' version grammars
and orders (stage 2, Versions), ranges, fix-by bands (§9) and weights (§11).

`order(ecosystem, text)` gives a tuple that sorts as the ecosystem orders versions, or None when
the text is not a version of that ecosystem. Two versions are the same version exactly when
their tuples are equal. Tuples of different ecosystems are never compared.
"""
from __future__ import annotations

import functools
import re

ECOSYSTEMS = ("plain", "wren", "heron", "crane")
LONGEST = 64

PACKAGE_RE = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")
ID_RE = re.compile(r"[A-Za-z0-9_.:-]{1,64}")

EXPLOITED_FACTOR = 10
OVERDUE_FACTOR = 5
BANDS = ((90, 7), (70, 30), (40, 90), (0, 180))

NUMBER = r"(?:0|[1-9][0-9]{0,8})"

# ---- plain ---------------------------------------------------------------------------------
_PLAIN = re.compile(rf"({NUMBER})\.({NUMBER})\.({NUMBER})")


def _plain(text: str):
    found = _PLAIN.fullmatch(text)
    if not found:
        return None
    return tuple(int(g) for g in found.groups())


# ---- wren ----------------------------------------------------------------------------------
_IDENT = r"[0-9A-Za-z-]+"
_WREN = re.compile(rf"({NUMBER})\.({NUMBER})\.({NUMBER})"
                   rf"(?:-({_IDENT}(?:\.{_IDENT})*))?(?:\+{_IDENT}(?:\.{_IDENT})*)?")
_NUMBER_RE = re.compile(NUMBER)


def _wren(text: str):
    found = _WREN.fullmatch(text)
    if not found:
        return None
    core = (int(found.group(1)), int(found.group(2)), int(found.group(3)))
    pre = found.group(4)
    if pre is None:
        return core + (1, ())                  # no pre-release: newer than any pre-release
    identifiers = []
    for part in pre.split("."):
        if part.isdigit():
            if not _NUMBER_RE.fullmatch(part):
                return None                    # numeric identifiers must be numbers
            identifiers.append((1, int(part), ""))
        else:
            identifiers.append((0, 0, part))   # alphanumeric: older than numeric
    return core + (0, tuple(identifiers))


# ---- heron ---------------------------------------------------------------------------------
_HERON = re.compile(rf"(?:({NUMBER})!)?({NUMBER}(?:\.{NUMBER}){{0,4}})"
                    rf"(?:(a|b|rc)({NUMBER})|\.(post|dev)({NUMBER}))?")
_SUFFIX_RANK = {"dev": 0, "a": 1, "b": 2, "rc": 3, None: 4, "post": 5}


def _heron(text: str):
    found = _HERON.fullmatch(text)
    if not found:
        return None
    epoch, release, pre, pre_n, other, other_n = found.groups()
    numbers = [int(n) for n in release.split(".")]
    while numbers and numbers[-1] == 0:        # shorter release = followed by zeros
        numbers.pop()
    kind, n = (pre, pre_n) if pre else (other, other_n)
    return (int(epoch or 0), tuple(numbers), _SUFFIX_RANK[kind], int(n or 0))


# ---- crane ---------------------------------------------------------------------------------
_CRANE = re.compile(rf"(?:({NUMBER}):)?([0-9][0-9A-Za-z.+~]*)(?:-([0-9A-Za-z.+~]+))?")
_RUNS = re.compile(r"([^0-9]*)([0-9]*)")
_LONG_DIGITS = re.compile(r"[0-9]{10}")
_END_OF_RUN = 0


def _char(c: str) -> int:
    """`~` < end of a run < letters (as strings) < `.` < `+`."""
    if c == "~":
        return -1
    if c == ".":
        return 1000
    if c == "+":
        return 1001
    return ord(c)                               # letters: 65..122


def _part(text: str) -> tuple:
    runs = []
    for letters, digits in _RUNS.findall(text):
        if not letters and not digits:
            continue
        runs.append((tuple(_char(c) for c in letters) + (_END_OF_RUN,), int(digits or 0)))
    empty = ((_END_OF_RUN,), 0)
    while runs and runs[-1] == empty:
        runs.pop()
    runs.append(empty)                          # the end: missing runs are empty runs
    return tuple(runs)


def _crane(text: str):
    found = _CRANE.fullmatch(text)
    if not found or _LONG_DIGITS.search(text):
        return None
    epoch, upstream, revision = found.groups()
    return (int(epoch or 0), _part(upstream), _part(revision if revision is not None else "0"))


_ORDERS = {"plain": _plain, "wren": _wren, "heron": _heron, "crane": _crane}


@functools.lru_cache(maxsize=300_000)
def order(ecosystem: str, text) -> tuple | None:
    if not isinstance(text, str) or not text or len(text) > LONGEST or not text.isascii():
        return None
    parse = _ORDERS.get(ecosystem)
    return parse(text) if parse else None


def is_package(text) -> bool:
    return isinstance(text, str) and PACKAGE_RE.fullmatch(text) is not None


def is_id(text) -> bool:
    return isinstance(text, str) and ID_RE.fullmatch(text) is not None


def key(ecosystem: str, package: str) -> str:
    """A package's identity: its ecosystem and its name."""
    return f"{ecosystem}/{package}"


def split(package_key: str) -> tuple[str, str]:
    ecosystem, _, package = package_key.partition("/")
    return ecosystem, package


def inside(v: tuple, ranges: list) -> bool:
    """Whether ordered version `v` lies inside any of `ranges` ((introduced, fixed) as ordered
    versions or None)."""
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
