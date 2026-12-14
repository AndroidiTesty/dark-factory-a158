"""Version text and order per ecosystem (stage 2, "Versions").

`key(ecosystem, text)` returns a tuple that sorts like the ecosystem orders versions, or None
when `text` is not a version of that ecosystem. Two versions are the same version exactly
when their keys are equal.
"""
from __future__ import annotations

import functools
import re

ECOSYSTEMS = ("plain", "wren", "heron", "crane")
LONGEST = 64

_N = r"(?:0|[1-9][0-9]{0,8})"                     # a number (spec: no leading zero, <= 9 digits)
_PLAIN = re.compile(rf"({_N})\.({_N})\.({_N})")
_IDENT = r"[0-9A-Za-z-]+"
_WREN = re.compile(rf"({_N})\.({_N})\.({_N})(?:-({_IDENT}(?:\.{_IDENT})*))?"
                   rf"(?:\+({_IDENT}(?:\.{_IDENT})*))?")
_HERON = re.compile(rf"(?:({_N})!)?({_N}(?:\.{_N}){{0,4}})"
                    rf"(?:(a|b|rc)({_N})|\.(post|dev)({_N}))?")
_CRANE = re.compile(rf"(?:({_N}):)?([0-9][0-9A-Za-z.+~]*)(?:-([0-9A-Za-z.+~]+))?")
_DIGITS = re.compile(r"[0-9]+")
_RUNS = re.compile(r"([^0-9]*)([0-9]*)")
_SUFFIX_RANK = {"dev": 0, "a": 1, "b": 2, "rc": 3, None: 4, "post": 5}


def _plain(text):
    m = _PLAIN.fullmatch(text)
    return None if m is None else (int(m[1]), int(m[2]), int(m[3]))


def _wren(text):
    m = _WREN.fullmatch(text)
    if m is None:
        return None
    core = (int(m[1]), int(m[2]), int(m[3]))
    if m[4] is None:
        return (core, 1, ())          # no pre-release: newer than any pre-release of the core
    ids = []
    for ident in m[4].split("."):
        if ident.isdigit():
            if not re.fullmatch(_N, ident):
                return None           # a numeric identifier must be a number
            ids.append((1, int(ident), ""))
        else:
            ids.append((0, 0, ident))  # alphanumeric: older than numeric, strings compare
    # a shorter pre-release whose identifiers all match is older: tuple order does that
    return (core, 0, tuple(ids))


def _heron(text):
    m = _HERON.fullmatch(text)
    if m is None:
        return None
    epoch, release, pre, pre_n, other, other_n = m.groups()
    nums = [int(n) for n in release.split(".")]
    while nums and nums[-1] == 0:     # shorter release = followed by zeros
        nums.pop()
    kind, n = (pre, pre_n) if pre else (other, other_n)
    return (int(epoch or 0), tuple(nums), _SUFFIX_RANK[kind], int(n or 0))


def _char_weight(c: str) -> int:
    # `~` < end of a run < letters < `.` < `+`; letters compare as strings
    if c == "~":
        return -1
    if c == ".":
        return 1000
    if c == "+":
        return 1001
    return ord(c)                     # letters: 65..122, all above the end (0)


_END = ((0,), 0)


def _part(text: str) -> tuple:
    runs = []
    for letters, digits in _RUNS.findall(text):
        if not letters and not digits:
            continue
        runs.append((tuple(_char_weight(c) for c in letters) + (0,), int(digits or 0)))
    runs.append(_END)
    return tuple(runs)


def _crane(text):
    m = _CRANE.fullmatch(text)
    if m is None:
        return None
    epoch, upstream, revision = m.groups()
    for run in _DIGITS.findall(upstream + "-" + (revision or "")):
        if len(run) > 9:
            return None
    return (int(epoch or 0), _part(upstream), _part(revision or "0"))


_PARSERS = {"plain": _plain, "wren": _wren, "heron": _heron, "crane": _crane}


def key(ecosystem, text) -> tuple | None:
    # type checks before the cache: lists and dicts are not hashable (and not versions)
    if not isinstance(text, str) or not isinstance(ecosystem, str):
        return None
    return _key(ecosystem, text)


@functools.lru_cache(maxsize=200_000)
def _key(ecosystem: str, text: str) -> tuple | None:
    if len(text) > LONGEST or not text.isascii():
        return None
    parser = _PARSERS.get(ecosystem)
    return None if parser is None else parser(text)
