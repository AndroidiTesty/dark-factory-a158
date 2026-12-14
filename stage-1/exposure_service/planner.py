"""Daily patch plans (spec §10, §14).

`baseline` is the §14 starting policy verbatim. `default` is the planner the service ships:
it plans per (deployment, package) instead of per exposure, picks for each pair the target
version that closes the most expected weight over the next HORIZON days (net of exposures
the target itself would open; ties go to the newest version), and takes the pairs with the
highest value. Every pair that some allowed upgrade would close an exposure on is a
candidate, so the plan has fewer than `slots` upgrades only when candidates run out
(rule 4).
"""
from __future__ import annotations

import math

HORIZON = 7      # days of expected weight a fix today is credited with (one week of windows)


def _core():
    from . import core  # local import: core imports this module
    return core


def closer(state, did: str, aid: str):
    """The oldest released version newer than the one `did` runs that lies outside every
    range of advisory `aid`, or None. Cached per package until its next release."""
    pkg = state.advisories[aid]["package"]
    running = state.deployments[did]["packages"].get(pkg)
    if running is None:
        return None
    cache = state.closer_cache.setdefault(pkg, {})
    key = (aid, running)
    if key in cache:
        return cache[key]
    core = _core()
    rv = core.parse_version(running)
    ranges = state.adv_ranges[aid]
    found = None
    for vt, text in state.releases.get(pkg, ()):
        if vt > rv and not core.inside(vt, ranges):
            found = text
            break
    cache[key] = found
    return found


def baseline(state, day: int, slots: int) -> list:
    """Spec §14, verbatim."""
    if slots == 0:
        return []
    weekday = day % 7
    candidates = []
    for did in state.sorted_deps():
        dep = state.deployments[did]
        if weekday not in dep["windows"] or not state.by_dep[did]:
            continue
        crit = dep["criticality"]
        for aid in state.by_dep[did]:
            target = closer(state, did, aid)
            if target is None:
                continue
            adv = state.advisories[aid]
            w = crit * adv["severity"]
            if adv["exploited_day"] is not None and adv["exploited_day"] <= day:
                w *= 10
            if day > state.exposures[(did, aid)]["fix_by"]:
                w *= 5
            candidates.append((-w, did, aid, target))
    candidates.sort()
    upgrades, done = [], set()
    for _, did, aid, target in candidates:
        if len(upgrades) >= slots:
            break
        pkg = state.advisories[aid]["package"]
        if (did, pkg) in done:
            continue
        done.add((did, pkg))
        upgrades.append({"deployment_id": did, "package": pkg, "version": target})
    return upgrades


# ---------------------------------------------------------------- the shipped planner

def _exploit_cdf(adv: dict, day: int) -> float:
    """P(exploited on or before `day`) for an advisory, as seen at publication."""
    lag = day - adv["published_day"]
    if lag < 1:
        return 0.0
    return (adv["likelihood"] / 1000.0) * (1.0 - math.exp(-lag / 10.0))


def _multipliers(adv: dict, day: int) -> list:
    """Expected exploit factor on each of the HORIZON days from `day` (1 to 10)."""
    if adv["exploited_day"] is not None and adv["exploited_day"] <= day:
        return [10.0] * HORIZON
    p0 = _exploit_cdf(adv, day)
    out = [1.0]
    for t in range(1, HORIZON):
        p = max(0.0, (_exploit_cdf(adv, day + t) - p0) / max(1e-9, 1.0 - p0))
        out.append(1.0 + 9.0 * p)
    return out


class _Day:
    """Per-plan caches: suffix sums of each advisory's expected factors."""

    def __init__(self, state, day: int):
        self.state, self.day = state, day
        self.suffix: dict = {}

    def value(self, crit: int, aid: str, fix_by: int) -> float:
        """Expected weight of an exposure over HORIZON days from the plan's day."""
        suf = self.suffix.get(aid)
        if suf is None:
            mult = _multipliers(self.state.advisories[aid], self.day)
            suf = [0.0] * (HORIZON + 1)
            for t in range(HORIZON - 1, -1, -1):
                suf[t] = suf[t + 1] + mult[t]
            self.suffix[aid] = suf
        late_from = min(HORIZON, max(0, fix_by - self.day + 1))  # first t with day+t > fix_by
        base = crit * self.state.advisories[aid]["severity"]
        return base * (suf[0] + 4.0 * suf[late_from])


def _targets(state, pkg: str, running: str, open_aids: tuple) -> list:
    """For each released version newer than `running` that closes at least one of
    `open_aids`: (version tuple, text, closed aids, aids of other advisories it falls in).
    Cached per package; a release or an advisory on the package clears it."""
    cache = state.target_cache.setdefault(pkg, {})
    key = (running, open_aids)
    got = cache.get(key)
    if got is not None:
        return got
    core = _core()
    rv = core.parse_version(running)
    open_set = set(open_aids)
    others = [a for a in state.adv_by_pkg.get(pkg, ()) if a not in open_set]
    got = []
    for vt, text in state.releases.get(pkg, ()):
        if vt <= rv:
            continue
        closed = tuple(a for a in open_aids if not core.inside(vt, state.adv_ranges[a]))
        if not closed:
            continue
        opened = tuple(a for a in others if core.inside(vt, state.adv_ranges[a]))
        got.append((vt, text, closed, opened))
    cache[key] = got
    return got


def better(state, day: int, slots: int) -> list:
    if slots == 0:
        return []
    core = _core()
    weekday = day % 7
    days = _Day(state, day)
    scored = []      # (-value, did, pkg, target)
    for did in state.sorted_deps():
        dep = state.deployments[did]
        if weekday not in dep["windows"] or not state.by_dep[did]:
            continue
        crit = dep["criticality"]
        by_pkg: dict = {}
        for aid in state.by_dep[did]:
            by_pkg.setdefault(state.advisories[aid]["package"], []).append(aid)
        for pkg, aids in by_pkg.items():
            running = dep["packages"].get(pkg)
            if running is None:
                continue
            aids.sort()
            targets = _targets(state, pkg, running, tuple(aids))
            if not targets:
                continue
            vals = {a: days.value(crit, a, state.exposures[(did, a)]["fix_by"]) for a in aids}
            best = None
            for vt, text, closed, opened in targets:
                gain = sum(vals[a] for a in closed)
                for a in opened:
                    gain -= days.value(crit, a, day + core.fix_by_delta(
                        state.advisories[a]["severity"]))
                rank = (gain, vt)
                if best is None or rank > best[0]:
                    best = (rank, text)
            scored.append((-best[0][0], did, pkg, best[1]))
    scored.sort()
    return [{"deployment_id": did, "package": pkg, "version": target}
            for _, did, pkg, target in scored[:slots]]


def plan(state, day: int, slots: int, mode: str = "default") -> list:
    if mode == "baseline":
        return baseline(state, day, slots)
    return better(state, day, slots)
