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


def _classes(state, pkg: str, running: str) -> list:
    """The exposures any deployment running `pkg` at `running` has (spec §1 rule 2: exactly
    the advisories of `pkg` whose ranges hold `running`) that some release closes, as
    [(severity x exploit factor, advisory id, oldest closing release)] sorted by the first
    descending, then the id. Cached per package; a release, advisory or exploit flag on the
    package clears it."""
    cache = state.class_cache.setdefault(pkg, {})
    got = cache.get(running)
    if got is not None:
        return got
    core = _core()
    rv = core.parse_version(running)
    got = []
    for aid in state.adv_by_pkg.get(pkg, ()):
        ranges = state.adv_ranges[aid]
        if not core.inside(rv, ranges):
            continue
        target = None
        for vt, text in state.releases.get(pkg, ()):
            if vt > rv and not core.inside(vt, ranges):
                target = text
                break
        if target is None:
            continue
        adv = state.advisories[aid]
        sevx = adv["severity"] * (10 if adv["exploited_day"] is not None else 1)
        got.append((sevx, aid, target))
    got.sort(key=lambda r: (-r[0], r[1]))
    cache[running] = got
    return got


def baseline(state, day: int, slots: int) -> list:
    """Spec §14. Taking ranked exposures in order and skipping a (deployment, package) that
    already has an upgrade is the same as ranking each pair by its highest-ranked exposure,
    so only that exposure per pair is found (`baseline_reference` is the literal form)."""
    if slots == 0:
        return []
    weekday = day % 7
    exposures = state.exposures
    pair_fix = state.pair_fix
    ranked = []
    for did in state.sorted_deps():
        dep = state.deployments[did]
        if weekday not in dep["windows"] or not state.by_dep[did]:
            continue
        crit = dep["criticality"]
        for pkg, running in dep["packages"].items():
            classes = _classes(state, pkg, running)
            if not classes:
                continue
            if min(pair_fix[(did, pkg)].values()) >= day:
                # nothing overdue on this pair: the first-ranked exposure is the best
                sevx, aid, target = classes[0]
                ranked.append((-crit * sevx, did, aid, pkg, target))
                continue
            best = None       # (weight, advisory id, target)
            for sevx, aid, target in classes:
                if best is not None and sevx * 5 < best[0]:
                    break
                w = sevx * (5 if day > exposures[(did, aid)]["fix_by"] else 1)
                if best is None or w > best[0] or (w == best[0] and aid < best[1]):
                    best = (w, aid, target)
            if best is not None:
                ranked.append((-crit * best[0], did, best[1], pkg, best[2]))
    ranked.sort()
    return [{"deployment_id": did, "package": pkg, "version": target}
            for _, did, _, pkg, target in ranked[:slots]]


def baseline_reference(state, day: int, slots: int) -> list:
    """Spec §14 as literally written: rank every candidate exposure. Kept as the
    reference the fast `baseline` is tested against."""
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


def _best(state, days: "_Day", day: int, crit: int, pkg: str, running: str,
          fix_bys: dict):
    """(value, target) of the best upgrade of one (deployment, package) whose open
    exposures are `fix_bys` (advisory id -> fix-by day), or None when nothing closes."""
    core = _core()
    targets = _targets(state, pkg, running, tuple(sorted(fix_bys)))
    if not targets:
        return None
    vals = {a: days.value(crit, a, f) for a, f in fix_bys.items()}
    best = None
    for vt, text, closed, opened in targets:
        gain = sum(vals[a] for a in closed)
        for a in opened:
            gain -= days.value(crit, a, day + core.fix_by_delta(
                state.advisories[a]["severity"]))
        rank = (gain, vt)
        if best is None or rank > best[0]:
            best = (rank, text)
    return best[0][0], best[1]


def better(state, day: int, slots: int, share: bool = True) -> list:
    """The shipped planner; `share=False` computes every pair on its own (test reference)."""
    if slots == 0:
        return []
    weekday = day % 7
    days = _Day(state, day)
    shared: dict = {}            # (pkg, running, lateness) -> best for criticality 1
    pair_fix = state.pair_fix
    scored = []      # (-value, did, pkg, target)
    for did in state.sorted_deps():
        dep = state.deployments[did]
        if weekday not in dep["windows"] or not state.by_dep[did]:
            continue
        crit = dep["criticality"]
        for pkg, running in dep["packages"].items():
            fix_bys = pair_fix.get((did, pkg))
            if not fix_bys:
                continue
            # an exposure's value depends on its fix-by day only through the first day of
            # the horizon on which it is overdue (0..HORIZON); when that is the same for every
            # exposure of the pair, the value is criticality x an amount shared by every
            # deployment running this package at this version (spec §1 rule 2)
            lo, hi = min(fix_bys.values()), max(fix_bys.values())
            late_lo = min(HORIZON, max(0, lo - day + 1))
            late_hi = min(HORIZON, max(0, hi - day + 1))
            if share and late_lo == late_hi:
                key = (pkg, running, late_lo)
                if key not in shared:
                    shared[key] = _best(state, days, day, 1, pkg, running,
                                        {a: day - 1 + late_lo for a in fix_bys})
                got = shared[key]
                if got is not None:
                    got = (crit * got[0], got[1])
            else:
                got = _best(state, days, day, crit, pkg, running, fix_bys)
            if got is not None:
                scored.append((-got[0], did, pkg, got[1]))
    scored.sort()
    return [{"deployment_id": did, "package": pkg, "version": target}
            for _, did, pkg, target in scored[:slots]]


def plan(state, day: int, slots: int, mode: str = "default") -> list:
    if mode == "baseline":
        return baseline(state, day, slots)
    return better(state, day, slots)
