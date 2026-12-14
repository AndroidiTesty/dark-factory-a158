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
    range of advisory `aid`, or None."""
    core = _core()
    e = state.exposures[(did, aid)]
    pkg = e["package"]
    running = state.deployments[did]["packages"].get(pkg)
    if running is None:
        return None
    rv = core.parse_version(running)
    ranges = state.adv_ranges[aid]
    for vt, text in state.releases.get(pkg, ()):
        if vt > rv and not core.inside(vt, ranges):
            return text
    return None


def baseline(state, day: int, slots: int) -> list:
    weekday = day % 7
    candidates = []
    for key in state.sorted_keys():
        did, aid = key
        if weekday not in state.deployments[did]["windows"]:
            continue
        target = closer(state, did, aid)
        if target is None:
            continue
        candidates.append((-state.weight(key, day), did, aid, target))
    candidates.sort()
    upgrades, done = [], set()
    for _, did, aid, target in candidates:
        if len(upgrades) >= slots:
            break
        pkg = state.exposures[(did, aid)]["package"]
        if (did, pkg) in done:
            continue
        done.add((did, pkg))
        upgrades.append({"deployment_id": did, "package": pkg, "version": target})
    return upgrades


# ---------------------------------------------------------------- the shipped planner

def _exploit_cdf(adv: dict, day: int) -> float:
    """P(exploited on or before `day`) for an advisory not flagged by its publication."""
    lag = day - adv["published_day"]
    if lag < 1:
        return 0.0
    return (adv["likelihood"] / 1000.0) * (1.0 - math.exp(-lag / 10.0))


def _value(state, did: str, aid: str, day: int, fix_by: int, horizon: int) -> float:
    """Expected weight of exposure (did, aid) summed over `horizon` days from `day`."""
    adv = state.advisories[aid]
    base = state.deployments[did]["criticality"] * adv["severity"]
    flagged = adv["exploited_day"] is not None and adv["exploited_day"] <= day
    if horizon <= 1:
        return base * (10 if flagged else 1) * (5 if day > fix_by else 1)
    total = 0.0
    if flagged:
        for t in range(horizon):
            total += base * 10 * (5 if day + t > fix_by else 1)
        return total
    p0 = _exploit_cdf(adv, day)
    for t in range(horizon):
        d = day + t
        p = 0.0 if t == 0 else max(0.0, (_exploit_cdf(adv, d) - p0) / max(1e-9, 1.0 - p0))
        total += base * (1 + 9 * p) * (5 if d > fix_by else 1)
    return total


def _pairs(state, day: int):
    """(deployment, package) -> [advisory ids of its open exposures], windowed today."""
    weekday = day % 7
    pairs: dict = {}
    for (did, aid), e in state.exposures.items():
        if weekday in state.deployments[did]["windows"]:
            pairs.setdefault((did, e["package"]), []).append(aid)
    return pairs


def better(state, day: int, slots: int) -> list:
    core = _core()
    scored = []      # (-value, did, pkg, target) for the best target per pair
    for (did, pkg), open_aids in _pairs(state, day).items():
        dep = state.deployments[did]
        running = dep["packages"].get(pkg)
        if running is None:
            continue
        rv = core.parse_version(running)
        newer = [(vt, text) for vt, text in state.releases.get(pkg, ()) if vt > rv]
        if not newer:
            continue
        horizon = HORIZON
        open_set = set(open_aids)
        vals = {aid: _value(state, did, aid, day, state.exposures[(did, aid)]["fix_by"],
                            horizon) for aid in open_aids}
        others = [aid for aid in state.adv_by_pkg.get(pkg, ()) if aid not in open_set]
        best = None
        for vt, text in newer:
            closed = [aid for aid in open_aids if not core.inside(vt, state.adv_ranges[aid])]
            if not closed:
                continue
            gain = sum(vals[a] for a in closed)
            for aid in others:
                if core.inside(vt, state.adv_ranges[aid]):
                    gain -= _value(state, did, aid, day, day + core.fix_by_delta(
                        state.advisories[aid]["severity"]), horizon)
            # prefer more value; on a tie the newer version (fewer future advisories reach it)
            rank = (gain, vt)
            if best is None or rank > best[0]:
                best = (rank, text)
        if best is None:
            continue
        scored.append((-best[0][0], did, pkg, best[1]))
    scored.sort()
    upgrades = []
    for _, did, pkg, target in scored[:slots]:
        upgrades.append({"deployment_id": did, "package": pkg, "version": target})
    return upgrades


def plan(state, day: int, slots: int, mode: str = "default") -> list:
    if mode == "baseline":
        return baseline(state, day, slots)
    return better(state, day, slots)
