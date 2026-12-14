"""Daily patch plans (spec §10, §14).

`baseline` is the §14 starting policy verbatim. `default` is the planner the service ships;
for now it is the same policy.
"""
from __future__ import annotations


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
    from .core import inside, parse_version  # local import: core imports this module
    rv = parse_version(running)
    ranges = state.adv_ranges[aid]
    found = None
    for vt, text in state.releases.get(pkg, ()):
        if vt > rv and not inside(vt, ranges):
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


def plan(state, day: int, slots: int, mode: str = "default") -> list:
    if mode == "baseline":
        return baseline(state, day, slots)
    return baseline(state, day, slots)
