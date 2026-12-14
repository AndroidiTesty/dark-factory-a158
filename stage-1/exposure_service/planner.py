"""Daily patch plans (spec §10, §14).

`baseline` is the §14 starting policy verbatim. `default` is the planner the service ships;
for now it is the same policy.
"""
from __future__ import annotations


def closer(state, did: str, aid: str):
    """The oldest released version newer than the one `did` runs that lies outside every
    range of advisory `aid`, or None."""
    e = state.exposures[(did, aid)]
    pkg = e["package"]
    running = state.deployments[did]["packages"].get(pkg)
    if running is None:
        return None
    from .core import inside, parse_version  # local import: core imports this module
    rv = parse_version(running)
    ranges = state.adv_ranges[aid]
    for vt, text in state.releases.get(pkg, ()):
        if vt > rv and not inside(vt, ranges):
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


def plan(state, day: int, slots: int, mode: str = "default") -> list:
    if mode == "baseline":
        return baseline(state, day, slots)
    return baseline(state, day, slots)
