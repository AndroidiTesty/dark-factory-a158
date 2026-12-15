"""Plans (§10): the §14 starting policy and the default, improved planner.

Both obey rules 3 and 4 of §1: only deployments in a window today, only packages they run, only
released versions newer than the running one, at most one upgrade per deployment and package,
at most `slots` upgrades, and fewer than `slots` only when nothing left would close an open
exposure. Every candidate either policy ranks closes at least one open exposure, and both take
candidates until the plan is full or the list ends, so rule 4 holds for both.

The improved planner differs from the starting policy in what it ranks and where it upgrades to:

* it ranks a deployment's package as a whole (one upgrade closes every exposure it can on that
  package), not each exposure on its own;
* it picks the released version that closes the most expected weight net of any exposure the
  new version would open, and on a tie the newest one (newer versions are inside fewer future
  advisories' ranges);
* it values an upgrade by the expected weight it removes over the days until the deployment's
  next window plus a horizon, counting exposures about to become overdue (x5) and the chance
  that a not-yet-exploited advisory is exploited (x10), from its likelihood (§7, per mille).
"""
from __future__ import annotations

import bisect
import math
import os

from rules import fix_by, inside, parse_version, weight

HORIZON = int(os.environ.get("EXPOSURE_HORIZON", "7"))
GAP_SCALE = float(os.environ.get("EXPOSURE_GAP_SCALE", "1.0"))
EXPLOIT_MEAN = 10.0          # mean delay from publication to exploitation the feed's world shows


def plan(state, day: int, slots: int, policy: str = "improved") -> list[dict]:
    if slots <= 0:
        return []
    if policy == "start":
        return start_policy(state, day, slots)
    return improved(state, day, slots)


def _newer(state, package: str, running: str) -> list:
    """Released versions of `package` newer than `running`, oldest first, as (tuple, text)."""
    versions = state.versions.get(package, [])
    at = bisect.bisect_right(versions, (parse_version(running), "￿"))
    return versions[at:]


def _windowed(state, day: int):
    w = day % 7
    return [d for d in state.deployments.values() if w in d.windows]


# ---- §14 -----------------------------------------------------------------------------------

def start_policy(state, day: int, slots: int) -> list[dict]:
    ranked = []
    for dep in _windowed(state, day):
        for advisory_id, e in dep.exposures.items():
            advisory = state.advisories[advisory_id]
            target = None
            for parsed, text in _newer(state, e["package"], dep.packages[e["package"]]):
                if not inside(parsed, advisory.parsed):
                    target = text
                    break
            if target is None:
                continue
            w = weight(dep.criticality, advisory.severity, advisory.exploited_day, day,
                       e["fix_by"])
            ranked.append((-w, dep.deployment_id, advisory_id, e["package"], target))
    ranked.sort()
    upgrades, done = [], set()
    for _, deployment_id, _, package, target in ranked:
        if (deployment_id, package) in done:
            continue
        done.add((deployment_id, package))
        upgrades.append({"deployment_id": deployment_id, "package": package,
                         "version": target})
        if len(upgrades) == slots:
            break
    return upgrades


# ---- improved ------------------------------------------------------------------------------

def _gap(windows: list, day: int) -> int:
    """Days from `day` to the deployment's next window after it (1 to 7)."""
    w = day % 7
    return min(((x - w - 1) % 7) + 1 for x in windows)


def _exploit_cdf(likelihood: int, published: int, t: int) -> float:
    """P(exploited on or before day t) under the feed's model: with probability `likelihood`
    per mille, on day published + 1 + floor(Exp(mean 10))."""
    if t <= published:
        return 0.0
    return likelihood / 1000.0 * (1.0 - math.exp(-(t - published) / EXPLOIT_MEAN))


def _expected(base: int, advisory, due: int, day: int, span: int) -> float:
    """Expected sum of an exposure's weight over days day .. day+span-1."""
    total = 0.0
    if advisory.exploited_day is not None and advisory.exploited_day <= day:
        for t in range(day, day + span):
            total += 10.0 * (5.0 if t > due else 1.0)
        return base * total
    p = advisory.likelihood
    pub = advisory.published_day
    now = _exploit_cdf(p, pub, day)
    rest = 1.0 - now
    for t in range(day, day + span):
        q = (_exploit_cdf(p, pub, t) - now) / rest if rest > 0 else 0.0
        total += (1.0 + 9.0 * q) * (5.0 if t > due else 1.0)
    return base * total


class _Covers:
    """Which advisories cover each released version of a package; cached per package until a
    release or an advisory of that package arrives."""

    def __init__(self, state):
        self.state = state
        self.cache: dict[str, tuple] = {}

    def of(self, package: str) -> dict:
        state = self.state
        sig = (len(state.versions.get(package, ())), len(state.by_package.get(package, ())))
        hit = self.cache.get(package)
        if hit is not None and hit[0] == sig:
            return hit[1]
        ids = state.by_package.get(package, ())
        table = {}
        for parsed, text in state.versions.get(package, ()):
            table[text] = frozenset(a for a in ids if inside(parsed, state.advisories[a].parsed))
        self.cache[package] = (sig, table)
        return table


_COVERS: dict[int, _Covers] = {}


def _covers(state) -> _Covers:
    found = _COVERS.get(id(state))
    if found is None or found.state is not state:
        _COVERS.clear()
        found = _COVERS[id(state)] = _Covers(state)
    return found


def improved(state, day: int, slots: int) -> list[dict]:
    covers = _covers(state)
    ranked = []
    for dep in _windowed(state, day):
        if not dep.exposures:
            continue
        span = HORIZON + max(1, int(round(GAP_SCALE * _gap(dep.windows, day))))
        by_package: dict[str, list] = {}
        for advisory_id, e in dep.exposures.items():
            by_package.setdefault(e["package"], []).append(advisory_id)
        for package, open_ids in by_package.items():
            running = dep.packages[package]
            newer = _newer(state, package, running)
            if not newer:
                continue
            table = covers.of(package)
            open_set = frozenset(open_ids)
            values = {}
            for a in open_ids:
                advisory = state.advisories[a]
                values[a] = _expected(dep.criticality * advisory.severity, advisory,
                                      dep.exposures[a]["fix_by"], day, span)
            best = None
            for _, text in newer:
                cover = table[text]
                closed = open_set - cover
                if not closed:
                    continue
                gain = sum(values[a] for a in closed)
                for a in cover - open_set:
                    advisory = state.advisories[a]
                    gain -= _expected(dep.criticality * advisory.severity, advisory,
                                      fix_by(day, advisory.severity), day, span)
                if best is None or gain >= best[0]:
                    best = (gain, text)
            if best is not None:
                ranked.append((-best[0], dep.deployment_id, package, best[1]))
    ranked.sort()
    return [{"deployment_id": d, "package": p, "version": v}
            for _, d, p, v in ranked[:slots]]
