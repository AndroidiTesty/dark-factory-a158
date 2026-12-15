"""Plans (§10, as stage 2 amends it): the starting policy and the default, improved planner.

Rule 3: only deployments in a window on the plan's day and not frozen on it, only packages they
run, only released versions that are newer than the running one and not yanked, at most one
upgrade per deployment and package, and at most `slots` slots. Upgrades of one `wren`, `heron`
or `crane` package to the same version share one slot; each `plain` upgrade takes its own.
Rule 4: fewer than `slots` slots only when nothing left would close an open exposure.

The improved planner:

* ranks a deployment's package as a whole (one upgrade closes every exposure it can there);
* values an upgrade by the expected weight it removes over the days until the deployment's next
  window plus a horizon, net of any exposure the new version would open, counting exposures
  about to become overdue (x5) and, for an advisory not yet exploited, its likelihood (§7, per
  mille) as the chance it is exploited (x10) over that span;
* for `wren`, `heron` and `crane`, picks for each package the version whose one slot removes the
  most expected weight across every deployment it can upgrade, then the next, and so on; after
  the slots are spent, adds every further upgrade to a version already in the plan that helps
  its deployment, since those cost no slot;
* ranks the resulting slot-sized items by value and takes them until the slots are spent.

Every item closes at least one open exposure, and every deployment and package that some
allowed upgrade could fix belongs to an item, so rule 4 holds.
"""
from __future__ import annotations

import bisect
import os

from rules import fix_by, inside, order, split, weight

HORIZON = int(os.environ.get("EXPOSURE_HORIZON", "7"))
GAP_SCALE = float(os.environ.get("EXPOSURE_GAP_SCALE", "1.0"))


def plan(state, day: int, slots: int, policy: str = "improved") -> list[dict]:
    if slots <= 0:
        return []
    if policy == "start":
        return start_policy(state, day, slots)
    return improved(state, day, slots)


def _targets(state, package_key: str, running: str) -> list:
    """Released, not yanked versions of a package newer than `running`, oldest first, as
    (order, text as released)."""
    versions = state.versions.get(package_key, [])
    at = bisect.bisect_right(versions, order(split(package_key)[0], running),
                             key=lambda row: row[0])
    releases = state.releases[package_key] if versions else {}
    return [(o, t) for o, t in versions[at:] if not releases[o].yanked]


def _eligible(state, day: int):
    w = day % 7
    return [d for d in state.deployments.values() if w in d.windows and not d.frozen(day)]


def _upgrade(deployment_id: str, package_key: str, text: str) -> dict:
    ecosystem, package = split(package_key)
    return {"deployment_id": deployment_id, "ecosystem": ecosystem, "package": package,
            "version": text}


# ---- the starting policy ---------------------------------------------------------------------

def start_policy(state, day: int, slots: int) -> list[dict]:
    ranked = []
    for dep in _eligible(state, day):
        for advisory_id, e in dep.exposures.items():
            advisory = state.advisories[advisory_id]
            w = weight(dep.criticality, advisory.severity, advisory.exploited_day, day,
                       e["fix_by"])
            ranked.append((-w, dep.deployment_id, advisory_id))
    ranked.sort()
    upgrades, done, groups, used = [], set(), set(), 0
    for _, deployment_id, advisory_id in ranked:
        dep = state.deployments[deployment_id]
        e = dep.exposures[advisory_id]
        package_key = e["key"]
        if (deployment_id, package_key) in done:
            continue
        advisory = state.advisories[advisory_id]
        plain = split(package_key)[0] == "plain"
        for ordered, text in _targets(state, package_key, dep.packages[package_key]):
            if inside(ordered, advisory.parsed):
                continue
            extra = 1 if plain or (package_key, ordered) not in groups else 0
            if used + extra > slots:
                continue
            used += extra
            if not plain:
                groups.add((package_key, ordered))
            done.add((deployment_id, package_key))
            upgrades.append(_upgrade(deployment_id, package_key, text))
            break
    return upgrades


# ---- improved ----------------------------------------------------------------------------------

def _gap(windows: list, day: int) -> int:
    """Days from `day` to the deployment's next window after it (1 to 7)."""
    w = day % 7
    return min(((x - w - 1) % 7) + 1 for x in windows)


def _expected(base: int, advisory, due: int, day: int, span: int) -> float:
    """Expected sum of an exposure's weight over days day .. day+span-1, taking an advisory
    not yet exploited as exploited with its likelihood (§7) over the span."""
    if advisory.exploited_day is not None and advisory.exploited_day <= day:
        factor = 10.0
    else:
        factor = 1.0 + 9.0 * advisory.likelihood / 1000.0
    late = max(0, min(span, day + span - 1 - due))        # days of the span after fix_by
    return base * factor * ((span - late) + 5.0 * late)


class _Covers:
    """Which advisories cover each released version of a package; cached per package until a
    release or an advisory of that package arrives."""

    def __init__(self, state):
        self.state = state
        self.cache: dict[str, tuple] = {}

    def of(self, package_key: str) -> dict:
        state = self.state
        sig = (len(state.versions.get(package_key, ())),
               len(state.by_package.get(package_key, ())))
        hit = self.cache.get(package_key)
        if hit is not None and hit[0] == sig:
            return hit[1]
        ids = state.by_package.get(package_key, ())
        table = {}
        for ordered, _ in state.versions.get(package_key, ()):
            table[ordered] = frozenset(a for a in ids
                                       if inside(ordered, state.advisories[a].parsed))
        self.cache[package_key] = (sig, table)
        return table


_COVERS: dict[int, _Covers] = {}


def _covers(state) -> _Covers:
    found = _COVERS.get(id(state))
    if found is None or found.state is not state:
        _COVERS.clear()
        found = _COVERS[id(state)] = _Covers(state)
    return found


def _candidates(state, day: int) -> dict:
    """package key -> [(deployment_id, {order: (net value, text)})] for every deployment and
    package an allowed upgrade could fix today; only versions that close something."""
    covers = _covers(state)
    found: dict[str, list] = {}
    for dep in _eligible(state, day):
        if not dep.exposures:
            continue
        span = HORIZON + max(1, int(round(GAP_SCALE * _gap(dep.windows, day))))
        by_package: dict[str, list] = {}
        for advisory_id, e in dep.exposures.items():
            by_package.setdefault(e["key"], []).append(advisory_id)
        for package_key, open_ids in by_package.items():
            targets = _targets(state, package_key, dep.packages[package_key])
            if not targets:
                continue
            table = covers.of(package_key)
            open_set = frozenset(open_ids)
            values = {}
            for a in open_ids:
                advisory = state.advisories[a]
                values[a] = _expected(dep.criticality * advisory.severity, advisory,
                                      dep.exposures[a]["fix_by"], day, span)
            options = {}
            for ordered, text in targets:
                cover = table[ordered]
                closed = open_set - cover
                if not closed:
                    continue
                net = sum(values[a] for a in closed)
                for a in cover - open_set:
                    advisory = state.advisories[a]
                    net -= _expected(dep.criticality * advisory.severity, advisory,
                                     fix_by(day, advisory.severity), day, span)
                options[ordered] = (net, text)
            if options:
                found.setdefault(package_key, []).append((dep.deployment_id, options))
    return found


def _best(options: dict) -> tuple:
    """The option with the highest net value; on a tie the newest version."""
    ordered = max(options, key=lambda o: (options[o][0], o))
    return ordered, options[ordered]


def _items(package_key: str, cands: list) -> list:
    """Slot-sized items for one package: (value, package key, version order, [(deployment,
    text)])."""
    items = []
    if split(package_key)[0] == "plain":
        for deployment_id, options in cands:
            ordered, (net, text) = _best(options)
            items.append((net, package_key, ordered, [(deployment_id, text)]))
        return items
    remaining = list(cands)
    while remaining:
        totals: dict = {}
        for _, options in remaining:
            for ordered, (net, _) in options.items():
                if net > 0:
                    totals[ordered] = totals.get(ordered, 0.0) + net
        if not totals:
            for deployment_id, options in remaining:
                ordered, (net, text) = _best(options)
                items.append((net, package_key, ordered, [(deployment_id, text)]))
            break
        ordered = max(totals, key=lambda o: (totals[o], o))
        members, rest = [], []
        for deployment_id, options in remaining:
            chosen = options.get(ordered)
            if chosen is not None and chosen[0] > 0:
                members.append((deployment_id, chosen[1]))
            else:
                rest.append((deployment_id, options))
        items.append((totals[ordered], package_key, ordered, members))
        remaining = rest
    return items


def improved(state, day: int, slots: int) -> list[dict]:
    cands = _candidates(state, day)
    items = []
    for package_key in sorted(cands):
        items.extend(_items(package_key, cands[package_key]))
    items.sort(key=lambda item: (-item[0], item[1], item[2], item[3][0][0]))
    chosen, done, groups, used = [], set(), {}, 0
    for _, package_key, ordered, members in items:
        plain = split(package_key)[0] == "plain"
        extra = 1 if plain or ordered not in groups.get(package_key, ()) else 0
        if used + extra > slots:
            continue
        used += extra
        if not plain:
            groups.setdefault(package_key, set()).add(ordered)
        for deployment_id, text in members:
            done.add((deployment_id, package_key))
            chosen.append(_upgrade(deployment_id, package_key, text))
    # Upgrades to a version already in the plan take no further slot: add each that helps.
    for package_key, taken in groups.items():
        for deployment_id, options in cands[package_key]:
            if (deployment_id, package_key) in done:
                continue
            fits = [(options[o][0], o) for o in taken if o in options and options[o][0] > 0]
            if fits:
                _, ordered = max(fits)
                done.add((deployment_id, package_key))
                chosen.append(_upgrade(deployment_id, package_key, options[ordered][1]))
    return chosen
