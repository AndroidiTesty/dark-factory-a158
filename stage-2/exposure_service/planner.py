"""Daily patch plans (stage 1 §10, §14; stage 2 "Plans" and "A starting policy").

A package is its ecosystem and name (`pk` = "<ecosystem>/<name>"). Upgrades of one non-plain
package to the same version share a slot; every plain upgrade takes its own. A deployment is
plannable on a day in its windows on which it is not frozen; targets are released versions
that are not yanked, newer than the one running.

`baseline` is the stage-2 starting policy (`baseline_reference` is its literal form, kept for
the tests). `better` is the shipped planner: it values each (deployment, package) per target
version, then buys slots greedily for whole groups (one non-plain package at one version
across every deployment that gains from it) or single plain upgrades.
"""
from __future__ import annotations

import heapq
import math

HORIZON = 7      # days of expected weight a fix today is credited with (one week of windows)


def _core():
    from . import core  # local import: core imports this module
    return core


def plannable(state, did: str, day: int) -> bool:
    return day % 7 in state.deployments[did]["windows"] and not state.frozen(did, day)


def _avail(state, pk: str) -> list:
    """Released, not yanked versions of `pk`, oldest first: [(key, text as released)]."""
    gone = state.yanked.get(pk)
    rel = state.releases.get(pk, ())
    return [r for r in rel if r[0] not in gone] if gone else list(rel)


def _closers(state, pk: str, rv: tuple, aid: str) -> list:
    core = _core()
    ranges = state.adv_ranges[aid]
    return [(k, t) for k, t in _avail(state, pk) if k > rv and not core.inside(k, ranges)]


def _cost(pk: str, k, groups: set) -> int:
    return 0 if not pk.startswith("plain/") and (pk, k) in groups else 1


def _upgrade(did: str, pk: str, text: str) -> dict:
    eco, _, name = pk.partition("/")
    return {"deployment_id": did, "ecosystem": eco, "package": name, "version": text}


def _sevx(state, aid: str, day: int) -> int:
    adv = state.advisories[aid]
    ex = adv["exploited_day"] is not None and adv["exploited_day"] <= day
    return adv["severity"] * (10 if ex else 1)


# ---------------------------------------------------------------- the starting policy

def baseline_reference(state, day: int, slots: int) -> list:
    """The stage-2 starting policy as literally written: rank every candidate exposure, walk
    the whole list, each time taking the oldest closing version that keeps the plan within
    `slots` slots."""
    core = _core()
    candidates = []
    for (did, aid), e in state.exposures.items():
        if not plannable(state, did, day):
            continue
        pk = e["package"]
        running = state.deployments[did]["packages"][pk]
        closers = _closers(state, pk, core.vkey(pk, running), aid)
        if not closers:
            continue
        w = state.deployments[did]["criticality"] * _sevx(state, aid, day) * \
            (5 if day > e["fix_by"] else 1)
        candidates.append((-w, did, aid, pk, closers))
    candidates.sort(key=lambda c: c[:3])
    used, groups, done, upgrades = 0, set(), set(), []
    for _, did, aid, pk, closers in candidates:
        if (did, pk) in done:
            continue
        for k, text in closers:
            cost = _cost(pk, k, groups)
            if used + cost <= slots:
                break
        else:
            continue
        done.add((did, pk))
        used += cost
        if not pk.startswith("plain/"):
            groups.add((pk, k))
        upgrades.append(_upgrade(did, pk, text))
    return upgrades


def _classes(state, pk: str, running: str) -> list:
    """The exposures any deployment running `pk` at `running` has (stage 1 §1 rule 2) that
    some available release closes: [(severity x exploit factor, aid, closers)] sorted by the
    first descending, then the id. Cached per package; releases, advisories, yanks and
    exploit flags on the package clear it."""
    core = _core()
    cache = state.class_cache.setdefault(pk, {})
    got = cache.get(running)
    if got is not None:
        return got
    rv = core.vkey(pk, running)
    got = []
    for aid in state.adv_by_pkg.get(pk, ()):
        if not core.inside(rv, state.adv_ranges[aid]):
            continue
        closers = _closers(state, pk, rv, aid)
        if closers:
            adv = state.advisories[aid]
            got.append((adv["severity"] * (10 if adv["exploited_day"] is not None else 1),
                        aid, closers))
    got.sort(key=lambda r: (-r[0], r[1]))
    cache[running] = got
    return got


def _ranked(state, did: str, pk: str, classes: list, day: int) -> list:
    """The pair's candidate exposures in rank order: [(weight, aid, closers)]."""
    fix = state.pair_fix[(did, pk)]
    if min(fix.values()) >= day:
        return [(sevx, aid, closers) for sevx, aid, closers in classes]
    rows = [(sevx * (5 if day > fix[aid] else 1), aid, closers) for sevx, aid, closers in classes]
    rows.sort(key=lambda r: (-r[0], r[1]))
    return rows


def baseline(state, day: int, slots: int) -> list:
    """The stage-2 starting policy. While slots remain, the first time the walk meets a
    (deployment, package) it upgrades it (any closer fits), so each pair is ranked by its
    top exposure. Once the slots are spent, only versions already planned for a non-plain
    package fit; pairs no longer compete, so each remaining pair takes its first exposure
    that such a version closes."""
    pairs = []       # (-crit*weight, did, aid, pk, crit, ranked)
    for did in state.sorted_deps():
        dep = state.deployments[did]
        if not state.by_dep[did] or not plannable(state, did, day):
            continue
        crit = dep["criticality"]
        for pk, running in dep["packages"].items():
            if (did, pk) not in state.pair_fix:
                continue
            classes = _classes(state, pk, running)
            if not classes:
                continue
            ranked = _ranked(state, did, pk, classes, day)
            pairs.append((-crit * ranked[0][0], did, ranked[0][1], pk, crit, ranked))
    pairs.sort(key=lambda p: p[:3])
    used, groups, upgrades = 0, set(), []
    i = 0
    while i < len(pairs) and used < slots:
        _, did, _, pk, _, ranked = pairs[i]
        k, text = ranked[0][2][0]                      # oldest closer of the top exposure
        used += _cost(pk, k, groups)
        if not pk.startswith("plain/"):
            groups.add((pk, k))
        upgrades.append(_upgrade(did, pk, text))
        i += 1
    if not groups:
        return upgrades
    later = []
    for _, did, _, pk, crit, ranked in pairs[i:]:
        if pk.startswith("plain/"):
            continue
        for w, aid, closers in ranked:
            hit = next(((k, t) for k, t in closers if (pk, k) in groups), None)
            if hit is not None:
                later.append(((-crit * w, did, aid), _upgrade(did, pk, hit[1])))
                break
    later.sort(key=lambda r: r[0])
    return upgrades + [u for _, u in later]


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


def _targets(state, pk: str, running: str, open_aids: tuple) -> list:
    """For each available version newer than `running` that closes at least one of
    `open_aids`: (key, text, closed aids, aids of other advisories it falls in). Cached per
    package; releases, advisories and yanks on the package clear it."""
    core = _core()
    cache = state.target_cache.setdefault(pk, {})
    ckey = (running, open_aids)
    got = cache.get(ckey)
    if got is not None:
        return got
    rv = core.vkey(pk, running)
    open_set = set(open_aids)
    others = [a for a in state.adv_by_pkg.get(pk, ()) if a not in open_set]
    got = []
    for k, text in _avail(state, pk):
        if k <= rv:
            continue
        closed = tuple(a for a in open_aids if not core.inside(k, state.adv_ranges[a]))
        if not closed:
            continue
        opened = tuple(a for a in others if core.inside(k, state.adv_ranges[a]))
        got.append((k, text, closed, opened))
    cache[ckey] = got
    return got


def _gains(state, days: _Day, day: int, crit: int, pk: str, running: str,
           fix_bys: dict) -> list:
    """[(gain, key, text)] for each target of one (deployment, package)."""
    core = _core()
    targets = _targets(state, pk, running, tuple(sorted(fix_bys)))
    if not targets:
        return []
    vals = {a: days.value(crit, a, f) for a, f in fix_bys.items()}
    out = []
    for k, text, closed, opened in targets:
        gain = sum(vals[a] for a in closed)
        for a in opened:
            gain -= days.value(crit, a, day + core.fix_by_delta(state.advisories[a]["severity"]))
        out.append((gain, k, text))
    return out


def _pair_gains(state, day: int, share: bool = True) -> dict:
    """(did, pk) -> [(gain, key, text)] for every plannable pair with a closing target."""
    days = _Day(state, day)
    shared: dict = {}
    out = {}
    pair_fix = state.pair_fix
    for did in state.sorted_deps():
        dep = state.deployments[did]
        if not state.by_dep[did] or not plannable(state, did, day):
            continue
        crit = dep["criticality"]
        for pk, running in dep["packages"].items():
            fix_bys = pair_fix.get((did, pk))
            if not fix_bys:
                continue
            # an exposure's value depends on its fix-by day only through the first day of
            # the horizon on which it is overdue; when that is the same for the whole pair,
            # gains are criticality x amounts shared by every deployment running this
            # package at this version (stage 1 §1 rule 2)
            lo, hi = min(fix_bys.values()), max(fix_bys.values())
            late_lo = min(HORIZON, max(0, lo - day + 1))
            late_hi = min(HORIZON, max(0, hi - day + 1))
            if share and late_lo == late_hi:
                key = (pk, running, late_lo)
                if key not in shared:
                    shared[key] = _gains(state, days, day, 1, pk, running,
                                         {a: day - 1 + late_lo for a in fix_bys})
                gains = [(crit * g, k, t) for g, k, t in shared[key]]
            else:
                gains = _gains(state, days, day, crit, pk, running, fix_bys)
            if gains:
                out[(did, pk)] = gains
    return out


def better(state, day: int, slots: int, share: bool = True) -> list:
    """The shipped planner; `share=False` computes every pair on its own (test reference)."""
    if slots == 0:
        return []
    pairs = _pair_gains(state, day, share)
    groups: dict = {}            # (pk, key) -> {pair: (gain, text)}, non-plain only
    heap = []
    for pair, gains in pairs.items():
        pk = pair[1]
        if pk.startswith("plain/"):
            g, k, text = max(gains, key=lambda r: (r[0], r[1]))
            if g > 0:
                heap.append((-g, 0, pair, (pk, k), text))
        else:
            for g, k, text in gains:
                if g > 0:
                    groups.setdefault((pk, k), {})[pair] = (g, text)
    for gkey, members in groups.items():
        heap.append((-sum(g for g, _ in members.values()), 1, gkey, gkey, None))
    heapq.heapify(heap)

    chosen: dict = {}            # pair -> (pk, key, text)
    taken: set = set()           # (pk, key) of non-plain groups in the plan
    used = 0
    while heap and used < slots:
        neg, kind, ident, gkey, text = heapq.heappop(heap)
        if kind == 0:
            if ident in chosen:
                continue
            chosen[ident] = (gkey[0], gkey[1], text)
            used += 1
            continue
        members = {p: m for p, m in groups[gkey].items() if p not in chosen}
        value = sum(g for g, _ in members.values())
        if value <= 0:
            continue
        if heap and value < -heap[0][0] - 1e-9:
            heapq.heappush(heap, (-value, 1, ident, gkey, None))   # stale: re-rank
            continue
        taken.add(gkey)
        used += 1
        for p, (_, t) in members.items():
            chosen[p] = (gkey[0], gkey[1], t)

    # free riders: a pair not yet planned joins a planned group of its package if it gains
    for pair, gains in pairs.items():
        if pair in chosen or pair[1].startswith("plain/"):
            continue
        best = max(((g, k, t) for g, k, t in gains if (pair[1], k) in taken and g > 0),
                   default=None, key=lambda r: (r[0], r[1]))
        if best is not None:
            chosen[pair] = (pair[1], best[1], best[2])

    # rule 4: while slots remain, every pair that some upgrade would close something on
    # gets one, even at a loss (best target, sharing a planned group when possible)
    if used < slots:
        rest = []
        for pair, gains in pairs.items():
            if pair in chosen:
                continue
            g, k, t = max(gains, key=lambda r: (r[0], (pair[1], r[1]) in taken, r[1]))
            rest.append((-g, pair, k, t))
        rest.sort(key=lambda r: (r[0], r[1]))
        for _, pair, k, t in rest:
            pk = pair[1]
            cost = _cost(pk, k, taken)
            if used + cost > slots:
                free = [(g, kk, tt) for g, kk, tt in pairs[pair] if (pk, kk) in taken]
                if not free:
                    continue
                _, k, t = max(free, key=lambda r: (r[0], r[1]))
                cost = 0
            chosen[pair] = (pk, k, t)
            used += cost
            if not pk.startswith("plain/"):
                taken.add((pk, k))
    return [_upgrade(did, pk, t) for (did, _), (pk, _, t) in sorted(chosen.items())]


def plan(state, day: int, slots: int, mode: str = "default") -> list:
    if mode == "baseline":
        return baseline(state, day, slots)
    return better(state, day, slots)
