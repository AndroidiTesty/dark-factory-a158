"""Daily patch plans (stage 1 §10, §14; stage 2 "Plans"; stage 3 "Plans", "A starting policy").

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
import time

HORIZON = 7      # days of expected weight a fix today is credited with (one week of windows)


def _core():
    from . import core  # local import: core imports this module
    return core


def _INSIDE(v, ranges):  # noqa: N802  (the range test of core, bound on first use)
    global _INSIDE  # pylint: disable=global-statement
    _INSIDE = _core().inside
    return _INSIDE(v, ranges)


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
        if state.advisories[aid].get("withdrawn_day") is not None or \
                not core.inside(rv, state.adv_ranges[aid]):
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
    others = [a for a in state.adv_by_pkg.get(pk, ()) if a not in open_set
              and state.advisories[a].get("withdrawn_day") is None]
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
            if fix_bys and state.accepts:
                # stage 4: an exposure accepted on the plan's day weighs nothing
                fix_bys = {a: f for a, f in fix_bys.items()
                           if not state.accepted_on(did, a, day)}
            if not fix_bys:
                continue
            # an exposure's value depends on its fix-by day only through the first day of
            # the horizon on which it is overdue; gains are criticality x amounts shared by
            # every deployment running this package at this version (stage 1 §1 rule 2)
            # whose exposures have the same such days
            if share:
                late = tuple(sorted((a, min(HORIZON, max(0, f - day + 1)))
                                    for a, f in fix_bys.items()))
                key = (pk, running, late)
                if key not in shared:
                    shared[key] = _gains(state, days, day, 1, pk, running,
                                         {a: day - 1 + lf for a, lf in late})
                gains = [(crit * g, k, t) for g, k, t in shared[key]]
            else:
                gains = _gains(state, days, day, crit, pk, running, fix_bys)
            if gains:
                out[(did, pk)] = gains
    return out


def pk_only_new(extra: dict, mine: dict) -> bool:
    return next(iter(extra)) not in mine


class _Plan:
    """A plan being built: upgrades per deployment, the non-plain (package, version) groups
    that already hold a slot, and the slots used. `valid` is rule 3 with requirements
    (stage 3): after a deployment's upgrades are carried out together, every requirement of
    an upgraded package holds, and so does every requirement on an upgraded package."""

    def __init__(self, state, day: int, slots: int):
        self.state, self.day, self.slots = state, day, slots
        self.ups: dict = {}          # did -> {pk: (key, text)}
        self.groups: set = set()
        self.used = 0
        self._running: dict = {}     # did -> {pk: key}
        self._rev: dict = {}         # did -> {dep pk: [(holder pk, ranges)]}
        self._bcache: dict = {}      # (did, upgrades planned for it, extra) -> broken()
        self._sig: dict = {}
        self._sigs: dict = {}
        self.order: list = []        # (did, pk) in the order added

    def running(self, did: str) -> dict:
        got = self._running.get(did)
        if got is None:
            core = _core()
            got = self._running[did] = {pk: core.vkey(pk, v) for pk, v in
                                        self.state.deployments[did]["packages"].items()}
        return got

    def sig(self, did: str) -> int:
        """A number shared by deployments that run exactly the same versions."""
        got = self._sig.get(did)
        if got is None:
            key = tuple(sorted(self.running(did).items()))
            got = self._sig[did] = self._sigs.setdefault(key, len(self._sigs))
        return got

    def rev(self, did: str) -> dict:
        got = self._rev.get(did)
        if got is None:
            got = {}
            reqs = self.state.release_reqs
            for holder, k in self.running(did).items():
                for dep, rng in reqs.get(holder, {}).get(k, ()):
                    got.setdefault(dep, []).append((holder, rng))
            self._rev[did] = got
        return got

    def cost(self, extra: dict) -> int:
        new_groups = set()
        n = 0
        for pk, (k, _) in extra.items():
            if pk.startswith("plain/"):
                n += 1
            elif (pk, k) not in self.groups and (pk, k) not in new_groups:
                new_groups.add((pk, k))
                n += 1
        return n

    def broken(self, did: str, extra: dict):
        """The first requirement on or of an upgraded package that would not hold once the
        deployment's planned upgrades and `extra` are carried out: (holder, dep, ranges), or
        None. Remembered until the deployment's planned upgrades change (they only grow)."""
        mine = self.ups.get(did, {})
        moved = frozenset((p, kt[0]) for p, kt in extra.items())
        # with nothing planned yet, deployments running the same versions answer the same
        ckey = (did, len(mine), moved) if mine else ("same", self.sig(did), moved)
        got = self._bcache.get(ckey, self)
        if got is self:
            got = self._bcache[ckey] = self._broken(did, mine, extra)
        return got

    def _broken(self, did: str, mine: dict, extra: dict):
        reqs = self.state.release_reqs
        if len(extra) == 1 and pk_only_new(extra, mine):
            # one more upgrade on top of a set already allowed: only requirements of the
            # moved package and requirements on it change (the plan only holds allowed sets)
            (pk, (k, _)), = extra.items()
            own = reqs.get(pk)
            own = own.get(k, ()) if own else ()
            holders = self.rev(did).get(pk, ())
            if not own and not holders and not mine:
                return None
            running = self.running(did)
            for dep, rng in own:
                m = mine.get(dep)
                v = m[0] if m is not None else running.get(dep)
                if v is None or not _INSIDE(v, rng):
                    return pk, dep, rng
            for holder, rng in holders:
                if holder not in mine and not _INSIDE(k, rng):
                    return holder, pk, rng
            for holder, (hk, _) in mine.items():
                h = reqs.get(holder)
                for dep, rng in (h.get(hk, ()) if h else ()):
                    if dep == pk and not _INSIDE(k, rng):
                        return holder, pk, rng
            return None
        core = _core()
        moved = {**mine, **extra}
        running = self.running(did)
        reqs = self.state.release_reqs

        def at(pk):
            m = moved.get(pk)
            return m[0] if m is not None else running.get(pk)

        for pk in sorted(moved):
            for dep, rng in reqs.get(pk, {}).get(moved[pk][0], ()):
                v = at(dep)
                if v is None or not core.inside(v, rng):
                    return pk, dep, rng
        rev = self.rev(did)
        for dep in sorted(moved):
            for holder, rng in rev.get(dep, ()):
                if holder in moved:
                    continue            # its new release's requirements were checked above
                if not core.inside(moved[dep][0], rng):
                    return holder, dep, rng
        return None

    def add(self, did: str, extra: dict) -> None:
        self.used += self.cost(extra)
        mine = self.ups.setdefault(did, {})
        for pk, kt in sorted(extra.items()):
            mine[pk] = kt
            self.order.append((did, pk))
            if not pk.startswith("plain/"):
                self.groups.add((pk, kt[0]))

    def upgrades(self) -> list:
        return [_upgrade(did, pk, self.ups[did][pk][1]) for did, pk in self.order]


def _candidates(state, day: int, plan=None) -> list:
    """The starting policy's list: open exposures on deployments plannable today that some
    available newer release would close, ranked by weight, then deployment, then advisory:
    [(did, aid, pk, closers)]."""
    rows = []
    # with every slot taken, only upgrades to versions already planned (shared slots) fit,
    # and the planned groups cannot grow any more
    full = None
    if plan is not None and plan.used >= plan.slots:
        full = {pk for pk, _ in plan.groups}
    for did in state.sorted_deps():
        dep = state.deployments[did]
        if not state.by_dep[did] or not plannable(state, did, day):
            continue
        crit = dep["criticality"]
        planned = plan.ups.get(did, ()) if plan is not None else ()
        for pk, running in dep["packages"].items():
            fix = state.pair_fix.get((did, pk))
            if not fix or pk in planned:
                continue        # a planned pair is skipped by every walk anyway
            if full is not None and pk not in full:
                continue        # no slot left and no planned version of it to share
            for sevx, aid, closers in _classes(state, pk, running):
                if aid not in fix or (state.accepts and state.accepted_on(did, aid, day)):
                    continue        # stage 4: accepted on the plan's day, left off the list
                w = crit * sevx * (5 if day > fix[aid] else 1)
                rows.append((-w, did, aid, pk, closers))
    rows.sort(key=lambda r: r[:3])
    return [r[1:] for r in rows]


MAX_SET_STATES = 3000      # search budget per exposure for a set of upgrades


def _find_set(plan: _Plan, did: str, pk: str, closers: list):
    """A set of upgrades of `did` with the fewest upgrades that rule 3 lets join `plan`
    together and that moves `pk` to one of `closers`, or None. Breadth first: a broken
    requirement can only be mended by moving the required package into its range or the
    requiring package to another release, so those are the only branches."""
    state = plan.state
    core = _core()
    mine = plan.ups.get(did, {})
    running = plan.running(did)
    room = plan.slots - plan.used

    def newer(p):
        if p in mine or p not in running:
            return []
        rv = running[p]
        return [(k, t) for k, t in _avail(state, p) if k > rv]

    level = [{pk: kt} for kt in closers]
    seen = set()
    states = 0
    while level:
        nxt = []
        for chosen in level:
            sig = frozenset((p, kt[0]) for p, kt in chosen.items())
            if sig in seen:
                continue
            seen.add(sig)
            states += 1
            if states > MAX_SET_STATES:
                return None
            if plan.cost(chosen) > room:
                continue
            problem = plan.broken(did, chosen)
            if problem is None:
                return chosen
            holder, dep, rng = problem
            if dep not in chosen:
                for kt in newer(dep):
                    if core.inside(kt[0], rng):
                        nxt.append({**chosen, dep: kt})
            if holder not in chosen:
                for kt in newer(holder):
                    nxt.append({**chosen, holder: kt})
        level = nxt
    return None


def _complete(plan: _Plan, cands: list, memo: bool = True) -> None:
    """The stage-3 starting policy's loop, from whatever `plan` holds: walk the list adding
    single upgrades (the oldest closing version rule 3 and the slots allow), walk again
    after any addition, and when a walk adds nothing add the smallest allowed set of
    upgrades for the first exposure that has one; stop when there is none. A failed try
    is remembered until the deployment's planned upgrades or the planned groups change,
    the only things that could make it succeed (slots only shrink)."""
    walk_fail: dict = {}
    set_fail: dict = {}

    def sig(did):
        return (len(plan.ups.get(did, ())), len(plan.groups))

    while True:
        added = False
        for i, (did, aid, pk, closers) in enumerate(cands):
            if pk in plan.ups.get(did, ()):
                continue
            if memo and walk_fail.get(i) == sig(did):
                continue
            for kt in closers:
                extra = {pk: kt}
                if plan.used + plan.cost(extra) <= plan.slots and \
                        plan.broken(did, extra) is None:
                    plan.add(did, extra)
                    added = True
                    break
            else:
                walk_fail[i] = sig(did)
        if added:
            continue
        for i, (did, aid, pk, closers) in enumerate(cands):
            if pk in plan.ups.get(did, ()):
                continue
            if memo and set_fail.get(i) == sig(did):
                continue
            found = _find_set(plan, did, pk, closers)
            if found:
                plan.add(did, found)
                break
            set_fail[i] = sig(did)
        else:
            return


def baseline(state, day: int, slots: int, memo: bool = True) -> list:
    """The stage-3 starting policy (`memo=False`: without remembering failed tries, the
    reference the tests compare against)."""
    plan = _Plan(state, day, slots)
    _complete(plan, _candidates(state, day), memo)
    return plan.upgrades()


SET_OPTIONS = 400          # blocked (deployment, package) targets tried as sets per plan
SET_SECONDS = 0.12         # and at most this long: a plan is answered within 1 s (§2)


def better(state, day: int, slots: int, share: bool = True) -> list:
    """The shipped planner. Options are valued by the expected weight they remove over the
    next HORIZON days and bought greedily by value per slot:
    - a single plain upgrade;
    - a group: one non-plain package at one version, across every deployment that gains
      from it and whose requirements allow it on its own (one slot together);
    - a set: the fewest upgrades of one deployment that let a requirement-blocked fix go in
      (rule 3), valued by every member's gain.
    Each acceptance re-checks rule 3 against what the plan already holds. Pairs that gain
    then join groups already bought, and the starting policy's loop finishes the plan, which
    adds the sets rule 4 asks for while slots remain."""
    plan = _Plan(state, day, slots)
    pairs = _pair_gains(state, day, share) if slots else {}
    groups: dict = {}            # (pk, key) -> {pair: (gain, text)}, non-plain only
    heap = []
    blocked = []                 # (gain, did, pk, key, text) blocked by requirements alone
    for pair, gains in pairs.items():
        did, pk = pair
        ok, bad = [], []
        for r in gains:
            (ok if plan.broken(did, {pk: (r[1], r[2])}) is None else bad).append(r)
        best_ok = max(ok, key=lambda r: (r[0], r[1])) if ok else None
        for g, k, t in bad:
            if g > 0 and (best_ok is None or g > best_ok[0]):
                blocked.append((g, did, pk, k, t))
        if pk.startswith("plain/"):
            if best_ok is not None and best_ok[0] > 0:
                heap.append((-best_ok[0], 0, pair, (pk, best_ok[1]), best_ok[2]))
        else:
            for g, k, t in ok:
                if g > 0:
                    groups.setdefault((pk, k), {})[pair] = (g, t)
    for gkey, members in groups.items():
        heap.append((-sum(g for g, _ in members.values()), 1, gkey, gkey, None))
    # sets for the most valuable blocked fixes
    blocked.sort(key=lambda b: -b[0])
    tried: set = set()
    same: dict = {}              # deployments running the same versions get the same sets
    deadline = time.perf_counter() + SET_SECONDS
    for g, did, pk, k, t in blocked[:SET_OPTIONS]:
        if (did, pk) in tried:
            continue
        if time.perf_counter() > deadline:
            break
        skey = (pk, k, plan.sig(did))
        if skey not in same:
            same[skey] = _find_set(plan, did, pk, [(k, t)])
        found = same[skey]
        if not found:
            continue
        tried.add((did, pk))
        value = g
        for opk, (ok_, _) in found.items():
            if opk != pk:
                value += max((og for og, kk, _ in pairs.get((did, opk), ()) if kk == ok_),
                             default=0.0)
        cost = max(1, plan.cost(found))
        if value > 0:
            heap.append((-value / cost, 2, (did, pk), found, value))
    heapq.heapify(heap)
    taken_pairs: set = set()

    def fits(did, pk, k, text):
        return pk not in plan.ups.get(did, ()) and plan.broken(did, {pk: (k, text)}) is None

    while heap and plan.used < slots:
        _, kind, ident, gkey, text = heapq.heappop(heap)
        if kind == 0:
            did, pk = ident
            if ident in taken_pairs or not fits(did, pk, gkey[1], text):
                continue
            plan.add(did, {pk: (gkey[1], text)})
            taken_pairs.add(ident)
            continue
        if kind == 2:
            did, found = ident[0], gkey
            if any((did, p) in taken_pairs or p in plan.ups.get(did, ()) for p in found):
                continue
            if plan.used + plan.cost(found) > slots or plan.broken(did, found) is not None:
                continue
            plan.add(did, found)
            for p in found:
                taken_pairs.add((did, p))
            continue
        members = {p: m for p, m in groups[gkey].items() if p not in taken_pairs}
        value = sum(g for g, _ in members.values())
        if value <= 0:
            continue
        if heap and value < -heap[0][0] - 1e-9:
            heapq.heappush(heap, (-value, 1, ident, gkey, None))   # stale: re-rank
            continue
        if gkey not in plan.groups and plan.used + 1 > slots:
            continue
        for (did, pk), (_, t) in sorted(members.items(), key=lambda m: -m[1][0]):
            if fits(did, pk, gkey[1], t):
                plan.add(did, {pk: (gkey[1], t)})
                taken_pairs.add((did, pk))
    # free riders: a pair that gains joins a group already in the plan
    for pair, gains in pairs.items():
        did, pk = pair
        if pair in taken_pairs or pk.startswith("plain/"):
            continue
        for g, k, t in sorted(gains, key=lambda r: (-r[0], r[1])):
            if g > 0 and (pk, k) in plan.groups and fits(did, pk, k, t):
                plan.add(did, {pk: (k, t)})
                taken_pairs.add(pair)
                break
    _complete(plan, _candidates(state, day, plan))
    return plan.upgrades()


def plan(state, day: int, slots: int, mode: str = "default") -> list:
    if mode == "baseline":
        return baseline(state, day, slots)
    return better(state, day, slots)
