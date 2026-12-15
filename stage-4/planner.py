"""Plans (§10, as stages 2 and 3 amend it): the starting policy and the default, improved planner.

Rule 3: only deployments in a window on the plan's day and not frozen on it, only packages they
run, only released versions that are newer than the running one and not yanked, at most one
upgrade per deployment and package, at most `slots` slots (upgrades of one `wren`, `heron` or
`crane` package to the same version share one slot; each `plain` upgrade takes its own), and,
once a deployment's upgrades are carried out together, every requirement of an upgraded package
holds and so does every requirement on one.
Rule 4: fewer than `slots` slots only when no set of upgrades of one deployment that rule 3
allows to be added together would close an open exposure.

A set that rule 3 allows is found by repair: start from the upgrade that closes the exposure;
while some requirement on or of a moved package does not hold, either move the required package
to a newer release inside the requirement's range, or move the requiring package to a newer
release. Every allowed set containing the start is reachable this way (the broken requirement
must be mended by moving one of its two ends, and each end moves at most once), so an
exhaustive search decides rule 4.

The improved planner values each candidate set by the expected weight it removes over the days
until the deployment's next window plus a horizon, net of exposures its new versions would
open, counting overdue (x5) and, for an advisory not yet exploited, its likelihood (§7, per
mille) as the chance it is exploited (x10) over that span. Candidates that move the same
packages to the same versions share their slots across deployments, so they are grouped, and
groups are taken by value per slot. Spare slots then go to any further set that closes
something (rule 4), and finally every upgrade to a version already in the plan that helps its
deployment is added, since it costs no slot.
"""
from __future__ import annotations

import bisect
import heapq
import os

from rules import fix_by, inside, order, split, weight

HORIZON = int(os.environ.get("EXPOSURE_HORIZON", "7"))
GAP_SCALE = float(os.environ.get("EXPOSURE_GAP_SCALE", "1.0"))
CANDIDATE_SET_LIMIT = 4        # the largest set the value phase builds for one exposure
REPAIRED_TARGETS = 3           # how many versions per package the value phase repairs
CANDIDATE_NODES = 40           # sets the value phase may try per repair (rule 4 is exhaustive)


def plan(state, day: int, slots: int, policy: str = "improved") -> list[dict]:
    if slots <= 0:
        return []
    planner = Planner(state, day, slots)
    if policy == "start":
        planner.start_policy()
    else:
        planner.improved()
    return planner.upgrades


def _gap(windows: list, day: int) -> int:
    w = day % 7
    return min(((x - w - 1) % 7) + 1 for x in windows)


def _expected(base: int, advisory, due: int, day: int, span: int) -> float:
    if advisory.exploited_day is not None and advisory.exploited_day <= day:
        factor = 10.0
    else:
        factor = 1.0 + 9.0 * advisory.likelihood / 1000.0
    late = max(0, min(span, day + span - 1 - due))
    return base * factor * ((span - late) + 5.0 * late)


class Planner:  # pylint: disable=too-many-instance-attributes
    def __init__(self, state, day: int, slots: int):
        self.state, self.day, self.slots = state, day, slots
        w = day % 7
        self.eligible = [d for d in state.deployments.values()
                         if w in d.windows and not d.frozen(day)]
        self._until: dict = {}
        self.upgrades: list[dict] = []
        self.moved: dict[str, dict] = {}         # deployment -> {package key: (order, text)}
        self.groups: set = set()                 # (package key, order) of non-plain upgrades
        self.plain = 0
        self._targets: dict = {}
        self._covers: dict = {}
        self._info: dict = {}
        self._failed: set = set()
        self._closers: dict = {}
        self._allowed: dict = {}

    # ---- slots and rule 3 --------------------------------------------------------------

    def used(self) -> int:
        return len(self.groups) + self.plain

    def extra_cost(self, chosen: dict, members: int = 1) -> int:
        """Slots `chosen` ({package key: (order, text)}) adds on `members` deployments."""
        cost, seen = 0, set()
        for package_key, (ordered, _) in chosen.items():
            if split(package_key)[0] == "plain":
                cost += members
            elif (package_key, ordered) not in self.groups and (package_key, ordered) not in seen:
                seen.add((package_key, ordered))
                cost += 1
        return cost

    def targets(self, package_key: str, running: str) -> list:
        """Released, not yanked versions newer than `running`, oldest first: (order, text)."""
        hit = self._targets.get((package_key, running))
        if hit is None:
            state = self.state
            versions = state.versions.get(package_key, [])
            at = bisect.bisect_right(versions, order(split(package_key)[0], running),
                                     key=lambda row: row[0])
            releases = state.releases.get(package_key, {})
            hit = [(o, t) for o, t in versions[at:] if not releases[o].yanked]
            self._targets[(package_key, running)] = hit
        return hit

    def needs(self, package_key: str, ordered: tuple) -> list:
        found = self.state.release_of(package_key, ordered)
        return found.needs if found is not None else []

    def info(self, dep) -> tuple:
        """(running orders, {required key: [(holder, range)]}) of a deployment, for this plan."""
        hit = self._info.get(dep.deployment_id)
        if hit is None:
            orders = {k: order(split(k)[0], v) for k, v in dep.packages.items()}
            users: dict = {}
            for k, o in orders.items():
                for required, wanted in self.needs(k, o):
                    users.setdefault(required, []).append((k, wanted))
            hit = self._info[dep.deployment_id] = (orders, users)
        return hit

    def broken(self, dep, chosen: dict):
        """The first requirement on or of a package moved on `dep` (by the plan or `chosen`)
        that does not hold once they are carried out: (holder, required, range) or None."""
        planned = self.moved.get(dep.deployment_id)
        moves = {**planned, **chosen} if planned else chosen
        if not moves:
            return None
        orders, users = self.info(dep)

        def at(package_key):
            if package_key in moves:
                return moves[package_key][0]
            return orders.get(package_key)

        for package_key in sorted(moves):
            for required, wanted in self.needs(package_key, moves[package_key][0]):
                there = at(required)
                if there is None or not inside(there, [wanted]):
                    return package_key, required, wanted
        for required in sorted(moves):
            there = moves[required][0]
            for holder, wanted in users.get(required, ()):
                if holder in moves:
                    continue                 # checked above with its new release
                if not inside(there, [wanted]):
                    return holder, required, wanted
        return None

    def options(self, dep, chosen: dict, problem) -> list:
        holder, required, wanted = problem
        planned = self.moved.get(dep.deployment_id, {})
        found = []
        if required in dep.packages and required not in chosen and required not in planned:
            found += [(required, t) for t in self.targets(required, dep.packages[required])
                      if inside(t[0], [wanted])]
        if holder not in chosen and holder not in planned:
            found += [(holder, t) for t in self.targets(holder, dep.packages[holder])]
        return found

    def repair(self, dep, start: dict, limit: int | None = None, budget: int | None = None,
               nodes: int | None = None):
        """A set containing `start` that rule 3 allows with the plan, of at most `limit`
        upgrades and `budget` further slots, or None. Exhaustive within those bounds unless
        `nodes` caps how many sets it tries."""
        seen = set()

        def search(chosen):
            sig = frozenset(chosen.items())
            if sig in seen or (nodes is not None and len(seen) >= nodes):
                return None
            seen.add(sig)
            if limit is not None and len(chosen) > limit:
                return None
            if budget is not None and self.extra_cost(chosen) > budget:
                return None
            problem = self.broken(dep, chosen)
            if problem is None:
                return chosen
            for package_key, target in self.options(dep, chosen, problem):
                found = search({**chosen, package_key: target})
                if found is not None:
                    return found
            return None

        return search(dict(start))

    def allowed_set(self, dep, start: dict, budget: int, limit: int | None = None):
        """`repair` without a cap, remembering failures until the deployment's planned moves,
        the slots used or the shared groups change (any of which may make a set fit)."""
        planned = self.moved.get(dep.deployment_id, {})
        memo = (dep.deployment_id, tuple(sorted(start.items())), len(planned), self.used(),
                len(self.groups), budget, limit)
        if memo in self._failed:
            return None
        found = self.repair(dep, start, limit=limit, budget=budget)
        if found is None:
            self._failed.add(memo)
        return found

    def add(self, dep, chosen: dict) -> None:
        planned = self.moved.setdefault(dep.deployment_id, {})
        for package_key, (ordered, text) in chosen.items():
            planned[package_key] = (ordered, text)
            ecosystem, package = split(package_key)
            if ecosystem == "plain":
                self.plain += 1
            else:
                self.groups.add((package_key, ordered))
            self.upgrades.append({"deployment_id": dep.deployment_id, "ecosystem": ecosystem,
                                  "package": package, "version": text})

    def closers(self, dep, advisory_id: str) -> list:
        """Versions an upgrade of the exposure's package may move to that close it."""
        e = dep.exposures[advisory_id]
        advisory = self.state.advisories[advisory_id]
        return [t for t in self.targets(e["key"], dep.packages[e["key"]])
                if not inside(t[0], advisory.parsed)]

    def until(self, dep, advisory_id: str):
        """Stage 4: the `until` of an acceptance covering the plan's day, or None."""
        memo = (dep.deployment_id, advisory_id)
        if memo not in self._until:
            self._until[memo] = self.state.accepted_until(dep.deployment_id, advisory_id,
                                                          self.day)
        return self._until[memo]

    def owed(self, dep):
        """The open exposures of `dep` not accepted on the plan's day (rule 4 counts these)."""
        return [(a, e) for a, e in dep.exposures.items() if self.until(dep, a) is None]

    def open_left(self):
        """Open exposures on eligible deployments, not accepted on the plan's day, whose
        package the plan does not move yet."""
        for dep in self.eligible:
            planned = self.moved.get(dep.deployment_id, {})
            for advisory_id, e in self.owed(dep):
                if e["key"] not in planned:
                    yield dep, advisory_id

    # ---- the starting policy -----------------------------------------------------------

    def start_policy(self) -> None:
        state, day = self.state, self.day
        ranked = []
        for dep in self.eligible:
            for advisory_id, e in self.owed(dep):
                advisory = state.advisories[advisory_id]
                w = weight(dep.criticality, advisory.severity, advisory.exploited_day, day,
                           e["fix_by"])
                ranked.append((-w, dep.deployment_id, advisory_id))
        ranked.sort()
        listed = [(state.deployments[d], a) for _, d, a in ranked]
        while True:
            if self._walk(listed):
                continue
            if not self._fewest(listed):
                return

    def _walk(self, listed) -> bool:
        added = False
        closers = self._closers
        for dep, advisory_id in listed:
            package_key = dep.exposures[advisory_id]["key"]
            planned = self.moved.get(dep.deployment_id, {})
            if package_key in planned:
                continue
            found = closers.get((dep.deployment_id, advisory_id))
            if found is None:
                found = closers[(dep.deployment_id, advisory_id)] = self.closers(dep, advisory_id)
            for target in found:
                chosen = {package_key: target}
                if self.used() + self.extra_cost(chosen) > self.slots:
                    continue
                memo = (dep.deployment_id, package_key, target[0], len(planned))
                ok = self._allowed.get(memo)
                if ok is None:
                    ok = self._allowed[memo] = self.broken(dep, chosen) is None
                if ok:
                    self.add(dep, chosen)
                    added = True
                    break
        return added

    def _fewest(self, listed) -> bool:
        """Add, for the first listed exposure that some allowed set closes, such a set with
        the fewest upgrades."""
        budget = self.slots - self.used()
        for dep, advisory_id in listed:
            package_key = dep.exposures[advisory_id]["key"]
            if package_key in self.moved.get(dep.deployment_id, {}):
                continue
            starts = [{package_key: t} for t in self.closers(dep, advisory_id)]
            if not any(self.allowed_set(dep, s, budget) is not None for s in starts):
                continue
            size = 1
            while True:
                for start in starts:
                    found = self.allowed_set(dep, start, budget, limit=size)
                    if found is not None:
                        self.add(dep, found)
                        return True
                size += 1
        return False

    # ---- improved ----------------------------------------------------------------------

    def covers(self, package_key: str, ordered: tuple) -> frozenset:
        hit = self._covers.get((package_key, ordered))
        if hit is None:
            state = self.state
            hit = frozenset(a for a in state.by_package.get(package_key, ())
                            if inside(ordered, state.advisories[a].parsed))
            self._covers[(package_key, ordered)] = hit
        return hit

    def net(self, dep, chosen: dict, span: int) -> float:
        """Expected weight `chosen` removes from `dep` over `span` days, net of what it opens."""
        state, day, total = self.state, self.day, 0.0
        for package_key, (ordered, _) in chosen.items():
            running = dep.packages[package_key]
            now = self.covers(package_key, order(split(package_key)[0], running))
            then = self.covers(package_key, ordered)
            for a in sorted(now - then):       # a fixed order: float sums repeat exactly
                advisory = state.advisories[a]
                e = dep.exposures.get(a)
                due = e["fix_by"] if e is not None else fix_by(day, advisory.severity)
                value = _expected(dep.criticality * advisory.severity, advisory, due, day, span)
                accepted = self.until(dep, a) if e is not None else None
                if accepted is not None:      # weight 0 while accepted (stage 4)
                    value *= max(0, day + span - 1 - accepted) / span
                total += value
            for a in sorted(then - now):
                advisory = state.advisories[a]
                total -= _expected(dep.criticality * advisory.severity, advisory,
                                   fix_by(day, advisory.severity), day, span)
        return total

    def candidates(self) -> dict:
        """{signature: [(deployment, chosen, value)]}: for every deployment and exposed package,
        the allowed sets that close something there; a signature is the sorted moves."""
        found: dict = {}
        for dep in self.eligible:
            if not dep.exposures:
                continue
            span = HORIZON + max(1, int(round(GAP_SCALE * _gap(dep.windows, self.day))))
            exposed = {}
            for advisory_id, e in self.owed(dep):
                exposed.setdefault(e["key"], set()).add(advisory_id)
            for package_key, open_ids in exposed.items():
                running = dep.packages[package_key]
                targets = [t for t in self.targets(package_key, running)
                           if open_ids - self.covers(package_key, t[0])]
                repaired = 0
                for target in reversed(targets):            # newest first
                    chosen = {package_key: target}
                    if self.broken(dep, chosen) is not None:
                        if repaired >= REPAIRED_TARGETS:
                            continue
                        repaired += 1
                        chosen = self.repair(dep, chosen, limit=CANDIDATE_SET_LIMIT,
                                             nodes=CANDIDATE_NODES)
                        if chosen is None:
                            continue
                    signature = tuple(sorted((k, v[0]) for k, v in chosen.items()))
                    found.setdefault(signature, []).append(
                        (dep, chosen, self.net(dep, chosen, span)))
        return found

    def applicable(self, members: list) -> list:
        """The members whose deployment the plan does not yet move on any of their packages."""
        keep = []
        for member in members:
            planned = self.moved.get(member[0].deployment_id)
            if not planned or not any(k in planned for k in member[1]):
                keep.append(member)
        return keep

    def ratio(self, signature, members: list):
        """(value per slot, members still applicable, slots) of a group, or None when it no
        longer fits."""
        members = self.applicable(members)
        if not members:
            return None
        value = sum(v for _, _, v in members)
        chosen = members[0][1]
        cost = self.extra_cost(chosen, len(members))
        if self.used() + cost > self.slots:
            return None
        del signature
        return (value / cost if cost else float("inf")), members, cost

    def improved(self) -> None:
        found = self.candidates()
        heap, n = [], 0
        for signature, members in found.items():
            good = [m for m in members if m[2] > 0]
            if not good:
                continue
            # Plain upgrades take a slot each on every deployment, so a group with a plain move
            # shares nothing: rank each deployment's set on its own. Otherwise one large group
            # would never fit and its deployments would never be planned.
            plain = any(split(k)[0] == "plain" for k, _ in signature)
            for group in ([[m] for m in good] if plain else [good]):
                rated = self.ratio(signature, group)
                if rated is not None:
                    n += 1
                    heapq.heappush(heap, (-rated[0], n, signature, group))
        while heap:
            _, n, signature, members = heapq.heappop(heap)
            rated = self.ratio(signature, members)
            if rated is None:
                continue
            ratio, members, _ = rated
            if heap and ratio < -heap[0][0] - 1e-9:
                heapq.heappush(heap, (-ratio, n, signature, members))
                continue
            for dep, chosen, _ in members:
                planned = self.moved.get(dep.deployment_id, {})
                if any(k in planned for k in chosen):
                    continue
                if self.used() + self.extra_cost(chosen) > self.slots:
                    continue
                if self.broken(dep, chosen) is None:
                    self.add(dep, chosen)
        self.fill()
        self.free_riders(found)

    def fill(self) -> None:
        """Rule 4: while slots remain, add any allowed set that closes an open exposure, the
        exposures with the most weight first."""
        state, day = self.state, self.day
        while self.used() < self.slots:
            ranked = []
            for dep, advisory_id in self.open_left():
                advisory = state.advisories[advisory_id]
                w = weight(dep.criticality, advisory.severity, advisory.exploited_day, day,
                           dep.exposures[advisory_id]["fix_by"])
                ranked.append((-w, dep.deployment_id, advisory_id))
            ranked.sort()
            added = False
            for _, deployment_id, advisory_id in ranked:
                dep = state.deployments[deployment_id]
                package_key = dep.exposures[advisory_id]["key"]
                if package_key in self.moved.get(deployment_id, {}):
                    continue
                budget = self.slots - self.used()
                for target in reversed(self.closers(dep, advisory_id)):
                    found = self.allowed_set(dep, {package_key: target}, budget)
                    if found is not None:
                        self.add(dep, found)
                        added = True
                        break
                if self.used() >= self.slots:
                    return
            if not added:
                return

    def free_riders(self, found: dict) -> None:
        """Sets whose every move is to a version already in the plan cost no slot: add each
        that helps its deployment and that rule 3 allows."""
        for signature, members in found.items():
            if any(split(k)[0] == "plain" or (k, o) not in self.groups for k, o in signature):
                continue
            for dep, chosen, value in members:
                if value <= 0:
                    continue
                planned = self.moved.get(dep.deployment_id, {})
                if any(k in planned for k in chosen):
                    continue
                if self.broken(dep, chosen) is None:
                    self.add(dep, chosen)
