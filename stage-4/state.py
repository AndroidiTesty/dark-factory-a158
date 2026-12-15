"""In-memory state of the service and the effects that change it (stages 1-4).

Every change to state goes through `State.apply(effect)`. The journal stores the same effects, so
a restart or an import rebuilds the state by applying them again in order. Effects written by
earlier stages' services are read with their defaults (packages in `plain`, no requirements, no
amendments).

Moments (stage 4): every applied effect gets a sequence number; a moment is `(day, sequence)`,
so requests are ordered by day and then by the order they were accepted. A deployment's
exposures are a timeline worked out moment by moment from its scans and from the publication,
amendments and withdrawal of every advisory of a package it has run. An effect at the newest
moment extends the timeline; a late scan (a `day` below the highest accepted day) rebuilds
that deployment's timeline from its first scan.

Reading the past uses the timelines as known now. Reading what was known at the end of a day
uses frozen copies of the timelines taken just before the first effect of a later day, and the
exploit flags the service had by then.
"""
from __future__ import annotations

import bisect

from rules import fix_by, inside, key, order, split, weight


def package_rows(items) -> list[dict]:
    """`(package key, version)` pairs as records, in ecosystem then package order."""
    rows = []
    for package_key, version in sorted(items, key=lambda kv: split(kv[0])):
        ecosystem, package = split(package_key)
        rows.append({"ecosystem": ecosystem, "package": package, "version": version})
    return rows


def tops(packages: dict, needs_of) -> dict:
    """Stage 3, Top-level packages: for each package key a deployment runs, the sorted names of
    the top-level packages that reach it by following requirements between packages it runs,
    whether or not they hold."""
    edges = {k: [d for d, _ in needs_of(k, v) if d in packages and d != k]
             for k, v in packages.items()}
    required = {d for found in edges.values() for d in found}
    reach: dict[str, set] = {k: set() for k in packages}
    for top in sorted(set(packages) - required):
        name = split(top)[1]
        seen, stack = set(), [top]
        while stack:
            k = stack.pop()
            if k in seen:
                continue
            seen.add(k)
            reach[k].add(name)
            stack.extend(edges[k])
    return {k: tuple(sorted(names)) for k, names in reach.items()}


class Advisory:  # pylint: disable=too-few-public-methods,too-many-instance-attributes
    __slots__ = ("advisory_id", "ecosystem", "package", "key", "ranges", "parsed", "severity",
                 "likelihood", "published_day", "exploited_day", "flag_day", "amended_day",
                 "withdrawn_day", "revisions", "withdrawn_at")

    def __init__(self, row: dict, at: tuple):
        self.advisory_id = row["advisory_id"]
        self.ecosystem = row.get("ecosystem", "plain")
        self.package = row["package"]
        self.key = key(self.ecosystem, self.package)
        self.likelihood = row["likelihood"]
        self.published_day = row["published_day"]
        self.exploited_day = row.get("exploited_day")
        self.flag_day = None                    # the day of the request that flagged it
        self.amended_day = None
        self.withdrawn_day = None
        self.withdrawn_at = None                # the moment of the withdrawal
        self.revisions: list[tuple] = []        # (day, seq, parsed ranges, severity)
        self.ranges, self.parsed, self.severity = [], [], 0
        self._set(row["ranges"], row["severity"], at)

    def _parse(self, ranges: list) -> list:
        return [(None if r["introduced"] is None else order(self.ecosystem, r["introduced"]),
                 None if r["fixed"] is None else order(self.ecosystem, r["fixed"]))
                for r in ranges]

    def _set(self, ranges: list, severity: int, at: tuple) -> None:
        self.ranges = [{"introduced": r["introduced"], "fixed": r["fixed"]} for r in ranges]
        self.parsed = self._parse(self.ranges)
        self.severity = severity
        self.revisions.append((at[0], at[1], self.parsed, severity))

    def amend(self, ranges, severity, at: tuple) -> None:
        self._set(self.ranges if ranges is None else ranges,
                  self.severity if severity is None else severity, at)
        self.amended_day = at[0]

    def withdraw(self, at: tuple) -> None:
        self.withdrawn_day, self.withdrawn_at = at[0], at
        self.parsed = []                         # exposes nothing from now on

    def coverage_at(self, at: tuple):
        """The parsed ranges in force at moment `at`, or None (unpublished or withdrawn)."""
        if self.withdrawn_at is not None and self.withdrawn_at <= at:
            return None
        found = None
        for day, seq, parsed, _ in self.revisions:
            if (day, seq) <= at:
                found = parsed
            else:
                break
        return found

    def severity_on(self, day: int) -> int:
        """The severity at the end of `day` (the published one before any revision)."""
        found = self.revisions[0][3]
        for revision_day, _, _, severity in self.revisions:
            if revision_day <= day:
                found = severity
            else:
                break
        return found

    def exploited_on(self, day: int, known: int | None = None) -> bool:
        if self.exploited_day is None or self.exploited_day > day:
            return False
        return known is None or self.flag_day <= known

    def record(self) -> dict:
        return {"advisory_id": self.advisory_id, "ecosystem": self.ecosystem,
                "package": self.package, "ranges": [dict(r) for r in self.ranges],
                "severity": self.severity, "likelihood": self.likelihood,
                "published_day": self.published_day, "exploited_day": self.exploited_day,
                "amended_day": self.amended_day, "withdrawn_day": self.withdrawn_day}


class Release:  # pylint: disable=too-few-public-methods
    __slots__ = ("text", "order", "day", "yanked", "requires", "needs")

    def __init__(self, text: str, ordered: tuple, day: int, ecosystem: str = "plain",
                 requires: list | None = None):
        self.text, self.order, self.day, self.yanked = text, ordered, day, False
        self.requires = [{"package": r["package"],
                          "range": {"introduced": r["range"]["introduced"],
                                    "fixed": r["range"]["fixed"]}} for r in (requires or [])]
        self.needs = [(key(ecosystem, r["package"]),
                       (None if r["range"]["introduced"] is None
                        else order(ecosystem, r["range"]["introduced"]),
                        None if r["range"]["fixed"] is None
                        else order(ecosystem, r["range"]["fixed"])))
                      for r in self.requires]


class Deployment:  # pylint: disable=too-many-instance-attributes
    """A deployment, its scans and settings over time, and its exposure timeline.

    A timeline record: {"advisory_id", "key", "opened_day", "closed" (day or None),
    "changes": [[day, version, via]], "version", "via", "fix_by"}; `exposures` holds the
    records open now (the planner reads `key` and `fix_by` from them)."""

    def __init__(self, row: dict):
        self.deployment_id = row["deployment_id"]
        self.team_id = row["team_id"]
        self.criticality = row["criticality"]
        self.windows = list(row["windows"])
        self.settings: list[tuple] = [(-1, self.criticality, tuple(self.windows))]
        self.scans: list[tuple] = []             # (day, seq, {package key: version})
        self.ran: set[str] = set()               # every package key ever scanned
        self.packages: dict[str, str] = {}       # what runs at the newest moment
        self.via: dict[str, tuple] = {}
        self.last_scan_day = None
        self.freezes: list[tuple[int, int]] = []
        self.records: list[dict] = []
        self.exposures: dict[str, dict] = {}     # advisory_id -> open record
        self._frozen = None

    def frozen(self, day: int) -> bool:
        return any(start <= day <= until for start, until in self.freezes)

    def touched(self) -> None:
        self._frozen = None

    def freeze_timeline(self) -> tuple:
        """An immutable copy of the timeline, kept until the timeline changes. Each record
        keeps its own frozen copy (`_f`) until that record changes, so a deployment whose
        timeline grew copies references to the records that did not change."""
        if self._frozen is None:
            self._frozen = tuple(freeze_record(r) for r in self.records)
        return self._frozen

    def setting_on(self, day: int) -> tuple:
        """(criticality, windows) at the end of `day`."""
        found = self.settings[0]
        for setting in self.settings:
            if setting[0] <= day:
                found = setting
            else:
                break
        return found[1], found[2]

    def record(self) -> dict:
        return {"deployment_id": self.deployment_id, "team_id": self.team_id,
                "criticality": self.criticality, "windows": list(self.windows),
                "packages": package_rows(self.packages.items()),
                "last_scan_day": self.last_scan_day}


def freeze_record(record: dict) -> tuple:
    """(advisory_id, key, opened_day, closed, changes) of a timeline record, cached on it."""
    frozen = record.get("_f")
    if frozen is None:
        frozen = record["_f"] = (record["advisory_id"], record["key"], record["opened_day"],
                                 record["closed"], tuple(tuple(c) for c in record["changes"]))
    return frozen


class State:  # pylint: disable=too-many-instance-attributes,too-many-public-methods
    """Everything the service knows. Not thread-safe: the server holds one lock around it."""

    def __init__(self, reset: dict | None = None):
        self.ready = reset is not None
        self.reset_body = reset
        self.tokens: dict[str, str] = {}
        self.current: dict[str, str] = {}
        self.held: set[str] = set()
        self.teams: dict[str, dict] = {}
        self.deployments: dict[str, Deployment] = {}
        self.releases: dict[str, dict[tuple, Release]] = {}
        self.versions: dict[str, list] = {}
        self.advisories: dict[str, Advisory] = {}
        self.by_package: dict[str, list[str]] = {}
        self.plans: dict[int, dict] = {}
        self.acceptances: dict[tuple, list] = {}  # (deployment, advisory) -> [(from, until)]
        self.accepted = 0
        self.seq = 0
        self.idem: dict[tuple[str, str], tuple] = {}
        self._sorted: list | None = None
        self.revision = 0
        self.history: list[tuple[int, dict]] = []      # (first day, {deployment: timeline})
        self.history_days: list[int] = []
        self.floor = 0          # as_of may not go below (a stage-1 or stage-2 import)
        self.scan_floor = 0     # scans and `known` may not go below (an earlier stage's import)
        if reset is not None:
            for team in reset["teams"]:
                self.teams[team["team_id"]] = {"team_id": team["team_id"]}
                self._give(f"team:{team['team_id']}", team["token"])
            for row in reset["deployments"]:
                self.deployments[row["deployment_id"]] = Deployment(row)
            for role in ("feed", "scanner", "ops"):
                self._give(role, reset[f"{role}_token"])

    def _give(self, caller: str, token: str) -> None:
        old = self.current.get(caller)
        if old is not None:
            self.tokens.pop(old, None)
        self.current[caller] = token
        self.tokens[token] = caller
        self.held.add(token)

    def release_of(self, package_key: str, ordered: tuple):
        return self.releases.get(package_key, {}).get(ordered)

    def needs_of(self, package_key: str, version: str) -> list:
        found = self.release_of(package_key, order(split(package_key)[0], version))
        return found.needs if found is not None else []

    def accepted_until(self, deployment_id: str, advisory_id: str, day: int):
        """The highest `until` among the acceptances covering `day`, or None."""
        best = None
        for start, until in self.acceptances.get((deployment_id, advisory_id), ()):
            if start <= day <= until and (best is None or until > best):
                best = until
        return best

    # ---- effects -------------------------------------------------------------------------

    def apply(self, effect: dict) -> None:
        if effect["day"] > self.accepted:
            self._remember()
        self.seq += 1
        getattr(self, f"_apply_{effect['op']}")(effect)
        self.accepted = max(self.accepted, effect["day"])
        self.revision += 1

    def _remember(self) -> None:
        """Keep the timelines as known at the end of the current day."""
        self.history.append((self.accepted, {d: dep.freeze_timeline()
                                             for d, dep in self.deployments.items()}))
        self.history_days.append(self.accepted)

    def _apply_release(self, e: dict) -> None:
        ecosystem = e.get("ecosystem", "plain")
        package_key, v = key(ecosystem, e["package"]), e["version"]
        ordered = order(ecosystem, v)
        self.releases.setdefault(package_key, {})[ordered] = Release(
            v, ordered, e["day"], ecosystem, e.get("requires"))
        bisect.insort(self.versions.setdefault(package_key, []), (ordered, v))

    def _apply_yank(self, e: dict) -> None:
        ecosystem = e.get("ecosystem", "plain")
        self.releases[key(ecosystem, e["package"])][order(ecosystem, e["version"])].yanked = True

    def _advisory_moment(self, advisory: Advisory, day: int) -> None:
        """An advisory changed at the newest moment: deployments running its package now."""
        for dep in self.deployments.values():
            if advisory.key in dep.packages:
                self._moment(dep, (day, self.seq), None, advisory.advisory_id)

    def _apply_advisory(self, e: dict) -> None:
        advisory = Advisory(e["advisory"], (e["day"], self.seq))
        self.advisories[advisory.advisory_id] = advisory
        self.by_package.setdefault(advisory.key, []).append(advisory.advisory_id)
        self._advisory_moment(advisory, e["day"])

    def _apply_amend(self, e: dict) -> None:
        advisory = self.advisories[e["advisory_id"]]
        advisory.amend(e.get("ranges"), e.get("severity"), (e["day"], self.seq))
        self._advisory_moment(advisory, e["day"])
        for dep in self.deployments.values():          # fix_by follows the new severity
            found = dep.exposures.get(advisory.advisory_id)
            if found is not None:
                found["fix_by"] = fix_by(found["opened_day"], advisory.severity)

    def _apply_withdraw(self, e: dict) -> None:
        advisory = self.advisories[e["advisory_id"]]
        advisory.withdraw((e["day"], self.seq))
        self._advisory_moment(advisory, e["day"])

    def _apply_exploited(self, e: dict) -> None:
        advisory = self.advisories[e["advisory_id"]]
        advisory.exploited_day = e.get("since", e["day"])
        advisory.flag_day = e["day"]

    def _apply_accept(self, e: dict) -> None:
        self.acceptances.setdefault((e["deployment_id"], e["advisory_id"]), []).append(
            (e["from"], e["until"]))

    def _apply_scan(self, e: dict) -> None:
        dep = self.deployments[e["deployment_id"]]
        packages = {}
        for row in e["packages"]:
            if len(row) == 2:                    # a stage-1 effect: plain
                packages[key("plain", row[0])] = row[1]
            else:
                packages[key(row[0], row[1])] = row[2]
        at = (e["day"], self.seq)
        dep.scans.append((e["day"], self.seq, packages))
        dep.scans.sort(key=lambda s: s[:2])
        dep.ran.update(packages)
        dep.last_scan_day = max(e["day"], dep.last_scan_day or 0) \
            if dep.last_scan_day is not None else e["day"]
        if e["day"] < self.accepted:
            self._rebuild(dep)
        else:
            self._moment(dep, at, packages, None)

    def _apply_change(self, e: dict) -> None:
        dep = self.deployments[e["deployment_id"]]
        if "criticality" in e:
            dep.criticality = e["criticality"]
        if "windows" in e:
            dep.windows = list(e["windows"])
        dep.settings.append((e["day"], dep.criticality, tuple(dep.windows)))

    def _apply_freeze(self, e: dict) -> None:
        self.deployments[e["deployment_id"]].freezes.append((e["from"], e["until"]))

    def _apply_token(self, e: dict) -> None:
        self._give(e["caller"], e["token"])

    def _apply_plan(self, e: dict) -> None:
        self.plans[e["day"]] = {"day": e["day"], "slots": e["slots"],
                                "upgrades": [dict(u) for u in e["upgrades"]]}

    # ---- timelines -----------------------------------------------------------------------

    def _moment(self, dep: Deployment, at: tuple, running: dict | None,
                advisory_id: str | None) -> None:
        """Bring a deployment's timeline to moment `at`: a scan reporting `running`, or a
        change of one advisory."""
        day = at[0]
        if running is not None:
            dep.packages = running
            dep.via = tops(running, self.needs_of)
            check = {a for k in running for a in self.by_package.get(k, ())}
            check |= set(dep.exposures)
        else:
            check = {advisory_id}
        changed = False
        for a in sorted(check):
            advisory = self.advisories[a]
            v = dep.packages.get(advisory.key)
            cover = advisory.coverage_at(at)
            record = dep.exposures.get(a)
            if v is None or cover is None or \
                    not inside(order(advisory.ecosystem, v), cover):
                if record is not None:
                    record["closed"] = day
                    record["_f"] = None
                    del dep.exposures[a]
                    changed = True
                continue
            via = dep.via.get(advisory.key, ())
            if record is None:
                record = {"advisory_id": a, "key": advisory.key, "opened_day": day,
                          "closed": None, "changes": [],
                          "fix_by": fix_by(day, advisory.severity)}
                dep.exposures[a] = record
                dep.records.append(record)
                changed = True
            change = [day, v, via]
            before = record["changes"][-1] if record["changes"] else None
            if record["changes"] and record["changes"][-1][0] == day:
                record["changes"].pop()
            if not record["changes"] or record["changes"][-1][1:] != change[1:]:
                record["changes"].append(change)
            if (record["changes"][-1] if record["changes"] else None) != before:
                record["_f"] = None              # the record changed: freeze it again
                changed = True
            record["version"], record["via"] = v, via
        if changed or running is not None:
            dep.touched()
        if changed:
            self._sorted = None

    def _rebuild(self, dep: Deployment) -> None:
        """A late scan: work the deployment's timeline out again from its first scan."""
        dep.records, dep.exposures, dep.packages, dep.via = [], {}, {}, {}
        moments = [(day, seq, packages, None) for day, seq, packages in dep.scans]
        for package_key in dep.ran:
            for a in self.by_package.get(package_key, ()):
                advisory = self.advisories[a]
                moments += [(day, seq, None, a) for day, seq, _, _ in advisory.revisions]
                if advisory.withdrawn_at is not None:
                    moments.append((*advisory.withdrawn_at, None, a))
        started = False
        for day, seq, packages, a in sorted(moments, key=lambda m: m[:2]):
            if packages is not None:
                started = True
            if started:
                self._moment(dep, (day, seq), packages, a)
        for record in dep.exposures.values():
            advisory = self.advisories[record["advisory_id"]]
            record["fix_by"] = fix_by(record["opened_day"], advisory.severity)
        dep.touched()
        self._sorted = None

    # ---- reads ---------------------------------------------------------------------------

    def sorted_exposures(self) -> list:
        if self._sorted is None:
            self._sorted = sorted((d, a) for d, dep in self.deployments.items()
                                  for a in dep.exposures)
        return self._sorted

    def exposure_record(self, deployment_id: str, advisory_id: str) -> dict:
        record = self.deployments[deployment_id].exposures[advisory_id]
        advisory = self.advisories[advisory_id]
        day = self.accepted
        due = fix_by(record["opened_day"], advisory.severity)
        until = self.accepted_until(deployment_id, advisory_id, day)
        return {"deployment_id": deployment_id, "advisory_id": advisory_id,
                "ecosystem": advisory.ecosystem, "package": advisory.package,
                "version": record["version"], "via": list(record["via"]),
                "opened_day": record["opened_day"], "fix_by": due,
                "exploited": advisory.exploited_day is not None,
                "overdue": day > due and until is None, "accepted_until": until}

    def timelines(self, known: int | None = None) -> dict:
        """{deployment id: timeline tuples} as known now, or at the end of day `known`."""
        if known is None or known >= self.accepted:
            return {d: dep.freeze_timeline() for d, dep in self.deployments.items()}
        at = bisect.bisect_right(self.history_days, known) - 1
        return self.history[at][1]

    def past_exposures(self, day: int, known: int | None = None) -> list:
        """Every exposure open at the end of `day` (as known at the end of `known`), as
        (deployment_id, advisory_id, version, via, opened_day), in §9 order."""
        rows = []
        for d, timeline in self.timelines(known).items():
            for a, _, opened, closed, changes in timeline:
                if opened <= day and (closed is None or closed > day):
                    last = None
                    for change in changes:
                        if change[0] <= day:
                            last = change
                        else:
                            break
                    rows.append((d, a, last[1], last[2], opened))
        rows.sort()
        return rows

    def past_record(self, day: int, row: tuple, known: int | None = None) -> dict:
        d, a, version, via, opened = row
        advisory = self.advisories[a]
        due = fix_by(opened, advisory.severity_on(day))
        until = self.accepted_until(d, a, day)
        return {"deployment_id": d, "advisory_id": a, "ecosystem": advisory.ecosystem,
                "package": advisory.package, "version": version, "via": list(via),
                "opened_day": opened, "fix_by": due,
                "exploited": advisory.exploited_on(day, known),
                "overdue": day > due and until is None, "accepted_until": until}

    def past_deployment(self, day: int, deployment_id: str) -> dict:
        dep = self.deployments[deployment_id]
        criticality, windows = dep.setting_on(day)
        scans = [s for s in dep.scans if s[0] <= day]
        latest = max(scans, key=lambda s: s[:2]) if scans else None
        return {"deployment_id": deployment_id, "team_id": dep.team_id,
                "criticality": criticality, "windows": list(windows),
                "packages": package_rows(latest[2].items()) if latest else [],
                "last_scan_day": max((s[0] for s in scans), default=None)}

    def summary(self, day: int | None = None, known: int | None = None) -> dict:
        if day is None:
            day = self.accepted
        count, overdue, exploited, risk = 0, 0, 0, 0
        for row in self.past_exposures(day, known):
            d, a, _, _, opened = row
            advisory = self.advisories[a]
            severity = advisory.severity_on(day)
            due = fix_by(opened, severity)
            until = self.accepted_until(d, a, day)
            flagged = advisory.exploited_on(day, known)
            count += 1
            overdue += day > due and until is None
            exploited += flagged
            if until is None:
                criticality = self.deployments[d].setting_on(day)[0]
                risk += weight(criticality, severity, day if flagged else None, day, due)
        return {"day": day, "open_exposures": count, "overdue": overdue,
                "exploited_open": exploited, "risk": risk}
