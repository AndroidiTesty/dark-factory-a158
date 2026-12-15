"""In-memory state of the service and the effects that change it.

Every change to state goes through `State.apply(effect)`. The journal stores the same effects, so
a restart or an import rebuilds the state by applying them again in order. Effects written by
the stage-1 service (no `ecosystem` anywhere) are read as packages in `plain`.

A package is keyed `"<ecosystem>/<name>"` (`rules.key`). Versions are compared through
`rules.order`; records keep the text the request wrote.

Reading the past (stage 3): requests arrive in non-decreasing `day` order (a lower day is
refused), so the fleet at the end of day d is the state just before the first effect of a later
day. When an effect moves the day forward, the state keeps an immutable view of every
deployment, valid from the previous day until the day before the new one. Views are rebuilt
only for deployments that changed. The journal replays effects the same way, so the history
survives a restart and an import.
"""
from __future__ import annotations

import bisect

from rules import fix_by, inside, key, order, split, weight


class View:  # pylint: disable=too-few-public-methods
    """A deployment as it stood at the end of a day; never changed after it is made."""
    __slots__ = ("criticality", "windows", "packages", "last_scan_day", "exposures")

    def __init__(self, dep):
        self.criticality = dep.criticality
        self.windows = tuple(dep.windows)
        self.packages = tuple(dep.packages.items())
        self.last_scan_day = dep.last_scan_day
        self.exposures = {a: (e["key"], e["version"], e["opened_day"], e["fix_by"],
                              tuple(e["via"]))
                          for a, e in dep.exposures.items()}


class Deployment:  # pylint: disable=too-few-public-methods
    __slots__ = ("deployment_id", "team_id", "criticality", "windows", "packages",
                 "last_scan_day", "exposures", "freezes", "via", "_view")

    def __init__(self, row: dict):
        self.deployment_id = row["deployment_id"]
        self.team_id = row["team_id"]
        self.criticality = row["criticality"]
        self.windows = list(row["windows"])
        self.packages: dict[str, str] = {}       # package key -> version as scanned
        self.last_scan_day = None
        self.exposures: dict[str, dict] = {}     # advisory_id -> exposure
        self.freezes: list[tuple[int, int]] = []
        self.via: dict[str, list] = {}           # package key -> top-level package names
        self._view = None

    def touched(self) -> None:
        self._view = None

    def view(self) -> View:
        if self._view is None:
            self._view = View(self)
        return self._view

    def frozen(self, day: int) -> bool:
        return any(start <= day <= until for start, until in self.freezes)

    def record(self) -> dict:
        return {"deployment_id": self.deployment_id, "team_id": self.team_id,
                "criticality": self.criticality, "windows": list(self.windows),
                "packages": package_rows(self.packages.items()),
                "last_scan_day": self.last_scan_day}


def package_rows(items) -> list[dict]:
    """`(package key, version)` pairs as records, in ecosystem then package order."""
    rows = []
    for package_key, version in sorted(items, key=lambda kv: split(kv[0])):
        ecosystem, package = split(package_key)
        rows.append({"ecosystem": ecosystem, "package": package, "version": version})
    return rows


class Advisory:  # pylint: disable=too-few-public-methods
    __slots__ = ("advisory_id", "ecosystem", "package", "key", "ranges", "parsed", "severity",
                 "likelihood", "published_day", "exploited_day")

    def __init__(self, row: dict):
        self.advisory_id = row["advisory_id"]
        self.ecosystem = row.get("ecosystem", "plain")
        self.package = row["package"]
        self.key = key(self.ecosystem, self.package)
        self.ranges = [{"introduced": r["introduced"], "fixed": r["fixed"]}
                       for r in row["ranges"]]
        self.parsed = [(None if r["introduced"] is None else order(self.ecosystem, r["introduced"]),
                        None if r["fixed"] is None else order(self.ecosystem, r["fixed"]))
                       for r in self.ranges]
        self.severity = row["severity"]
        self.likelihood = row["likelihood"]
        self.published_day = row["published_day"]
        self.exploited_day = row.get("exploited_day")

    def record(self) -> dict:
        return {"advisory_id": self.advisory_id, "ecosystem": self.ecosystem,
                "package": self.package, "ranges": [dict(r) for r in self.ranges],
                "severity": self.severity, "likelihood": self.likelihood,
                "published_day": self.published_day, "exploited_day": self.exploited_day}


class Release:  # pylint: disable=too-few-public-methods
    __slots__ = ("text", "order", "day", "yanked", "requires", "needs")

    def __init__(self, text: str, ordered: tuple, day: int, ecosystem: str = "plain",
                 requires: list | None = None):
        self.text, self.order, self.day, self.yanked = text, ordered, day, False
        self.requires = [{"package": r["package"],
                          "range": {"introduced": r["range"]["introduced"],
                                    "fixed": r["range"]["fixed"]}} for r in (requires or [])]
        # (required package key, (introduced, fixed) as ordered versions or None)
        self.needs = [(key(ecosystem, r["package"]),
                       (None if r["range"]["introduced"] is None
                        else order(ecosystem, r["range"]["introduced"]),
                        None if r["range"]["fixed"] is None
                        else order(ecosystem, r["range"]["fixed"])))
                      for r in self.requires]


def tops(packages: dict, needs_of) -> dict:
    """Stage 3, Top-level packages: for each package key a deployment runs, the sorted names of
    the top-level packages that reach it by following requirements between packages it runs.
    `needs_of(key, version)` lists (required key, range) of that release."""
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
    return {k: sorted(names) for k, names in reach.items()}


class State:  # pylint: disable=too-many-instance-attributes
    """Everything the service knows. Not thread-safe: the server holds one lock around it."""

    def __init__(self, reset: dict | None = None):
        self.ready = reset is not None
        self.reset_body = reset
        self.tokens: dict[str, str] = {}          # token -> caller
        self.current: dict[str, str] = {}         # caller -> current token
        self.held: set[str] = set()               # every token ever held
        self.teams: dict[str, dict] = {}
        self.deployments: dict[str, Deployment] = {}
        self.releases: dict[str, dict[tuple, Release]] = {}    # package key -> order -> release
        self.versions: dict[str, list] = {}                    # package key -> sorted [(order, text)]
        self.advisories: dict[str, Advisory] = {}
        self.by_package: dict[str, list[str]] = {}             # package key -> advisory ids
        self.running: dict[str, set[str]] = {}                 # package key -> deployment ids
        self.plans: dict[int, dict] = {}
        self.accepted = 0
        self.idem: dict[tuple[str, str], tuple] = {}
        self._sorted: list | None = None
        self.revision = 0
        self.history: list[tuple[int, dict]] = []      # (first day, {deployment id: View})
        self.history_days: list[int] = []
        self.floor = 0                                 # as_of may not go below (imports)
        if reset is not None:
            self._reset(reset)

    def _reset(self, body: dict) -> None:
        for team in body["teams"]:
            self.teams[team["team_id"]] = {"team_id": team["team_id"]}
            self._give(f"team:{team['team_id']}", team["token"])
        for row in body["deployments"]:
            self.deployments[row["deployment_id"]] = Deployment(row)
        for role in ("feed", "scanner", "ops"):
            self._give(role, body[f"{role}_token"])

    def _give(self, caller: str, token: str) -> None:
        old = self.current.get(caller)
        if old is not None:
            self.tokens.pop(old, None)
        self.current[caller] = token
        self.tokens[token] = caller
        self.held.add(token)

    def release_of(self, package_key: str, ordered: tuple) -> Release | None:
        return self.releases.get(package_key, {}).get(ordered)

    def needs_of(self, package_key: str, version: str) -> list:
        """What the release of `version` (the same version, however written) requires."""
        found = self.release_of(package_key, order(split(package_key)[0], version))
        return found.needs if found is not None else []

    # ---- effects -------------------------------------------------------------------------

    def apply(self, effect: dict) -> None:
        if effect["day"] > self.accepted:
            self._remember()
        getattr(self, f"_apply_{effect['op']}")(effect)
        self.accepted = max(self.accepted, effect["day"])
        self.revision += 1

    def _remember(self) -> None:
        """Keep the fleet as it stands at the end of the current day."""
        self.history.append((self.accepted, {d: dep.view()
                                             for d, dep in self.deployments.items()}))
        self.history_days.append(self.accepted)

    def views_at(self, day: int) -> dict:
        """{deployment id: View} at the end of `day` (at most the highest accepted day)."""
        if day >= self.accepted:
            return {d: dep.view() for d, dep in self.deployments.items()}
        at = bisect.bisect_right(self.history_days, day) - 1
        return self.history[at][1]

    def _apply_release(self, e: dict) -> None:
        ecosystem = e.get("ecosystem", "plain")
        package_key, v = key(ecosystem, e["package"]), e["version"]
        ordered = order(ecosystem, v)
        self.releases.setdefault(package_key, {})[ordered] = Release(
            v, ordered, e["day"], ecosystem, e.get("requires"))
        bisect.insort(self.versions.setdefault(package_key, []), (ordered, v))

    def _apply_yank(self, e: dict) -> None:
        ecosystem = e.get("ecosystem", "plain")
        package_key = key(ecosystem, e["package"])
        self.releases[package_key][order(ecosystem, e["version"])].yanked = True

    def _apply_advisory(self, e: dict) -> None:
        advisory = Advisory(e["advisory"])
        self.advisories[advisory.advisory_id] = advisory
        self.by_package.setdefault(advisory.key, []).append(advisory.advisory_id)
        day = e["day"]
        for deployment_id in sorted(self.running.get(advisory.key, ())):
            dep = self.deployments[deployment_id]
            v = dep.packages[advisory.key]
            if inside(order(advisory.ecosystem, v), advisory.parsed):
                dep.exposures[advisory.advisory_id] = {
                    "key": advisory.key, "version": v, "opened_day": day,
                    "fix_by": fix_by(day, advisory.severity),
                    "via": dep.via.get(advisory.key, [])}
                dep.touched()
                self._sorted = None

    def _apply_exploited(self, e: dict) -> None:
        self.advisories[e["advisory_id"]].exploited_day = e["day"]

    def _apply_scan(self, e: dict) -> None:
        dep = self.deployments[e["deployment_id"]]
        day = e["day"]
        for package_key in dep.packages:
            self.running.get(package_key, set()).discard(dep.deployment_id)
        packages = {}
        for row in e["packages"]:
            if len(row) == 2:                    # a stage-1 effect: plain
                packages[key("plain", row[0])] = row[1]
            else:
                packages[key(row[0], row[1])] = row[2]
        dep.packages = packages
        dep.last_scan_day = day
        dep.via = tops(packages, self.needs_of)
        dep.touched()
        old, new = dep.exposures, {}
        for package_key, v in packages.items():
            self.running.setdefault(package_key, set()).add(dep.deployment_id)
            ordered = order(split(package_key)[0], v)
            for advisory_id in self.by_package.get(package_key, ()):
                advisory = self.advisories[advisory_id]
                if inside(ordered, advisory.parsed):
                    kept = old.get(advisory_id)
                    if kept is not None:
                        kept["version"] = v
                        kept["via"] = dep.via[package_key]
                        new[advisory_id] = kept
                    else:
                        new[advisory_id] = {"key": package_key, "version": v,
                                            "opened_day": day,
                                            "fix_by": fix_by(day, advisory.severity),
                                            "via": dep.via[package_key]}
        if set(new) != set(old):
            self._sorted = None
        dep.exposures = new

    def _apply_change(self, e: dict) -> None:
        dep = self.deployments[e["deployment_id"]]
        dep.touched()
        if "criticality" in e:
            dep.criticality = e["criticality"]
        if "windows" in e:
            dep.windows = list(e["windows"])

    def _apply_freeze(self, e: dict) -> None:
        self.deployments[e["deployment_id"]].freezes.append((e["from"], e["until"]))

    def _apply_token(self, e: dict) -> None:
        self._give(e["caller"], e["token"])

    def _apply_plan(self, e: dict) -> None:
        self.plans[e["day"]] = {"day": e["day"], "slots": e["slots"],
                                "upgrades": [dict(u) for u in e["upgrades"]]}

    # ---- reads ---------------------------------------------------------------------------

    def sorted_exposures(self) -> list:
        """Every open exposure as (deployment_id, advisory_id), in §9 order."""
        if self._sorted is None:
            self._sorted = sorted((d, a) for d, dep in self.deployments.items()
                                  for a in dep.exposures)
        return self._sorted

    def exposure_record(self, deployment_id: str, advisory_id: str) -> dict:
        e = self.deployments[deployment_id].exposures[advisory_id]
        advisory = self.advisories[advisory_id]
        return {"deployment_id": deployment_id, "advisory_id": advisory_id,
                "ecosystem": advisory.ecosystem, "package": advisory.package,
                "version": e["version"], "via": list(e["via"]),
                "opened_day": e["opened_day"], "fix_by": e["fix_by"],
                "exploited": advisory.exploited_day is not None,
                "overdue": self.accepted > e["fix_by"]}

    def past_exposures(self, day: int) -> list:
        """Every exposure open at the end of `day`, as (deployment_id, advisory_id, tuple), in
        §9 order."""
        views = self.views_at(day)
        return sorted((d, a, e) for d, view in views.items() for a, e in view.exposures.items())

    def past_record(self, day: int, deployment_id: str, advisory_id: str, e: tuple) -> dict:
        advisory = self.advisories[advisory_id]
        _, version, opened, due, via = e
        exploited = advisory.exploited_day is not None and advisory.exploited_day <= day
        return {"deployment_id": deployment_id, "advisory_id": advisory_id,
                "ecosystem": advisory.ecosystem, "package": advisory.package,
                "version": version, "via": list(via), "opened_day": opened, "fix_by": due,
                "exploited": exploited, "overdue": day > due}

    def past_deployment(self, day: int, deployment_id: str) -> dict:
        dep, view = self.deployments[deployment_id], self.views_at(day)[deployment_id]
        return {"deployment_id": deployment_id, "team_id": dep.team_id,
                "criticality": view.criticality, "windows": list(view.windows),
                "packages": package_rows(view.packages), "last_scan_day": view.last_scan_day}

    def summary(self, day: int | None = None) -> dict:
        """The summary at the highest accepted day, or as of the end of `day`."""
        if day is None:
            day = self.accepted
        count, overdue, exploited, risk = 0, 0, 0, 0
        for view in self.views_at(day).values():
            for advisory_id, e in view.exposures.items():
                advisory = self.advisories[advisory_id]
                flagged = advisory.exploited_day is not None and advisory.exploited_day <= day
                count += 1
                overdue += day > e[3]
                exploited += flagged
                risk += weight(view.criticality, advisory.severity,
                               advisory.exploited_day if flagged else None, day, e[3])
        return {"day": day, "open_exposures": count, "overdue": overdue,
                "exploited_open": exploited, "risk": risk}
