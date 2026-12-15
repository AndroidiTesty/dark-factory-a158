"""In-memory state of the service and the effects that change it.

Every change to state goes through `State.apply(effect)`. The journal stores the same effects, so
a restart or an import rebuilds the state by applying them again in order. Effects written by
the stage-1 service (no `ecosystem` anywhere) are read as packages in `plain`.

A package is keyed `"<ecosystem>/<name>"` (`rules.key`). Versions are compared through
`rules.order`; records keep the text the request wrote.
"""
from __future__ import annotations

import bisect

from rules import fix_by, inside, key, order, split, weight


class Deployment:  # pylint: disable=too-few-public-methods
    __slots__ = ("deployment_id", "team_id", "criticality", "windows", "packages",
                 "last_scan_day", "exposures", "freezes")

    def __init__(self, row: dict):
        self.deployment_id = row["deployment_id"]
        self.team_id = row["team_id"]
        self.criticality = row["criticality"]
        self.windows = list(row["windows"])
        self.packages: dict[str, str] = {}       # package key -> version as scanned
        self.last_scan_day = None
        self.exposures: dict[str, dict] = {}     # advisory_id -> exposure
        self.freezes: list[tuple[int, int]] = []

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
    __slots__ = ("text", "order", "day", "yanked")

    def __init__(self, text: str, ordered: tuple, day: int):
        self.text, self.order, self.day, self.yanked = text, ordered, day, False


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

    # ---- effects -------------------------------------------------------------------------

    def apply(self, effect: dict) -> None:
        getattr(self, f"_apply_{effect['op']}")(effect)
        self.accepted = max(self.accepted, effect["day"])
        self.revision += 1

    def _apply_release(self, e: dict) -> None:
        ecosystem = e.get("ecosystem", "plain")
        package_key, v = key(ecosystem, e["package"]), e["version"]
        ordered = order(ecosystem, v)
        self.releases.setdefault(package_key, {})[ordered] = Release(v, ordered, e["day"])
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
                    "fix_by": fix_by(day, advisory.severity)}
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
                        new[advisory_id] = kept
                    else:
                        new[advisory_id] = {"key": package_key, "version": v,
                                            "opened_day": day,
                                            "fix_by": fix_by(day, advisory.severity)}
        if set(new) != set(old):
            self._sorted = None
        dep.exposures = new

    def _apply_change(self, e: dict) -> None:
        dep = self.deployments[e["deployment_id"]]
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
                "version": e["version"], "opened_day": e["opened_day"], "fix_by": e["fix_by"],
                "exploited": advisory.exploited_day is not None,
                "overdue": self.accepted > e["fix_by"]}

    def summary(self) -> dict:
        day, count, overdue, exploited, risk = self.accepted, 0, 0, 0, 0
        for dep in self.deployments.values():
            for advisory_id, e in dep.exposures.items():
                advisory = self.advisories[advisory_id]
                count += 1
                overdue += day > e["fix_by"]
                exploited += advisory.exploited_day is not None
                risk += weight(dep.criticality, advisory.severity, advisory.exploited_day,
                               day, e["fix_by"])
        return {"day": day, "open_exposures": count, "overdue": overdue,
                "exploited_open": exploited, "risk": risk}
