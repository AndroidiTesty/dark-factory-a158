"""In-memory state of the service and the effects that change it.

Every change to state goes through `State.apply(effect)`. The journal stores the same effects, so
a restart or an import rebuilds the state by applying them again in order.
"""
from __future__ import annotations

import bisect

from rules import fix_by, inside, parse_version, weight


class Deployment:  # pylint: disable=too-few-public-methods
    __slots__ = ("deployment_id", "team_id", "criticality", "windows", "packages",
                 "last_scan_day", "exposures")

    def __init__(self, row: dict):
        self.deployment_id = row["deployment_id"]
        self.team_id = row["team_id"]
        self.criticality = row["criticality"]
        self.windows = list(row["windows"])
        self.packages: dict[str, str] = {}
        self.last_scan_day = None
        self.exposures: dict[str, dict] = {}     # advisory_id -> exposure

    def record(self) -> dict:
        return {"deployment_id": self.deployment_id, "team_id": self.team_id,
                "criticality": self.criticality, "windows": list(self.windows),
                "packages": [{"package": p, "version": self.packages[p]}
                             for p in sorted(self.packages)],
                "last_scan_day": self.last_scan_day}


class Advisory:  # pylint: disable=too-few-public-methods
    __slots__ = ("advisory_id", "package", "ranges", "parsed", "severity", "likelihood",
                 "published_day", "exploited_day")

    def __init__(self, row: dict):
        self.advisory_id = row["advisory_id"]
        self.package = row["package"]
        self.ranges = [{"introduced": r["introduced"], "fixed": r["fixed"]}
                       for r in row["ranges"]]
        self.parsed = [(None if r["introduced"] is None else parse_version(r["introduced"]),
                        None if r["fixed"] is None else parse_version(r["fixed"]))
                       for r in self.ranges]
        self.severity = row["severity"]
        self.likelihood = row["likelihood"]
        self.published_day = row["published_day"]
        self.exploited_day = row.get("exploited_day")

    def record(self) -> dict:
        return {"advisory_id": self.advisory_id, "package": self.package,
                "ranges": [dict(r) for r in self.ranges], "severity": self.severity,
                "likelihood": self.likelihood, "published_day": self.published_day,
                "exploited_day": self.exploited_day}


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
        self.releases: dict[str, dict[str, int]] = {}         # package -> version -> day
        self.versions: dict[str, list] = {}                    # package -> sorted [(tuple, str)]
        self.advisories: dict[str, Advisory] = {}
        self.by_package: dict[str, list[str]] = {}             # package -> advisory ids
        self.running: dict[str, set[str]] = {}                 # package -> deployment ids
        self.plans: dict[int, dict] = {}
        self.accepted = 0
        self.idem: dict[tuple[str, str], tuple] = {}
        self._sorted: list | None = None
        self.revision = 0                                      # bumps on every change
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

    # ---- effects -------------------------------------------------------------------------

    def apply(self, effect: dict) -> None:
        """Apply one effect (see `service.py` for how each is made)."""
        op = effect["op"]
        getattr(self, f"_apply_{op}")(effect)
        self.accepted = max(self.accepted, effect["day"])
        self.revision += 1

    def _apply_release(self, e: dict) -> None:
        package, v = e["package"], e["version"]
        self.releases.setdefault(package, {})[v] = e["day"]
        bisect.insort(self.versions.setdefault(package, []), (parse_version(v), v))

    def _apply_advisory(self, e: dict) -> None:
        advisory = Advisory(e["advisory"])
        self.advisories[advisory.advisory_id] = advisory
        self.by_package.setdefault(advisory.package, []).append(advisory.advisory_id)
        day = e["day"]
        for deployment_id in sorted(self.running.get(advisory.package, ())):
            dep = self.deployments[deployment_id]
            v = dep.packages[advisory.package]
            if inside(parse_version(v), advisory.parsed):
                dep.exposures[advisory.advisory_id] = {
                    "package": advisory.package, "version": v, "opened_day": day,
                    "fix_by": fix_by(day, advisory.severity)}
                self._sorted = None

    def _apply_exploited(self, e: dict) -> None:
        self.advisories[e["advisory_id"]].exploited_day = e["day"]

    def _apply_scan(self, e: dict) -> None:
        dep = self.deployments[e["deployment_id"]]
        day = e["day"]
        for package in dep.packages:
            self.running.get(package, set()).discard(dep.deployment_id)
        dep.packages = {p: v for p, v in e["packages"]}
        dep.last_scan_day = day
        old, new = dep.exposures, {}
        for package, v in dep.packages.items():
            self.running.setdefault(package, set()).add(dep.deployment_id)
            parsed = parse_version(v)
            for advisory_id in self.by_package.get(package, ()):
                advisory = self.advisories[advisory_id]
                if inside(parsed, advisory.parsed):
                    kept = old.get(advisory_id)
                    if kept is not None:
                        kept["version"] = v
                        new[advisory_id] = kept
                    else:
                        new[advisory_id] = {"package": package, "version": v,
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
                "package": e["package"], "version": e["version"],
                "opened_day": e["opened_day"], "fix_by": e["fix_by"],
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
