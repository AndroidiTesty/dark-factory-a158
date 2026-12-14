"""Exposure stage 4: request handling, state and durable log.

Packages live in ecosystems; internally a package is the string "<ecosystem>/<name>" (`pk`).

Every state change (and every recorded idempotent response) is one JSON document appended
to an SQLite log and committed before the response leaves. On start the log is replayed.
"""
from __future__ import annotations

import bisect
import heapq
import hashlib
import hmac
import json
import os
import re
import sqlite3
import threading
import time
from urllib.parse import parse_qs, unquote

from . import dashboard, planner, versions
from .state4 import INF, State4

ID_RE = re.compile(r"[A-Za-z0-9_.:-]{1,64}")
PKG_RE = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")
ECOSYSTEMS = versions.ECOSYSTEMS

EXPORT_FORMAT = "exposure-service/stage-4/v1"
STAGE3_FORMAT = "exposure-service/stage-3/v1"      # our stage-3 service's exports (stage 4, Upgrades)
STAGE2_FORMAT = "exposure-service/stage-2/v1"      # our stage-2 service's exports (stage 3, Upgrades)
STAGE1_FORMAT = "exposure-service/stage-1/v1"      # our stage-1 service's exports (DECISIONS 13)
_MAC_KEY = b"exposure-service export seal v1 (not a secret; detects foreign documents)"

MUTATING_ROLES = {"feed", "scanner", "ops"}
TIMING = bool(os.environ.get("DEBUG_TIMING"))   # log requests slower than 0.1 s


class ApiError(Exception):
    def __init__(self, status: int, code: str, message: str = ""):
        super().__init__(message or code)
        self.status, self.code, self.message = status, code, message or code


def bad(message: str) -> ApiError:
    return ApiError(422, "validation_failed", message)


# ---------------------------------------------------------------- validation helpers

def is_int(v) -> bool:
    return type(v) is int  # noqa: E721  (bool is not an integer here)


def need_obj(v, required: tuple, optional: tuple = (), what: str = "body") -> dict:
    if not isinstance(v, dict):
        raise bad(f"{what} must be an object")
    for name in required:
        if name not in v:
            raise bad(f"{what}: missing field {name}")
    extra = set(v) - set(required) - set(optional)
    if extra:
        raise bad(f"{what}: unknown field {sorted(extra)[0]}")
    return v


def need_day(v) -> int:
    if not is_int(v) or v < 0:
        raise bad("day must be an integer 0 or more")
    return v


def need_int(v, lo: int, hi: int, name: str) -> int:
    if not is_int(v) or v < lo or v > hi:
        raise bad(f"{name} must be an integer from {lo} to {hi}")
    return v


def need_id(v, name: str) -> str:
    if not isinstance(v, str) or not ID_RE.fullmatch(v):
        raise bad(f"{name} is not a valid id")
    return v


def need_pkg(v) -> str:
    if not isinstance(v, str) or not PKG_RE.fullmatch(v):
        raise bad("package is not a valid package name")
    return v


def eco_of(pk: str) -> str:
    return pk.partition("/")[0]


def name_of(pk: str) -> str:
    return pk.partition("/")[2]


def vkey(pk: str, text: str) -> tuple:
    """The order key of a version already known to be valid for package `pk`."""
    return versions.key(eco_of(pk), text)


def need_eco(body: dict) -> str:
    eco = body.get("ecosystem", "plain")
    if not isinstance(eco, str) or eco not in ECOSYSTEMS:
        raise bad("ecosystem must be plain, wren, heron or crane")
    return eco


def need_version(eco: str, v, name: str = "version") -> tuple:
    t = versions.key(eco, v)
    if t is None:
        raise bad(f"{name} is not a valid {eco} version")
    return t


def need_windows(v) -> list:
    if not isinstance(v, list) or not v:
        raise bad("windows must be a non-empty list")
    for w in v:
        if not is_int(w) or w < 0 or w > 6:
            raise bad("windows entries must be integers from 0 to 6")
    if len(set(v)) != len(v):
        raise bad("windows entries must be distinct")
    return list(v)


def need_ranges(eco: str, v) -> list:
    if not isinstance(v, list) or not 1 <= len(v) <= 10:
        raise bad("ranges must hold 1 to 10 ranges")
    out = []
    for r in v:
        need_obj(r, ("introduced", "fixed"), (), "range")
        intro = None if r["introduced"] is None else need_version(eco, r["introduced"],
                                                                  "introduced")
        fixed = None if r["fixed"] is None else need_version(eco, r["fixed"], "fixed")
        if intro is not None and fixed is not None and not intro < fixed:
            raise bad("introduced must be older than fixed")
        out.append((intro, fixed))
    return out


def parse_ranges(eco: str, raw: list) -> list:
    return [(None if r["introduced"] is None else versions.key(eco, r["introduced"]),
             None if r["fixed"] is None else versions.key(eco, r["fixed"])) for r in raw]


def inside(v: tuple, ranges: list) -> bool:
    for intro, fixed in ranges:
        if (intro is None or v >= intro) and (fixed is None or v < fixed):
            return True
    return False


def fix_by_delta(severity: int) -> int:
    if severity >= 90:
        return 7
    if severity >= 70:
        return 30
    if severity >= 40:
        return 90
    return 180


def validate_reset(body) -> dict:
    need_obj(body, ("teams", "deployments", "feed_token", "scanner_token", "ops_token"))
    tokens = []
    for name in ("feed_token", "scanner_token", "ops_token"):
        if not isinstance(body[name], str) or not body[name]:
            raise bad(f"{name} must be a non-empty string")
        tokens.append(body[name])
    if not isinstance(body["teams"], list):
        raise bad("teams must be a list")
    team_ids = set()
    for t in body["teams"]:
        need_obj(t, ("team_id", "token"), (), "team")
        need_id(t["team_id"], "team_id")
        if t["team_id"] in team_ids:
            raise bad("team ids must be unique")
        team_ids.add(t["team_id"])
        if not isinstance(t["token"], str) or not t["token"]:
            raise bad("team token must be a non-empty string")
        tokens.append(t["token"])
    if len(set(tokens)) != len(tokens):
        raise bad("tokens must be unique")
    if not isinstance(body["deployments"], list):
        raise bad("deployments must be a list")
    dep_ids = set()
    for d in body["deployments"]:
        need_obj(d, ("deployment_id", "team_id", "criticality", "windows"), (), "deployment")
        need_id(d["deployment_id"], "deployment_id")
        if d["deployment_id"] in dep_ids:
            raise bad("deployment ids must be unique")
        dep_ids.add(d["deployment_id"])
        if not isinstance(d["team_id"], str) or d["team_id"] not in team_ids:
            raise bad("deployment team_id is not a listed team")
        need_int(d["criticality"], 1, 5, "criticality")
        need_windows(d["windows"])
    return body


# ---------------------------------------------------------------- state

class State(State4):
    """The whole service state in memory, rebuilt from the log on start (stage 4)."""

    def __init__(self, base: dict | None):
        self.base = base
        self.day = 0
        self._inside = inside
        self.teams: dict[str, dict] = {}
        self.deployments: dict[str, dict] = {}
        self.tokens: dict[str, str] = {}          # token -> caller
        self.caller_token: dict[str, str] = {}    # caller -> token
        self.ever_tokens: set[str] = set()
        self.releases: dict[str, list] = {}       # pk -> sorted [(order key, text)]
        self.release_by_key: dict[str, dict] = {} # pk -> {order key: text as released}
        self.yanked: dict[str, set] = {}          # pk -> order keys of yanked releases
        self.freezes: dict[str, list] = {}        # deployment_id -> [(from, until)]
        self.advisories: dict[str, dict] = {}     # aid -> the record as it is now
        self.adv_ranges: dict[str, list] = {}     # aid -> range keys as they are now
        self.adv_pk: dict[str, str] = {}          # advisory_id -> pk
        self.adv_by_pkg: dict[str, list] = {}
        self.exposures: dict[tuple, dict] = {}    # (deployment_id, advisory_id) -> exposure now
        self.by_dep: dict[str, set] = {}          # deployment_id -> advisory ids open
        self._dep_sorted: dict[str, list] = {}    # deployment_id -> sorted advisory ids (cache)
        self.by_adv: dict[str, set] = {}          # advisory_id -> deployment ids open
        # fix_by -> [open, open and exploited, sum base not exploited, sum base exploited]
        # over exposures not accepted now; base = criticality x severity
        self.agg: dict[int, list] = {}
        self.closer_cache: dict[str, dict] = {}
        self.target_cache: dict[str, dict] = {}
        self.class_cache: dict[str, dict] = {}
        self.pair_fix: dict[tuple, dict] = {}     # (deployment, package) -> {aid: fix_by}
        self.release_reqs: dict[str, dict] = {}   # pk -> {version key: [(dep pk, range keys)]}
        self.late_log: list = []                  # [(seq, "scan"|"flag", did|aid, day told)]
        self.plans: dict[int, dict] = {}
        self.idem: dict[tuple, tuple] = {}
        self._init_timelines()
        if base is not None:
            for t in base["teams"]:
                self.teams[t["team_id"]] = {"team_id": t["team_id"]}
                self._give("team:" + t["team_id"], t["token"])
            for role in ("feed", "scanner", "ops"):
                self._give(role, base[role + "_token"])
            for d in base["deployments"]:
                did = d["deployment_id"]
                self.by_dep[did] = set()
                self.dep_scans[did] = []
                self.crit_hist[did] = [(-1, 0, d["criticality"], list(d["windows"]))]
                self.deployments[did] = {
                    "deployment_id": did, "team_id": d["team_id"],
                    "criticality": d["criticality"], "windows": list(d["windows"]),
                    "packages": {}, "last_scan_day": None}

    # -- helpers
    def frozen(self, did: str, day: int) -> bool:
        return any(start <= day <= until for start, until in self.freezes.get(did, ()))

    def released_key(self, pk: str, text: str):
        """The order key of `text` if it is a released version of `pk`, else None."""
        k = versions.key(eco_of(pk), text)
        return k if k is not None and k in self.release_by_key.get(pk, {}) else None

    def _drop_caches(self, pk: str) -> None:
        self.closer_cache.pop(pk, None)
        self.target_cache.pop(pk, None)
        self.class_cache.pop(pk, None)

    def _give(self, caller: str, token: str) -> None:
        old = self.caller_token.get(caller)
        if old is not None:
            self.tokens.pop(old, None)
        self.tokens[token] = caller
        self.caller_token[caller] = token
        self.ever_tokens.add(token)

    def dep_aids(self, did: str) -> list:
        got = self._dep_sorted.get(did)
        if got is None:
            got = self._dep_sorted[did] = sorted(self.by_dep[did])
        return got

    def sorted_deps(self) -> list:
        got = getattr(self, "_sorted_deps", None)
        if got is None:
            got = self._sorted_deps = sorted(self.deployments)
        return got

    def requires(self, pk: str, text: str) -> list:
        got = self.release_reqs.get(pk)
        return got.get(vkey(pk, text), ()) if got else ()

    def compute_via_for(self, running: dict) -> dict:
        """pk -> sorted names of the top-level packages that reach it (stage 3)."""
        edges = {pk: [d for d, _ in self.requires(pk, v) if d in running]
                 for pk, v in running.items()}
        required = {d for ds in edges.values() for d in ds}
        via = {pk: set() for pk in running}
        for top in running:
            if top in required:
                continue
            name = name_of(top)
            seen, stack = set(), [top]
            while stack:
                pk = stack.pop()
                if pk in seen:
                    continue
                seen.add(pk)
                via[pk].add(name)
                stack.extend(edges[pk])
        return {pk: tuple(sorted(names)) for pk, names in via.items()}

    def _close(self, key: tuple) -> None:
        if key in self.exposures:
            self._agg_add(key, -1)
            pair = (key[0], self.exposures[key]["package"])
            del self.pair_fix[pair][key[1]]
            if not self.pair_fix[pair]:
                del self.pair_fix[pair]
            del self.exposures[key]
            self.by_dep[key[0]].discard(key[1])
            self._dep_sorted.pop(key[0], None)
            self.by_adv[key[1]].discard(key[0])

    def _refresh_adv(self, aid: str) -> None:
        """Re-work every live pair an advisory change can touch."""
        pk = self.adv_pk[aid]
        dids = set(self.by_adv.get(aid, ()))
        for did, dep in self.deployments.items():
            if pk in dep["packages"]:
                dids.add(did)
        for did in sorted(dids):
            self.refresh(did, aid)

    # -- events (each is a JSON-able dict; `apply` must be deterministic)
    def apply(self, ev: dict) -> None:
        kind = ev["k"]
        if ev.get("ok"):
            day = ev["day"]
            if day > self.day:
                self.advance(day)
                self.seq += 1
                self.raises.append((day, self.seq))
            else:
                self.seq += 1
            seq = self.seq
        else:
            day, seq = ev.get("day", self.day), self.seq
        if kind == "release":
            eco = ev.get("ecosystem", "plain")
            pkg = eco + "/" + ev["package"]
            ver = ev["version"]
            k = vkey(pkg, ver)
            bisect.insort(self.releases.setdefault(pkg, []), (k, ver))
            self.release_by_key.setdefault(pkg, {})[k] = ver
            reqs = ev.get("requires") or []
            if reqs:
                self.release_reqs.setdefault(pkg, {})[k] = [
                    (eco + "/" + r["package"], parse_ranges(eco, [r["range"]])) for r in reqs]
            self._drop_caches(pkg)
        elif kind == "advisory":
            raw = ev["advisory"]
            eco = raw.get("ecosystem", "plain")
            a = {"advisory_id": raw["advisory_id"], "ecosystem": eco, "package": raw["package"],
                 "ranges": raw["ranges"], "severity": raw["severity"],
                 "likelihood": raw["likelihood"], "published_day": raw["published_day"],
                 "exploited_day": raw["exploited_day"], "amended_day": None,
                 "withdrawn_day": None}
            aid, pkg = a["advisory_id"], eco + "/" + a["package"]
            self.advisories[aid] = a
            self.adv_pk[aid] = pkg
            ranges = parse_ranges(eco, a["ranges"])
            self.adv_ranges[aid] = ranges
            self.adv_hist[aid] = [(day, seq, ranges, a["severity"])]
            self.adv_by_pkg.setdefault(pkg, []).append(aid)
            self._drop_caches(pkg)
            self._refresh_adv(aid)
        elif kind == "amend":
            aid = ev["advisory_id"]
            a = self.advisories[aid]
            pkg = self.adv_pk[aid]
            if "ranges" in ev:
                a["ranges"] = ev["ranges"]
                self.adv_ranges[aid] = parse_ranges(a["ecosystem"], ev["ranges"])
            if "severity" in ev:
                a["severity"] = ev["severity"]
            a["amended_day"] = day
            self.adv_hist[aid].append((day, seq, self.adv_ranges[aid], a["severity"]))
            self._drop_caches(pkg)
            self._refresh_adv(aid)
        elif kind == "withdraw":
            aid = ev["advisory_id"]
            self.advisories[aid]["withdrawn_day"] = day
            self.adv_gone[aid] = (day, seq)
            self._drop_caches(self.adv_pk[aid])
            self._refresh_adv(aid)
        elif kind == "exploited":
            aid = ev["advisory_id"]
            since = ev.get("since", day)
            self.advisories[aid]["exploited_day"] = since
            self.adv_flag[aid] = (seq, since)
            if since < day:
                self.late_log.append((seq, "flag", aid, since))
            self.class_cache.pop(self.adv_pk[aid], None)
            for did in list(self.by_adv.get(aid, ())):
                self.reagg((did, aid))
        elif kind == "scan":
            did = ev["deployment_id"]
            dep = self.deployments[did]
            new = {(k if "/" in k else "plain/" + k): v for k, v in ev["packages"].items()}
            scan = {"day": day, "seq": seq, "packages": new,
                    "keys": {pk: vkey(pk, v) for pk, v in new.items()}}
            scans = self.dep_scans[did]
            bisect.insort(scans, scan, key=lambda s: (s["day"], s["seq"]))
            if day < self.day:
                self.late_log.append((seq, "scan", did, day))
            old = dep["packages"]
            dep["packages"] = scans[-1]["packages"]
            dep["last_scan_day"] = max(day, dep["last_scan_day"] or 0) \
                if dep["last_scan_day"] is not None else day
            aids = set(self.by_dep[did])
            for pk in set(old) | set(dep["packages"]):
                aids.update(self.adv_by_pkg.get(pk, ()))
            tls: dict = {}
            for aid in sorted(aids):
                self.refresh(did, aid, tls)
        elif kind == "change":
            did = ev["deployment_id"]
            dep = self.deployments[did]
            if "criticality" in ev:
                dep["criticality"] = ev["criticality"]
            if "windows" in ev:
                dep["windows"] = list(ev["windows"])
            self.crit_hist[did].append((day, seq, dep["criticality"], list(dep["windows"])))
            if "criticality" in ev:
                for aid in list(self.by_dep[did]):
                    self.reagg((did, aid))
        elif kind == "accept":
            did, aid = ev["deployment_id"], ev["advisory_id"]
            self.accepts.setdefault((did, aid), []).append((day, ev["until"], seq))
            heapq.heappush(self.expiry, (ev["until"], did, aid))
            self.reagg((did, aid))
        elif kind == "yank":
            pkg = ev["pk"]
            self.yanked.setdefault(pkg, set()).add(vkey(pkg, ev["version"]))
            self._drop_caches(pkg)
        elif kind == "freeze":
            self.freezes.setdefault(ev["deployment_id"], []).append((ev["from"], ev["until"]))
        elif kind == "token":
            self._give(ev["caller"], ev["token"])
        elif kind == "plan":
            self.plans[ev["day"]] = {"day": ev["day"], "slots": ev["slots"],
                                     "upgrades": ev["upgrades"]}
        elif kind == "floor":
            self.floor = max(self.floor, ev["floor"])
        elif kind == "known_floor":
            self.known_floor = max(self.known_floor, ev["known_floor"])
        elif kind == "none":
            pass
        else:
            raise ValueError(f"unknown event {kind}")
        rec = ev.get("i")
        if rec is not None:
            self.idem[(rec[0], rec[1])] = tuple(rec[2:])

    # -- views now
    def deployment_view(self, did: str) -> dict:
        d = self.deployments[did]
        return {"deployment_id": did, "team_id": d["team_id"], "criticality": d["criticality"],
                "windows": list(d["windows"]),
                "packages": [{"ecosystem": eco_of(p), "package": name_of(p),
                              "version": d["packages"][p]}
                             for p in sorted(d["packages"], key=lambda p: p.partition("/"))],
                "last_scan_day": d["last_scan_day"]}

    def exposure_view(self, key: tuple) -> dict:
        e = self.exposures[key]
        until = e["accepted_until"]
        return {"deployment_id": key[0], "advisory_id": key[1],
                "ecosystem": eco_of(e["package"]), "package": name_of(e["package"]),
                "version": e["version"], "via": list(e["via"]), "opened_day": e["opened_day"],
                "fix_by": e["fix_by"],
                "exploited": self.advisories[key[1]]["exploited_day"] is not None,
                "overdue": until is None and self.day > e["fix_by"],
                "accepted_until": until}

    def deployment_view_at(self, did: str, d: int) -> dict:
        dep = self.deployments[did]
        _, _, crit, windows = [h for h in self.crit_hist[did] if h[0] <= d][-1]
        scans = self.scans_at(did, d)
        packages = scans[-1]["packages"] if scans else {}
        return {"deployment_id": did, "team_id": dep["team_id"], "criticality": crit,
                "windows": list(windows),
                "packages": [{"ecosystem": eco_of(p), "package": name_of(p),
                              "version": packages[p]}
                             for p in sorted(packages, key=lambda p: p.partition("/"))],
                "last_scan_day": scans[-1]["day"] if scans else None}

    def accepted_on(self, did: str, aid: str, day: int) -> bool:
        return self.accepted_until_at(did, aid, day) is not None

    def weight(self, key: tuple, day: int) -> int:
        e = self.exposures[key]
        if e["accepted_until"] is not None:
            return 0
        adv = self.advisories[key[1]]
        w = self.deployments[key[0]]["criticality"] * adv["severity"]
        if adv["exploited_day"] is not None and adv["exploited_day"] <= day:
            w *= 10
        if day > e["fix_by"]:
            w *= 5
        return w


# ---------------------------------------------------------------- durable log

class Store:
    def __init__(self, path: str):
        self.conn = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
        self.conn.execute("PRAGMA journal_mode=WAL")
        self.conn.execute("PRAGMA synchronous=FULL")
        # checkpoints run on a background thread, not inside a request's commit
        self.conn.execute("PRAGMA wal_autocheckpoint=0")
        self.path = path
        self.conn.execute("CREATE TABLE IF NOT EXISTS log ("
                          "seq INTEGER PRIMARY KEY AUTOINCREMENT, doc TEXT NOT NULL)")

    def checkpoint_forever(self, stop: threading.Event, every: float = 1.0) -> None:
        conn = sqlite3.connect(self.path, check_same_thread=False, isolation_level=None)
        conn.execute("PRAGMA busy_timeout=100")
        while not stop.wait(every):
            try:
                conn.execute("PRAGMA wal_checkpoint(PASSIVE)")
            except sqlite3.Error:
                pass
        conn.close()

    def load(self) -> list:
        return [json.loads(r[0]) for r in self.conn.execute("SELECT doc FROM log ORDER BY seq")]

    def append_many(self, docs: list) -> None:
        self.conn.execute("BEGIN IMMEDIATE")
        try:
            self.conn.executemany("INSERT INTO log (doc) VALUES (?)",
                                  [(dumps(d),) for d in docs])
            self.conn.execute("COMMIT")
        except BaseException:
            self.conn.execute("ROLLBACK")
            raise

    def replace(self, docs: list) -> None:
        self.conn.execute("BEGIN IMMEDIATE")
        try:
            self.conn.execute("DELETE FROM log")
            self.conn.executemany("INSERT INTO log (doc) VALUES (?)",
                                  [(dumps(d),) for d in docs])
            self.conn.execute("COMMIT")
        except BaseException:
            self.conn.execute("ROLLBACK")
            raise


def dumps(obj) -> str:
    return json.dumps(obj, separators=(",", ":"), ensure_ascii=False)


def canonical(obj) -> str:
    return json.dumps(obj, separators=(",", ":"), sort_keys=True, ensure_ascii=False)


def _reject_constant(name):
    raise ValueError(f"invalid JSON constant {name}")


def parse_json(raw: bytes):
    try:
        text = raw.decode("utf-8")
        return json.loads(text, parse_constant=_reject_constant)
    except (UnicodeDecodeError, ValueError, RecursionError):
        raise bad("body is not valid JSON") from None


def build_state(log: list) -> State:
    if not log:
        return State(None)
    first = log[0]
    if first.get("k") != "base":
        raise ValueError("log does not start with a base")
    state = State(first["reset"])
    for ev in log[1:]:
        state.apply(ev)
    return state


def seal(log: list) -> str:
    return hmac.new(_MAC_KEY, canonical(log).encode("utf-8"), hashlib.sha256).hexdigest()


# ---------------------------------------------------------------- the service

class Response:
    __slots__ = ("status", "text", "content_type")

    def __init__(self, status: int, text: str | None,
                 content_type: str = "application/json"):
        self.status, self.text, self.content_type = status, text, content_type


def ok(status: int, obj) -> Response:
    return Response(status, dumps(obj))


def err(e: ApiError) -> Response:
    return Response(e.status, dumps({"error": {"code": e.code, "message": e.message}}))


class Service:
    def __init__(self, data_dir: str, planner_mode: str = "default"):
        os.makedirs(data_dir, exist_ok=True)
        self.store = Store(os.path.join(data_dir, "exposure.sqlite3"))
        self.log = self.store.load()
        self.state = build_state(self.log)
        self.lock = threading.Lock()
        self.cv = threading.Condition(threading.Lock())
        self.pending: list = []
        self.applied = self.durable = 0
        self.committing = False
        self.planner_mode = planner_mode
        self._stop = threading.Event()
        self._checkpointer = threading.Thread(target=self.store.checkpoint_forever,
                                              args=(self._stop,), daemon=True)
        self._checkpointer.start()

    def close(self) -> None:
        """Stop the checkpointer and close the database (tests; the server never stops)."""
        self._stop.set()
        self._checkpointer.join()
        self.store.conn.close()

    # -- entry point
    def handle(self, method: str, target: str, headers, body: bytes) -> Response:
        path, _, query = target.partition("?")
        parts = [unquote(p) for p in path.split("/")[1:]]
        if parts == ["health"] and method == "GET":
            return ok(200, {"status": "ok"})      # reflects no state: never waits
        t0 = time.perf_counter()
        with self.lock:
            t1 = time.perf_counter()
            try:
                resp = self._route(method, parts, path, query, headers, body)
            except ApiError as e:
                resp = err(e)
            seen = self.applied
        t2 = time.perf_counter()
        # nothing leaves before everything it may reflect is on disk (spec §2)
        self._wait_durable(seen)
        if TIMING and time.perf_counter() - t0 > 0.1:
            print(f"slow {method} {path}: lock wait {1000 * (t1 - t0):.0f} ms, work "
                  f"{1000 * (t2 - t1):.0f} ms, disk wait "
                  f"{1000 * (time.perf_counter() - t2):.0f} ms", flush=True)
        return resp

    # -- group commit: state changes are applied in memory under `lock`, queued in order,
    # and written in batches (one fsync per batch); every response waits for its batch.
    def _enqueue(self, ev: dict) -> None:
        with self.cv:
            self.pending.append(ev)
            self.applied += 1

    def _wait_durable(self, seq: int) -> None:
        with self.cv:
            while self.durable < seq:
                if self.committing or not self.pending:
                    self.cv.wait()
                    continue
                batch, self.pending = self.pending, []
                target = self.applied
                self.committing = True
                self.cv.release()
                try:
                    self.store.append_many(batch)
                except BaseException:  # pylint: disable=broad-exception-caught
                    # memory is ahead of disk: never answer from it; restart from the log
                    os._exit(70)
                finally:
                    self.cv.acquire()
                self.committing = False
                self.durable = target
                self.cv.notify_all()

    def _drain(self) -> None:
        """Called under `lock`: everything queued is on disk."""
        self._wait_durable(self.applied)

    def _route(self, method, parts, path, query, headers, body) -> Response:
        n = len(parts)
        if parts == ["health"]:
            self._method(method, "GET")
            return ok(200, {"status": "ok"})
        if parts == ["dashboard"]:
            self._method(method, "GET")
            return Response(200, dashboard.PAGE, "text/html; charset=utf-8")
        if parts == ["yanks"]:
            self._method(method, "POST")
            return self._mutate(headers, path, body, ("feed",), None, self._v_yank, self._x_yank)
        if parts == ["freezes"]:
            self._method(method, "POST")
            return self._mutate(headers, path, body, ("ops", "team"), None, self._v_freeze,
                                self._x_freeze)
        if n == 2 and parts[0] == "_test":
            if parts[1] == "reset":
                self._method(method, "POST")
                return self._reset(body)
            if parts[1] == "export":
                self._method(method, "GET")
                return self._export()
            if parts[1] == "import":
                self._method(method, "POST")
                return self._import(body)
            raise ApiError(404, "not_found", "no such endpoint")
        if parts == ["tokens"]:
            self._method(method, "POST")
            return self._mutate(headers, path, body, ("ops",), None, self._v_token, self._x_token)
        if parts == ["releases"]:
            self._method(method, "POST")
            return self._mutate(headers, path, body, ("feed",), None, self._v_release,
                                self._x_release)
        if parts == ["advisories"]:
            self._method(method, "POST")
            return self._mutate(headers, path, body, ("feed",), None, self._v_advisory,
                                self._x_advisory)
        if n == 2 and parts[0] == "advisories":
            self._method(method, "GET")
            self._auth(headers, ("ops",))
            adv = self.state.advisories.get(parts[1])
            if adv is None:
                raise ApiError(404, "not_found", "unknown advisory")
            return ok(200, {"advisory": dict(adv)})
        if parts == ["acceptances"]:
            self._method(method, "POST")
            return self._mutate(headers, path, body, ("ops", "team"), None, self._v_accept,
                                self._x_accept)
        if n == 3 and parts[0] == "advisories" and parts[2] in ("amendments", "withdrawal"):
            self._method(method, "POST")
            aid = parts[1]

            def check_adv():
                if aid not in self.state.advisories:
                    raise ApiError(404, "not_found", "unknown advisory")
                return aid
            if parts[2] == "amendments":
                return self._mutate(headers, path, body, ("feed",), check_adv, self._v_amend,
                                    self._x_amend)
            return self._mutate(headers, path, body, ("feed",), check_adv, self._v_withdraw,
                                self._x_withdraw)
        if n == 3 and parts[0] == "advisories" and parts[2] == "exploited":
            self._method(method, "POST")
            aid = parts[1]

            def check_path():
                if aid not in self.state.advisories:
                    raise ApiError(404, "not_found", "unknown advisory")
                return aid
            return self._mutate(headers, path, body, ("feed",), check_path, self._v_exploited,
                                self._x_exploited)
        if n == 2 and parts[0] == "deployments":
            self._method(method, "GET")
            caller = self._auth(headers, ("ops", "team"))
            did = parts[1]
            self._visible(caller, did)
            d = self._as_of(self._query(query))       # after the path id (DECISIONS 14)
            if d is not None and d < self.state.day:
                return ok(200, {"deployment": self.state.deployment_view_at(did, d)})
            return ok(200, {"deployment": self.state.deployment_view(did)})
        if n == 3 and parts[0] == "deployments" and parts[2] in ("scans", "changes"):
            self._method(method, "POST")
            did = parts[1]

            def check_dep():
                if did not in self.state.deployments:
                    raise ApiError(404, "not_found", "unknown deployment")
                return did
            if parts[2] == "scans":
                return self._mutate(headers, path, body, ("scanner",), check_dep, self._v_scan,
                                    self._x_scan)
            return self._mutate(headers, path, body, ("ops",), check_dep, self._v_change,
                                self._x_change)
        if parts == ["exposures"]:
            self._method(method, "GET")
            caller = self._auth(headers, ("ops", "team"))
            return self._exposures(caller, query)
        if parts == ["plans"]:
            self._method(method, "POST")
            return self._mutate(headers, path, body, ("ops",), None, self._v_plan, self._x_plan)
        if parts == ["summary"]:
            self._method(method, "GET")
            self._auth(headers, ("ops",))
            return self._summary(self._query(query))
        raise ApiError(404, "not_found", "no such endpoint")

    @staticmethod
    def _method(method: str, allowed: str) -> None:
        if method != allowed:
            raise ApiError(405, "method_not_allowed", f"use {allowed}")

    # -- auth
    def _auth(self, headers, allowed: tuple) -> str:
        value = headers.get("Authorization")
        token = None
        if value is not None:
            scheme, _, rest = value.strip().partition(" ")
            if scheme.lower() == "bearer" and rest.strip():
                token = rest.strip()
        caller = self.state.tokens.get(token) if token is not None else None
        if caller is None:
            raise ApiError(401, "unauthenticated", "missing or unknown token")
        kind = "team" if caller.startswith("team:") else caller
        if kind not in allowed:
            raise ApiError(403, "forbidden", "this caller may not make this call")
        return caller

    def _visible(self, caller: str, did: str) -> None:
        dep = self.state.deployments.get(did)
        if dep is None or (caller.startswith("team:") and dep["team_id"] != caller[5:]):
            raise ApiError(404, "not_found", "unknown deployment")

    # -- the generic state-changing request (spec §4 order, §12 idempotency)
    def _mutate(self, headers, path, raw, roles, check_path, validate, execute) -> Response:
        caller = self._auth(headers, roles)
        self._caller = caller
        key = headers.get("Idempotency-Key")
        key_ok = key is not None and 1 <= len(key) <= 200
        try:
            target = check_path() if check_path else None
            if not key_ok:
                raise bad("Idempotency-Key header of 1 to 200 characters is required")
            body = parse_json(raw)
            args = validate(body, target)
        except ApiError as e:
            if key_ok and (caller, key) not in self.state.idem:
                try:
                    h = hashlib.sha256(canonical(parse_json(raw)).encode()).hexdigest()
                except ApiError:
                    h = "raw:" + hashlib.sha256(raw).hexdigest()
                self._commit({"k": "none"}, caller, key, path, h, err(e))
            return err(e)
        h = hashlib.sha256(canonical(body).encode()).hexdigest()
        seen = self.state.idem.get((caller, key))
        if seen is not None:
            method, spath, shash, status, text = seen
            if spath == path and shash == h:
                return Response(status, text)
            raise ApiError(409, "idempotency_key_reuse", "key used for a different request")
        day = body["day"]
        floor = self.state.day
        if execute == self._x_scan:     # stage 4, Late scans
            floor = max(self.state.day - 14, self.state.known_floor)
        if day < floor:
            resp = err(ApiError(409, "stale_time", f"day {day} is before {self.state.day}"))
            self._commit({"k": "none"}, caller, key, path, h, resp)
            return resp
        try:
            ev, make_response = execute(args, day)
        except ApiError as e:
            resp = err(e)
            self._commit({"k": "none"}, caller, key, path, h, resp)
            return resp
        ev["day"] = day
        ev["ok"] = True
        # apply first so the response describes the new state, then commit both together
        self.state.apply(ev)
        resp = make_response()
        self._commit(ev, caller, key, path, h, resp, applied=True)
        return resp

    def _commit(self, ev, caller, key, path, h, resp: Response, applied=False) -> None:
        rec = [caller, key, "POST", path, h, resp.status, resp.text]
        ev["i"] = rec
        self._enqueue(ev)
        if applied:
            self.state.idem[(caller, key)] = tuple(rec[2:])
        else:
            self.state.apply(ev)
        self.log.append(ev)

    # -- validators: (body, path target) -> args ; executors: (args, day) -> (event, response fn)
    def _v_token(self, body, _):
        need_obj(body, ("token", "day"), ("role", "team_id"))
        need_day(body["day"])
        if not isinstance(body["token"], str) or not body["token"]:
            raise bad("token must be a non-empty string")
        if ("role" in body) == ("team_id" in body):
            raise bad("name exactly one of role and team_id")
        if "role" in body:
            if body["role"] not in ("feed", "scanner"):
                raise bad("role must be feed or scanner")
        else:
            need_id(body["team_id"], "team_id")
        return body

    def _x_token(self, body, day):
        if "team_id" in body:
            if body["team_id"] not in self.state.teams:
                raise ApiError(404, "not_found", "unknown team")
            caller, shown = "team:" + body["team_id"], {"team_id": body["team_id"]}
        else:
            caller, shown = body["role"], {"role": body["role"]}
        if body["token"] in self.state.ever_tokens:
            raise ApiError(409, "token_taken", "token is or was held by a caller")
        return ({"k": "token", "caller": caller, "token": body["token"]},
                lambda: ok(200, {"token": {**shown, "day": day}}))

    def _v_release(self, body, _):
        need_obj(body, ("package", "version", "day"), ("ecosystem", "requires"))
        eco = need_eco(body)
        need_pkg(body["package"])
        need_version(eco, body["version"])
        need_day(body["day"])
        reqs = body.get("requires", [])
        if not isinstance(reqs, list) or len(reqs) > 10:
            raise bad("requires must be a list of up to 10 requirements")
        names = set()
        for r in reqs:
            need_obj(r, ("package", "range"), (), "requirement")
            need_pkg(r["package"])
            if r["package"] == body["package"]:
                raise bad("a release cannot require its own package")
            if r["package"] in names:
                raise bad("a requirement names a package at most once")
            names.add(r["package"])
            need_ranges(eco, [r["range"]])
        return (eco, body)

    def _x_release(self, args, day):
        eco, body = args
        name, ver = body["package"], body["version"]
        if self.state.released_key(eco + "/" + name, ver) is not None:
            raise ApiError(409, "already_released", "this version is already released")
        reqs = [{"package": r["package"],
                 "range": {"introduced": r["range"]["introduced"], "fixed": r["range"]["fixed"]}}
                for r in body.get("requires", [])]
        ev = {"k": "release", "ecosystem": eco, "package": name, "version": ver}
        if reqs:
            ev["requires"] = reqs
        return (ev, lambda: ok(201, {"release": {"ecosystem": eco, "package": name,
                                                 "version": ver, "day": day,
                                                 "requires": reqs}}))

    def _v_yank(self, body, _):
        need_obj(body, ("package", "version", "day"), ("ecosystem",))
        eco = need_eco(body)
        need_pkg(body["package"])
        need_version(eco, body["version"])
        need_day(body["day"])
        return (eco, body)

    def _x_yank(self, args, day):
        eco, body = args
        pkg = eco + "/" + body["package"]
        k = self.state.released_key(pkg, body["version"])
        if k is None:
            raise ApiError(409, "unknown_release", "this version has not been released")
        if k in self.state.yanked.get(pkg, ()):
            raise ApiError(409, "already_yanked", "this release is already yanked")
        text = self.state.release_by_key[pkg][k]
        return ({"k": "yank", "pk": pkg, "version": text},
                lambda: ok(200, {"yank": {"ecosystem": eco, "package": body["package"],
                                          "version": text, "day": day}}))

    def _v_freeze(self, body, _):
        need_obj(body, ("deployment_id", "from", "until", "day"))
        day = need_day(body["day"])
        if not isinstance(body["deployment_id"], str):
            raise bad("deployment_id must be a string")
        if not is_int(body["from"]) or body["from"] < day:
            raise bad("from must be a day, at least day")
        if not is_int(body["until"]) or body["until"] < body["from"]:
            raise bad("until must be a day, at least from")
        return body

    def _x_freeze(self, body, day):
        did = body["deployment_id"]
        self._visible(self._caller, did)
        freeze = {"deployment_id": did, "from": body["from"], "until": body["until"],
                  "day": day}
        return ({"k": "freeze", "deployment_id": did, "from": body["from"],
                 "until": body["until"]},
                lambda: ok(201, {"freeze": freeze}))

    def _v_advisory(self, body, _):
        need_obj(body, ("advisory_id", "package", "ranges", "severity", "likelihood", "day"),
                 ("ecosystem",))
        need_id(body["advisory_id"], "advisory_id")
        eco = need_eco(body)
        need_pkg(body["package"])
        need_ranges(eco, body["ranges"])
        need_int(body["severity"], 0, 100, "severity")
        need_int(body["likelihood"], 0, 1000, "likelihood")
        need_day(body["day"])
        return body

    def _x_advisory(self, body, day):
        aid = body["advisory_id"]
        if aid in self.state.advisories:
            raise ApiError(409, "already_exists", "advisory already exists")
        adv = {"advisory_id": aid, "ecosystem": body.get("ecosystem", "plain"),
               "package": body["package"],
               "ranges": [{"introduced": r["introduced"], "fixed": r["fixed"]}
                          for r in body["ranges"]],
               "severity": body["severity"], "likelihood": body["likelihood"],
               "published_day": day, "exploited_day": None}
        return ({"k": "advisory", "advisory": adv},
                lambda: ok(201, {"advisory": dict(self.state.advisories[aid])}))

    def _v_exploited(self, body, aid):
        need_obj(body, ("day",), ("since",))
        day = need_day(body["day"])
        if "since" in body and (not is_int(body["since"]) or not 0 <= body["since"] <= day):
            raise bad("since must be a day from 0 to the flag's day")
        return (aid, body.get("since"))

    def _x_exploited(self, args, day):
        aid, since = args
        adv = self.state.advisories[aid]
        if adv["withdrawn_day"] is not None:
            raise ApiError(409, "withdrawn", "advisory withdrawn")
        if adv["exploited_day"] is not None:
            raise ApiError(409, "already_exploited", "advisory already flagged")
        if since is not None and since < adv["published_day"]:
            raise ApiError(409, "before_publication", "since is before the publication")
        ev = {"k": "exploited", "advisory_id": aid}
        if since is not None:
            ev["since"] = since
        return ev, lambda: ok(200, {"advisory": dict(self.state.advisories[aid])})

    def _v_amend(self, body, aid):
        need_obj(body, ("day",), ("ranges", "severity"))
        need_day(body["day"])
        if "ranges" not in body and "severity" not in body:
            raise bad("an amendment carries ranges or severity")
        if "ranges" in body:
            need_ranges(self.state.advisories[aid]["ecosystem"], body["ranges"])
        if "severity" in body:
            need_int(body["severity"], 0, 100, "severity")
        return (aid, body)

    def _x_amend(self, args, day):
        aid, body = args
        if self.state.advisories[aid]["withdrawn_day"] is not None:
            raise ApiError(409, "withdrawn", "advisory withdrawn")
        ev = {"k": "amend", "advisory_id": aid}
        if "ranges" in body:
            ev["ranges"] = [{"introduced": r["introduced"], "fixed": r["fixed"]}
                            for r in body["ranges"]]
        if "severity" in body:
            ev["severity"] = body["severity"]
        return ev, lambda: ok(200, {"advisory": dict(self.state.advisories[aid])})

    def _v_withdraw(self, body, aid):
        need_obj(body, ("day",))
        need_day(body["day"])
        return aid

    def _x_withdraw(self, aid, day):
        if self.state.advisories[aid]["withdrawn_day"] is not None:
            raise ApiError(409, "withdrawn", "advisory withdrawn")
        return ({"k": "withdraw", "advisory_id": aid},
                lambda: ok(200, {"advisory": dict(self.state.advisories[aid])}))

    def _v_accept(self, body, _):
        need_obj(body, ("deployment_id", "advisory_id", "until", "day"))
        day = need_day(body["day"])
        if not isinstance(body["deployment_id"], str) or not isinstance(body["advisory_id"], str):
            raise bad("deployment_id and advisory_id must be strings")
        if not is_int(body["until"]) or body["until"] < day:
            raise bad("until must be a day, at least day")
        return body

    def _x_accept(self, body, day):
        did, aid = body["deployment_id"], body["advisory_id"]
        self._visible(self._caller, did)
        if (did, aid) not in self.state.exposures:
            raise ApiError(409, "not_exposed", "the deployment has no open exposure to it")
        made = {"deployment_id": did, "advisory_id": aid, "from": day, "until": body["until"]}
        return ({"k": "accept", "deployment_id": did, "advisory_id": aid,
                 "until": body["until"]},
                lambda: ok(201, {"acceptance": made}))

    def _v_scan(self, body, did):
        need_obj(body, ("day", "packages"))
        need_day(body["day"])
        if not isinstance(body["packages"], list):
            raise bad("packages must be a list")
        running = {}
        for p in body["packages"]:
            need_obj(p, ("package", "version"), ("ecosystem",), "package entry")
            eco = need_eco(p)
            need_pkg(p["package"])
            need_version(eco, p["version"])
            pk = eco + "/" + p["package"]
            if pk in running:
                raise bad("a package is listed twice")
            running[pk] = p["version"]
        return (did, running)

    def _x_scan(self, args, day):
        did, running = args
        for pkg, ver in running.items():
            if self.state.released_key(pkg, ver) is None:
                raise ApiError(409, "unknown_release",
                               f"{eco_of(pkg)} {name_of(pkg)} {ver} has not been released")
        return ({"k": "scan", "deployment_id": did, "packages": running},
                lambda: ok(200, {"deployment": self.state.deployment_view(did)}))

    def _v_change(self, body, did):
        need_obj(body, ("day",), ("criticality", "windows"))
        need_day(body["day"])
        if "criticality" not in body and "windows" not in body:
            raise bad("a change carries criticality or windows")
        if "criticality" in body:
            need_int(body["criticality"], 1, 5, "criticality")
        if "windows" in body:
            need_windows(body["windows"])
        return (did, body)

    def _x_change(self, args, day):
        did, body = args
        ev = {"k": "change", "deployment_id": did}
        for name in ("criticality", "windows"):
            if name in body:
                ev[name] = body[name]
        return ev, lambda: ok(200, {"deployment": self.state.deployment_view(did)})

    def _v_plan(self, body, _):
        need_obj(body, ("day", "slots"))
        need_day(body["day"])
        need_int(body["slots"], 0, 1000, "slots")
        return body

    def _x_plan(self, body, day):
        if day in self.state.plans:
            raise ApiError(409, "already_planned", "this day already has a plan")
        slots = body["slots"]
        upgrades = planner.plan(self.state, day, slots, self.planner_mode)
        return ({"k": "plan", "slots": slots, "upgrades": upgrades},
                lambda: ok(201, {"plan": {"day": day, "slots": slots, "upgrades": upgrades}}))

    # -- reads
    def _exposures(self, caller: str, query: str) -> Response:
        try:
            params = parse_qs(query, keep_blank_values=True, strict_parsing=False)
        except ValueError:
            raise bad("bad query string") from None
        for name, values in params.items():
            if name in ("deployment_id", "limit", "after", "ecosystem") and len(values) != 1:
                raise bad(f"{name} given more than once")
        team = caller[5:] if caller.startswith("team:") else None
        only = None
        if "deployment_id" in params:
            only = params["deployment_id"][0]
            self._visible(caller, only)
        limit = 100
        if "limit" in params:
            text = params["limit"][0]
            if not re.fullmatch(r"[0-9]{1,6}", text) or not 1 <= int(text) <= 500:
                raise bad("limit must be an integer from 1 to 500")
            limit = int(text)
        eco = None
        if "ecosystem" in params:
            eco = params["ecosystem"][0]
            if eco not in ECOSYSTEMS:
                raise bad("ecosystem must be plain, wren, heron or crane")
            eco += "/"
        after = None
        if "after" in params:
            pieces = params["after"][0].split("/")
            if len(pieces) != 2 or not all(ID_RE.fullmatch(p) for p in pieces):
                raise bad("after must be <deployment_id>/<advisory_id>")
            after = (pieces[0], pieces[1])
        st = self.state
        as_of = self._as_of(params)                      # checked after limit and after
        cut = self._known(params, as_of)                 # checked after as_of
        if as_of is not None and (as_of < st.day or cut < INF):
            return self._exposures_at(as_of, cut, team, only, eco, after, limit)
        dids = [only] if only is not None else st.sorted_deps()
        first = 0
        if after is not None:
            first = bisect.bisect_left(dids, after[0])
        out, has_more = [], False
        for i in range(first, len(dids)):
            did = dids[i]
            if after is not None and did < after[0]:
                continue
            if team is not None and st.deployments[did]["team_id"] != team:
                continue
            aids = st.dep_aids(did)
            j = bisect.bisect_right(aids, after[1]) if after is not None and did == after[0] \
                else 0
            for aid in aids[j:]:
                if eco is not None and not st.adv_pk[aid].startswith(eco):
                    continue
                if len(out) == limit:
                    has_more = True
                    break
                out.append(st.exposure_view((did, aid)))
            if has_more:
                break
        return ok(200, {"exposures": out, "has_more": has_more})

    @staticmethod
    def _query(query: str) -> dict:
        try:
            return parse_qs(query, keep_blank_values=True, strict_parsing=False)
        except ValueError:
            raise bad("bad query string") from None

    def _as_of(self, params: dict):
        """`as_of` (stage 3): a day from the import floor to the highest accepted day."""
        if "as_of" not in params:
            return None
        values = params["as_of"]
        if len(values) != 1 or not re.fullmatch(r"[0-9]{1,12}", values[0]):
            raise bad("as_of must be a day")
        d = int(values[0])
        if d > self.state.day:
            raise bad("as_of is after the highest accepted day")
        if d < self.state.floor:
            raise bad("as_of is before the history this service holds")
        return d

    def _known(self, params: dict, as_of):
        """`known` (stage 4): with `as_of`, a day from `as_of` to the highest accepted day.
        Returns the cut of the view: the first request sequence that does not count."""
        if "known" not in params:
            return INF
        values = params["known"]
        if as_of is None:
            raise bad("known needs as_of")
        if len(values) != 1 or not re.fullmatch(r"[0-9]{1,12}", values[0]):
            raise bad("known must be a day")
        k = int(values[0])
        if k < as_of or k > self.state.day:
            raise bad("known must be from as_of to the highest accepted day")
        if k < self.state.known_floor:
            raise bad("known is before what this service was told")
        return self.state.cut_of(k)

    def _exposures_at(self, d, cut, team, only, eco, after, limit) -> Response:
        st = self.state
        dids = [only] if only is not None else st.sorted_deps()
        first = bisect.bisect_left(dids, after[0]) if after is not None else 0
        out, has_more = [], False
        for i in range(first, len(dids)):
            did = dids[i]
            if team is not None and st.deployments[did]["team_id"] != team:
                continue
            rows = st.rows_of(did, d, cut, eco)
            if after is not None and did == after[0]:
                rows = [r for r in rows if r[0] > after[1]]
            for _, row in rows:
                if len(out) == limit:
                    has_more = True
                    break
                out.append(row)
            if has_more:
                break
        return ok(200, {"exposures": out, "has_more": has_more})

    def _summary(self, params: dict) -> Response:
        st = self.state
        as_of = self._as_of(params)
        cut = self._known(params, as_of)
        d = st.day if as_of is None else as_of
        if d == st.day and cut == INF:
            buckets, acc = st.agg, st.acc
        else:
            buckets, acc = st.summary_at(d, cut)
        open_n, exploited = acc[0], acc[1]      # accepted: open, maybe exploited, weight 0
        overdue = risk = 0
        for fix_by, (n, n_expl, base_plain, base_expl) in buckets.items():
            late = d > fix_by
            open_n += n
            exploited += n_expl
            if late:
                overdue += n
            risk += (base_plain + 10 * base_expl) * (5 if late else 1)
        return ok(200, {"day": d, "open_exposures": open_n, "overdue": overdue,
                        "exploited_open": exploited, "risk": risk})

    # -- test endpoints
    def _reset(self, raw: bytes) -> Response:
        body = validate_reset(parse_json(raw))
        base = {"k": "base", "reset": body}
        state = State(body)
        self._drain()
        self.store.replace([base])
        self.state, self.log = state, [base]
        return Response(204, None)

    def _export(self) -> Response:
        log = self.log if self.log else []
        return ok(200, {"format": EXPORT_FORMAT, "log": log, "seal": seal(log)})

    def _import(self, raw: bytes) -> Response:
        doc = parse_json(raw)
        if not isinstance(doc, dict) or set(doc) != {"format", "log", "seal"} or \
                doc["format"] not in (EXPORT_FORMAT, STAGE3_FORMAT, STAGE2_FORMAT,
                                      STAGE1_FORMAT) or \
                not isinstance(doc["log"], list) or \
                not isinstance(doc["seal"], str) or \
                not hmac.compare_digest(doc["seal"], seal(doc["log"])):
            raise bad("not a document this service exported")
        try:
            state = build_state(doc["log"])
        except Exception:  # pylint: disable=broad-exception-caught
            raise bad("document does not describe a valid state") from None
        log = list(doc["log"])
        if doc["format"] in (STAGE2_FORMAT, STAGE1_FORMAT) and log:
            # an earlier stage kept no history: reads of the past start at its last day
            ev = {"k": "floor", "floor": state.day}
            state.apply(ev)
            log.append(ev)
        if doc["format"] != EXPORT_FORMAT and log:
            # stage 4, Upgrades: no late scan before, and no `known` earlier than, its last day
            ev = {"k": "known_floor", "known_floor": state.day}
            state.apply(ev)
            log.append(ev)
        self._drain()
        self.store.replace(log)
        self.state, self.log = state, log
        return Response(204, None)
