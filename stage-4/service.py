"""Request handling: routing, the §4 check order, validation, idempotency, effects.

`Service.handle(...)` is transport-free: the HTTP server and the tests both call it. One lock
serializes the work of each request; a request answers only once an fsync covers its record.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import threading
from urllib.parse import parse_qs, unquote

import dashboard
import planner
from journal import Journal
from rules import ECOSYSTEMS, ID_RE, is_id, is_package, key, order
from state import State, package_rows

# Export documents this service produces, and the stage-1 service's, which it also restores.
EXPORT_FORMAT = "exposure-service/stage-4"
EXPORT_KEYS = {"exposure-service/stage-4": b"exposure-stage-4-export-v1",
               "exposure-service/stage-3": b"exposure-stage-3-export-v1",
               "exposure-service/stage-2": b"exposure-stage-2-export-v1",
               "exposure-service/stage-1": b"exposure-stage-1-export-v1"}
AFTER_RE = f"{ID_RE.pattern}/{ID_RE.pattern}"

LATE_SCAN_DAYS = 14

IDEMPOTENT_ROUTES = {"releases", "advisories", "exploited", "amendments", "withdrawal",
                     "acceptances", "scans", "changes", "tokens",
                     "plans", "yanks", "freezes"}


class Refusal(Exception):
    def __init__(self, status: int, code: str, message: str = ""):
        super().__init__(code)
        self.status, self.code, self.message = status, code, message or code


def invalid(message: str) -> Refusal:
    return Refusal(422, "validation_failed", message)


def error_body(status: int, code: str, message: str) -> tuple[int, dict]:
    return status, {"error": {"code": code, "message": message}}


def canonical(value) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sign(records: list, fmt: str = EXPORT_FORMAT) -> str:
    return hmac.new(EXPORT_KEYS[fmt], canonical(records).encode("utf-8"),
                    hashlib.sha256).hexdigest()


# ---- validation helpers -------------------------------------------------------------------

def is_int(value) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def obj(value, required: tuple, optional: tuple = (), what: str = "body") -> dict:
    if not isinstance(value, dict):
        raise invalid(f"{what} must be an object")
    for name in value:
        if name not in required and name not in optional:
            raise invalid(f"{what} has an unknown field {name!r}")
    for name in required:
        if name not in value:
            raise invalid(f"{what} is missing {name!r}")
    return value


def integer(value, low: int, high: int | None, what: str) -> int:
    if not is_int(value) or value < low or (high is not None and value > high):
        raise invalid(f"{what} must be an integer from {low}" +
                      (f" to {high}" if high is not None else " up"))
    return value


def day_of(body: dict) -> int:
    return integer(body["day"], 0, None, "day")


def ecosystem_of(body: dict) -> str:
    """A body's optional `ecosystem` (stage 2): `plain` when absent."""
    ecosystem = body.get("ecosystem", "plain")
    if ecosystem not in ECOSYSTEMS:
        raise invalid("ecosystem must be plain, wren, heron or crane")
    return ecosystem


def version_text(value, ecosystem: str, what: str) -> tuple:
    ordered = order(ecosystem, value)
    if ordered is None:
        raise invalid(f"{what} is not a {ecosystem} version")
    return ordered


def package_name(value) -> str:
    if not is_package(value):
        raise invalid("package is not a package name")
    return value


def an_id(value, what: str) -> str:
    if not is_id(value):
        raise invalid(f"{what} is not an id")
    return value


def windows_of(value) -> list:
    if not isinstance(value, list) or not value:
        raise invalid("windows must be a non-empty list")
    for w in value:
        integer(w, 0, 6, "a window")
    if len(set(value)) != len(value):
        raise invalid("windows must be distinct")
    return list(value)


def validate_reset(body) -> dict:
    obj(body, ("teams", "deployments", "feed_token", "scanner_token", "ops_token"))
    if not isinstance(body["teams"], list) or not isinstance(body["deployments"], list):
        raise invalid("teams and deployments must be lists")
    tokens, teams, deployments = [], set(), set()
    for team in body["teams"]:
        obj(team, ("team_id", "token"), what="a team")
        an_id(team["team_id"], "team_id")
        if team["team_id"] in teams:
            raise invalid("team ids must be unique")
        teams.add(team["team_id"])
        tokens.append(team["token"])
    for row in body["deployments"]:
        obj(row, ("deployment_id", "team_id", "criticality", "windows"), what="a deployment")
        an_id(row["deployment_id"], "deployment_id")
        if row["deployment_id"] in deployments:
            raise invalid("deployment ids must be unique")
        deployments.add(row["deployment_id"])
        if not isinstance(row["team_id"], str) or row["team_id"] not in teams:
            raise invalid("a deployment's team_id must be a listed team")
        integer(row["criticality"], 1, 5, "criticality")
        windows_of(row["windows"])
    tokens += [body["feed_token"], body["scanner_token"], body["ops_token"]]
    for token in tokens:
        if not isinstance(token, str) or not token:
            raise invalid("tokens must be non-empty strings")
    if len(set(tokens)) != len(tokens):
        raise invalid("tokens must be unique")
    return body


# ---- the service --------------------------------------------------------------------------

class Service:
    def __init__(self, data_dir: str, policy: str | None = None, sync: bool = True):
        self.lock = threading.Lock()
        self.journal = Journal(data_dir, sync)
        self.policy = policy or "improved"
        self.records: list[dict] = []
        self.state = State()
        records = self.journal.load()
        if records:
            self.state = self.replay(records)
            self.records = records

    # ---- replay / transfer ---------------------------------------------------------------

    @staticmethod
    def replay(records: list) -> State:
        """Rebuild state from journal records. Raises on any record it cannot apply."""
        if not isinstance(records, list) or not records:
            raise ValueError("no records")
        first = records[0]
        if not isinstance(first, dict) or first.get("k") != "reset":
            raise ValueError("journal does not start with a reset")
        state = State(validate_reset(first["body"]))
        for record in records[1:]:
            if isinstance(record, dict) and record.get("k") == "floor":
                state.floor = max(state.floor, record["day"])
                state.scan_floor = max(state.scan_floor, record["day"])
                continue
            if isinstance(record, dict) and record.get("k") == "scan_floor":
                state.scan_floor = max(state.scan_floor, record["day"])
                continue
            if not isinstance(record, dict) or record.get("k") != "idem":
                raise ValueError("unknown record")
            if record.get("e") is not None:
                state.apply(record["e"])
            state.idem[(record["c"], record["key"])] = (
                record["p"], record["b"], record["s"], record["r"])
        return state

    def export(self) -> dict:
        records = self.records
        return {"format": EXPORT_FORMAT, "records": records, "signature": sign(records)}

    def import_(self, document) -> None:
        if not isinstance(document, dict) or document.get("format") not in EXPORT_KEYS or \
                set(document) != {"format", "records", "signature"}:
            raise invalid("not an export of this service")
        records = document["records"]
        if not isinstance(document["signature"], str) or \
                not hmac.compare_digest(document["signature"], sign(records, document["format"])):
            raise invalid("not an export of this service")
        try:
            state = self.replay(records)
        except Exception as error:  # pylint: disable=broad-exception-caught
            raise invalid(f"export cannot be restored: {error}") from None
        records = list(records)
        if document["format"] in ("exposure-service/stage-1", "exposure-service/stage-2"):
            # No history of earlier days: as_of, known and late scans start at its last day.
            records.append({"k": "floor", "day": state.accepted})
            state.floor = max(state.floor, state.accepted)
            state.scan_floor = max(state.scan_floor, state.accepted)
        elif document["format"] != EXPORT_FORMAT:
            # A stage-3 export: scans and `known` start at its last day.
            records.append({"k": "scan_floor", "day": state.accepted})
            state.scan_floor = max(state.scan_floor, state.accepted)
        self.journal.rewrite(records)
        self.state, self.records = state, records

    # ---- entry point ---------------------------------------------------------------------

    def handle(self, method: str, target: str, headers: dict, raw: bytes) -> tuple[int, object]:
        """Answer one request: (status, JSON-able body or None)."""
        with self.lock:
            try:
                answer = self._route(method, target, headers, raw)
            except Refusal as refusal:
                answer = error_body(refusal.status, refusal.code, refusal.message)
            journal = self.journal
            seq = journal.mark()
        # Outside the lock: wait until an fsync covers this request's record and every record
        # the answer may reflect. Concurrent waiters share one fsync (group commit).
        journal.wait(seq)
        return answer

    def _route(self, method, target, headers, raw):
        path, _, query = target.partition("?")
        parts = [unquote(p) for p in path.strip("/").split("/")] if path.strip("/") else []
        if parts == ["health"] and method == "GET":
            return 200, {"status": "ok"}
        if parts == ["dashboard"] and method == "GET":
            return 200, DASHBOARD
        if parts[:1] == ["_test"]:
            return self._test(method, parts[1:], raw)
        route = self._match(method, parts)
        if route is None:
            raise Refusal(404, "not_found", "no such route")
        name, ids = route
        caller = self._caller(headers)
        allowed = PERMISSIONS[name]
        kind = caller.split(":", 1)[0]
        if kind not in allowed:
            raise Refusal(403, "forbidden", "this caller may not make this call")
        self._check_path(name, ids, caller)
        if name in IDEMPOTENT_ROUTES:
            return self._mutate(name, ids, caller, headers, raw, "/" + "/".join(parts))
        return self._read(name, ids, caller, query)

    @staticmethod
    def _match(method, parts):
        n = len(parts)
        if method == "POST":
            if parts == ["tokens"]:
                return "tokens", ()
            if parts == ["releases"]:
                return "releases", ()
            if parts == ["advisories"]:
                return "advisories", ()
            if parts == ["plans"]:
                return "plans", ()
            if parts == ["yanks"]:
                return "yanks", ()
            if parts == ["freezes"]:
                return "freezes", ()
            if n == 3 and parts[0] == "advisories" and parts[2] in ("exploited", "amendments",
                                                                      "withdrawal"):
                return parts[2], (parts[1],)
            if parts == ["acceptances"]:
                return "acceptances", ()
            if n == 3 and parts[0] == "deployments" and parts[2] in ("scans", "changes"):
                return parts[2], (parts[1],)
        elif method == "GET":
            if parts == ["exposures"]:
                return "exposures", ()
            if parts == ["summary"]:
                return "summary", ()
            if n == 2 and parts[0] == "advisories":
                return "advisory", (parts[1],)
            if n == 2 and parts[0] == "deployments":
                return "deployment", (parts[1],)
        return None

    def _caller(self, headers) -> str:
        value = headers.get("authorization")
        if not value or not value.startswith("Bearer "):
            raise Refusal(401, "unauthenticated", "a bearer token is required")
        caller = self.state.tokens.get(value[len("Bearer "):])
        if caller is None:
            raise Refusal(401, "unauthenticated", "unknown token")
        return caller

    def _check_path(self, name, ids, caller) -> None:
        state = self.state
        if name in ("exploited", "advisory", "amendments", "withdrawal"):
            if ids[0] not in state.advisories:
                raise Refusal(404, "not_found", "no such advisory")
        elif name in ("scans", "changes", "deployment"):
            dep = state.deployments.get(ids[0])
            if dep is None or (caller.startswith("team:") and dep.team_id != caller[5:]):
                raise Refusal(404, "not_found", "no such deployment")

    # ---- /_test --------------------------------------------------------------------------

    def _test(self, method, parts, raw):
        if method == "POST" and parts == ["reset"]:
            body = validate_reset(self._json(raw))
            body = json.loads(canonical(body))
            records = [{"k": "reset", "body": body}]
            self.journal.rewrite(records)
            self.state, self.records = State(body), records
            return 204, None
        if method == "GET" and parts == ["export"]:
            return 200, self.export()
        if method == "POST" and parts == ["import"]:
            self.import_(self._json(raw))
            return 204, None
        raise Refusal(404, "not_found", "no such route")

    @staticmethod
    def _json(raw: bytes):
        try:
            return json.loads(raw.decode("utf-8"), parse_constant=_no_constant)
        except (ValueError, UnicodeDecodeError):
            raise invalid("the body is not JSON") from None

    # ---- writes --------------------------------------------------------------------------

    def _mutate(self, name, ids, caller, headers, raw, path):
        key = headers.get("idempotency-key")
        if key is None or not 1 <= len(key) <= 200:
            raise invalid("an Idempotency-Key header of 1 to 200 characters is required")
        body = self._json(raw)
        if name == "amendments":        # ranges are in the advisory's ecosystem
            _v_amendments(body, self.state.advisories[ids[0]].ecosystem)
        else:
            VALIDATORS[name](body)
        scope = caller
        canon = canonical(body)
        seen = self.state.idem.get((scope, key))
        if seen is not None:
            if seen[0] != path or seen[1] != canon:
                raise Refusal(409, "idempotency_key_reuse",
                              "this key was used with another request")
            return seen[2], seen[3]
        state = self.state
        effect = None
        earliest = state.accepted
        if name == "scans":     # stage 4: a scan may arrive up to 14 days late
            earliest = max(state.accepted - LATE_SCAN_DAYS, state.scan_floor)
        if body["day"] < earliest:
            status, answer = error_body(409, "stale_time",
                                        f"day {body['day']} is before day {earliest}")
        else:
            try:
                effect, status, answer = getattr(self, f"_do_{name}")(ids, body, caller)
            except Refusal as refusal:
                status, answer = error_body(refusal.status, refusal.code, refusal.message)
        record = {"k": "idem", "c": scope, "key": key, "p": path, "b": canon,
                  "s": status, "r": answer, "e": effect}
        if effect is not None:
            state.apply(effect)
        state.idem[(scope, key)] = (path, canon, status, answer)
        self.journal.append(record)
        self.records.append(record)
        return status, answer

    def _do_releases(self, ids, body, caller):
        ecosystem = ecosystem_of(body)
        ordered = order(ecosystem, body["version"])
        if self.state.release_of(key(ecosystem, body["package"]), ordered) is not None:
            raise Refusal(409, "already_released", "this version is already released")
        release = {"ecosystem": ecosystem, "package": body["package"],
                   "version": body["version"], "day": body["day"],
                   "requires": [{"package": r["package"],
                                 "range": {"introduced": r["range"]["introduced"],
                                           "fixed": r["range"]["fixed"]}}
                                for r in body.get("requires", [])]}
        return {"op": "release", **release}, 201, {"release": release}

    def _do_yanks(self, ids, body, caller):
        ecosystem = ecosystem_of(body)
        found = self.state.release_of(key(ecosystem, body["package"]),
                                      order(ecosystem, body["version"]))
        if found is None:
            raise Refusal(409, "unknown_release", "this version is not released")
        if found.yanked:
            raise Refusal(409, "already_yanked", "this release is already yanked")
        yank = {"ecosystem": ecosystem, "package": body["package"], "version": found.text,
                "day": body["day"]}
        return {"op": "yank", **yank}, 200, {"yank": yank}

    def _do_freezes(self, ids, body, caller):
        dep = self.state.deployments.get(body["deployment_id"])
        if dep is None or (caller.startswith("team:") and dep.team_id != caller[5:]):
            raise Refusal(404, "not_found", "no such deployment")
        freeze = {"deployment_id": body["deployment_id"], "from": body["from"],
                  "until": body["until"], "day": body["day"]}
        return {"op": "freeze", **freeze}, 201, {"freeze": freeze}

    def _do_advisories(self, ids, body, caller):
        if body["advisory_id"] in self.state.advisories:
            raise Refusal(409, "already_exists", "this advisory already exists")
        record = {"advisory_id": body["advisory_id"], "ecosystem": ecosystem_of(body),
                  "package": body["package"],
                  "ranges": [{"introduced": r["introduced"], "fixed": r["fixed"]}
                             for r in body["ranges"]],
                  "severity": body["severity"], "likelihood": body["likelihood"],
                  "published_day": body["day"], "exploited_day": None}
        shown = {**record, "amended_day": None, "withdrawn_day": None}
        return {"op": "advisory", "day": body["day"], "advisory": record}, 201, \
            {"advisory": shown}

    def _do_exploited(self, ids, body, caller):
        advisory = self.state.advisories[ids[0]]
        if advisory.withdrawn_day is not None:
            raise Refusal(409, "withdrawn", "this advisory is withdrawn")
        if advisory.exploited_day is not None:
            raise Refusal(409, "already_exploited", "this advisory is already flagged")
        since = body.get("since", body["day"])
        if since < advisory.published_day:
            raise Refusal(409, "before_publication", "since is before the publication")
        record = advisory.record()
        record["exploited_day"] = since
        effect = {"op": "exploited", "advisory_id": ids[0], "day": body["day"]}
        if "since" in body:
            effect["since"] = since
        return effect, 200, {"advisory": record}

    def _do_amendments(self, ids, body, caller):
        advisory = self.state.advisories[ids[0]]
        if advisory.withdrawn_day is not None:
            raise Refusal(409, "withdrawn", "this advisory is withdrawn")
        record = advisory.record()
        effect = {"op": "amend", "advisory_id": ids[0], "day": body["day"]}
        if "ranges" in body:
            effect["ranges"] = [{"introduced": r["introduced"], "fixed": r["fixed"]}
                                for r in body["ranges"]]
            record["ranges"] = effect["ranges"]
        if "severity" in body:
            effect["severity"] = record["severity"] = body["severity"]
        record["amended_day"] = body["day"]
        return effect, 200, {"advisory": record}

    def _do_withdrawal(self, ids, body, caller):
        advisory = self.state.advisories[ids[0]]
        if advisory.withdrawn_day is not None:
            raise Refusal(409, "withdrawn", "this advisory is withdrawn")
        record = advisory.record()
        record["withdrawn_day"] = body["day"]
        return {"op": "withdraw", "advisory_id": ids[0], "day": body["day"]}, 200, \
            {"advisory": record}

    def _do_acceptances(self, ids, body, caller):
        state = self.state
        dep = state.deployments.get(body["deployment_id"])
        if dep is None or (caller.startswith("team:") and dep.team_id != caller[5:]):
            raise Refusal(404, "not_found", "no such deployment")
        if body["advisory_id"] not in dep.exposures:
            raise Refusal(409, "not_exposed", "the deployment has no open exposure to it")
        acceptance = {"deployment_id": body["deployment_id"],
                      "advisory_id": body["advisory_id"], "from": body["day"],
                      "until": body["until"]}
        return {"op": "accept", **acceptance, "day": body["day"]}, 201, \
            {"acceptance": acceptance}

    def _do_scans(self, ids, body, caller):
        rows = []
        for row in body["packages"]:
            ecosystem = ecosystem_of(row)
            if self.state.release_of(key(ecosystem, row["package"]),
                                     order(ecosystem, row["version"])) is None:
                raise Refusal(409, "unknown_release",
                              f"{ecosystem} {row['package']} {row['version']} is not released")
            rows.append([ecosystem, row["package"], row["version"]])
        effect = {"op": "scan", "deployment_id": ids[0], "day": body["day"], "packages": rows}
        record = self.state.deployments[ids[0]].record()
        record["packages"] = package_rows((key(e, p), v) for e, p, v in rows)
        record["last_scan_day"] = body["day"]
        return effect, 200, {"deployment": record}

    def _do_changes(self, ids, body, caller):
        effect = {"op": "change", "deployment_id": ids[0], "day": body["day"]}
        record = self.state.deployments[ids[0]].record()
        for name in ("criticality", "windows"):
            if name in body:
                effect[name] = body[name]
                record[name] = body[name]
        return effect, 200, {"deployment": record}

    def _do_tokens(self, ids, body, caller):
        state = self.state
        if "team_id" in body:
            if body["team_id"] not in state.teams:
                raise Refusal(404, "not_found", "no such team")
            who, shown = f"team:{body['team_id']}", {"team_id": body["team_id"]}
        else:
            who, shown = body["role"], {"role": body["role"]}
        if body["token"] in state.held:
            raise Refusal(409, "token_taken", "this token is or was held")
        return {"op": "token", "caller": who, "token": body["token"], "day": body["day"]}, \
            200, {"token": {**shown, "day": body["day"]}}

    def _do_plans(self, ids, body, caller):
        day, slots = body["day"], body["slots"]
        if day in self.state.plans:
            raise Refusal(409, "already_planned", "this day already has a plan")
        upgrades = planner.plan(self.state, day, slots, self.policy)
        plan = {"day": day, "slots": slots, "upgrades": upgrades}
        return {"op": "plan", **plan}, 201, {"plan": plan}

    # ---- reads ---------------------------------------------------------------------------

    def _as_of(self, params) -> int | None:
        """Stage 3: the optional `as_of` day, from the floor to the highest accepted day."""
        if "as_of" not in params:
            return None
        text, state = params["as_of"], self.state
        if not text.isascii() or not text.isdigit() or len(text) > 12 or \
                not state.floor <= int(text) <= state.accepted:
            raise invalid(f"as_of must be a day from {state.floor} to {state.accepted}")
        return int(text)

    def _known(self, params, day) -> int | None:
        """Stage 4: the optional `known` day, only with as_of, from as_of (and the import
        floor) to the highest accepted day."""
        if "known" not in params:
            return None
        text, state = params["known"], self.state
        low = max(day if day is not None else 0, state.scan_floor)
        if day is None or not text.isascii() or not text.isdigit() or len(text) > 12 or \
                not low <= int(text) <= state.accepted:
            raise invalid(f"known needs as_of and must be a day from {low} to {state.accepted}")
        return int(text)

    def _read(self, name, ids, caller, query):
        state = self.state
        if name == "advisory":
            return 200, {"advisory": state.advisories[ids[0]].record()}
        if name == "exposures":
            return self._exposures(caller, query)
        params = {k: v[-1] for k, v in parse_qs(query, keep_blank_values=True).items()}
        day = self._as_of(params)
        if name == "deployment":
            if day is None:
                return 200, {"deployment": state.deployments[ids[0]].record()}
            return 200, {"deployment": state.past_deployment(day, ids[0])}
        known = self._known(params, day)
        return 200, state.summary(day, known)

    def _exposures(self, caller, query):
        state = self.state
        params = {k: v[-1] for k, v in parse_qs(query, keep_blank_values=True).items()}
        limit = 100
        if "limit" in params:
            text = params["limit"]
            if not text.isascii() or not text.isdigit() or not 1 <= int(text) <= 500:
                raise invalid("limit must be an integer from 1 to 500")
            limit = int(text)
        after = None
        if "after" in params:
            import re  # pylint: disable=import-outside-toplevel
            if not re.fullmatch(AFTER_RE, params["after"]):
                raise invalid("after must be <deployment_id>/<advisory_id>")
            after = tuple(params["after"].split("/"))
        day = self._as_of(params)
        known = self._known(params, day)
        ecosystem = params.get("ecosystem")
        if ecosystem is not None and ecosystem not in ECOSYSTEMS:
            raise invalid("ecosystem must be plain, wren, heron or crane")
        team = caller[5:] if caller.startswith("team:") else None
        only = params.get("deployment_id")
        if only is not None:
            dep = state.deployments.get(only)
            if dep is None or (team is not None and dep.team_id != team):
                raise Refusal(404, "not_found", "no such deployment")
        if day is not None:
            return 200, self._past_exposures(day, known, after, only, team, ecosystem, limit)
        rows, more = [], False
        keys = state.sorted_exposures()
        start = 0
        if after is not None:
            import bisect  # pylint: disable=import-outside-toplevel
            start = bisect.bisect_right(keys, after)
        for i in range(start, len(keys)):
            d, a = keys[i]
            if only is not None and d != only:
                continue
            if team is not None and state.deployments[d].team_id != team:
                continue
            if ecosystem is not None and state.advisories[a].ecosystem != ecosystem:
                continue
            if len(rows) == limit:
                more = True
                break
            rows.append(state.exposure_record(d, a))
        return 200, {"exposures": rows, "has_more": more}

    def _past_exposures(self, day, known, after, only, team, ecosystem, limit) -> dict:
        state = self.state
        rows, more = [], False
        for row in state.past_exposures(day, known):
            d, a = row[0], row[1]
            if after is not None and (d, a) <= after:
                continue
            if only is not None and d != only:
                continue
            if team is not None and state.deployments[d].team_id != team:
                continue
            if ecosystem is not None and state.advisories[a].ecosystem != ecosystem:
                continue
            if len(rows) == limit:
                more = True
                break
            rows.append(state.past_record(day, row, known))
        return {"exposures": rows, "has_more": more}


def _no_constant(name):
    raise ValueError(f"not JSON: {name}")


# ---- per-route validators (the body step of §4) --------------------------------------------

def range_of(value, ecosystem: str, what: str) -> tuple:
    obj(value, ("introduced", "fixed"), what=what)
    low = None if value["introduced"] is None else \
        version_text(value["introduced"], ecosystem, "introduced")
    high = None if value["fixed"] is None else version_text(value["fixed"], ecosystem, "fixed")
    if low is not None and high is not None and not low < high:
        raise invalid("introduced must be older than fixed")
    return low, high


def _v_yanks(body):
    obj(body, ("package", "version", "day"), ("ecosystem",))
    ecosystem = ecosystem_of(body)
    package_name(body["package"])
    version_text(body["version"], ecosystem, "version")
    day_of(body)


def _v_releases(body):
    obj(body, ("package", "version", "day"), ("ecosystem", "requires"))
    ecosystem = ecosystem_of(body)
    package_name(body["package"])
    version_text(body["version"], ecosystem, "version")
    day_of(body)
    requires = body.get("requires", [])
    if not isinstance(requires, list) or len(requires) > 10:
        raise invalid("requires must be a list of up to 10 requirements")
    named = set()
    for r in requires:
        obj(r, ("package", "range"), what="a requirement")
        package_name(r["package"])
        if r["package"] == body["package"]:
            raise invalid("a release cannot require its own package")
        if r["package"] in named:
            raise invalid("a requirement names a package at most once")
        named.add(r["package"])
        range_of(r["range"], ecosystem, "a requirement's range")


def _v_freezes(body):
    obj(body, ("deployment_id", "from", "until", "day"))
    an_id(body["deployment_id"], "deployment_id")
    day = day_of(body)
    start = integer(body["from"], day, None, "from (at least day)")
    integer(body["until"], start, None, "until (at least from)")


def _v_advisories(body):
    obj(body, ("advisory_id", "package", "ranges", "severity", "likelihood", "day"),
        ("ecosystem",))
    an_id(body["advisory_id"], "advisory_id")
    ecosystem = ecosystem_of(body)
    package_name(body["package"])
    ranges = body["ranges"]
    if not isinstance(ranges, list) or not 1 <= len(ranges) <= 10:
        raise invalid("ranges must hold 1 to 10 ranges")
    for r in ranges:
        range_of(r, ecosystem, "a range")
    integer(body["severity"], 0, 100, "severity")
    integer(body["likelihood"], 0, 1000, "likelihood")
    day_of(body)


def _v_exploited(body):
    obj(body, ("day",), ("since",))
    day = day_of(body)
    if "since" in body:
        integer(body["since"], 0, day, "since")


def _v_amendments(body, ecosystem: str = "plain"):
    obj(body, ("day",), ("ranges", "severity"))
    day_of(body)
    if "ranges" not in body and "severity" not in body:
        raise invalid("an amendment needs ranges or severity")
    if "ranges" in body:
        ranges = body["ranges"]
        if not isinstance(ranges, list) or not 1 <= len(ranges) <= 10:
            raise invalid("ranges must hold 1 to 10 ranges")
        for r in ranges:
            range_of(r, ecosystem, "a range")
    if "severity" in body:
        integer(body["severity"], 0, 100, "severity")


def _v_withdrawal(body):
    obj(body, ("day",))
    day_of(body)


def _v_acceptances(body):
    obj(body, ("deployment_id", "advisory_id", "until", "day"))
    an_id(body["deployment_id"], "deployment_id")
    an_id(body["advisory_id"], "advisory_id")
    day = day_of(body)
    integer(body["until"], day, None, "until (at least day)")


def _v_scans(body):
    obj(body, ("day", "packages"))
    day_of(body)
    if not isinstance(body["packages"], list):
        raise invalid("packages must be a list")
    seen = set()
    for row in body["packages"]:
        obj(row, ("package", "version"), ("ecosystem",), what="a package")
        ecosystem = ecosystem_of(row)
        package_name(row["package"])
        version_text(row["version"], ecosystem, "version")
        if key(ecosystem, row["package"]) in seen:
            raise invalid("a package is listed twice")
        seen.add(key(ecosystem, row["package"]))


def _v_changes(body):
    obj(body, ("day",), ("criticality", "windows"))
    day_of(body)
    if "criticality" not in body and "windows" not in body:
        raise invalid("a change needs criticality or windows")
    if "criticality" in body:
        integer(body["criticality"], 1, 5, "criticality")
    if "windows" in body:
        windows_of(body["windows"])


def _v_tokens(body):
    obj(body, ("token", "day"), ("role", "team_id"))
    if ("role" in body) == ("team_id" in body):
        raise invalid("name exactly one of role and team_id")
    if "role" in body and body["role"] not in ("feed", "scanner"):
        raise invalid("role must be feed or scanner")
    if "team_id" in body:
        an_id(body["team_id"], "team_id")
    if not isinstance(body["token"], str) or not body["token"]:
        raise invalid("token must be a non-empty string")
    day_of(body)


def _v_plans(body):
    obj(body, ("day", "slots"))
    day_of(body)
    integer(body["slots"], 0, 1000, "slots")


VALIDATORS = {"releases": _v_releases, "advisories": _v_advisories,
              "exploited": _v_exploited, "scans": _v_scans, "changes": _v_changes,
              "tokens": _v_tokens, "plans": _v_plans, "yanks": _v_yanks,
              "freezes": _v_freezes, "amendments": _v_amendments,
              "withdrawal": _v_withdrawal, "acceptances": _v_acceptances}

PERMISSIONS = {"releases": {"feed"}, "advisories": {"feed"}, "exploited": {"feed"},
               "amendments": {"feed"}, "withdrawal": {"feed"},
               "acceptances": {"team", "ops"},
               "yanks": {"feed"}, "scans": {"scanner"}, "changes": {"ops"},
               "tokens": {"ops"}, "plans": {"ops"}, "freezes": {"team", "ops"},
               "deployment": {"team", "ops"}, "exposures": {"team", "ops"},
               "advisory": {"ops"}, "summary": {"ops"}}

DASHBOARD = dashboard.PAGE
