#!/usr/bin/env python3
"""Stage-1 spec-conformance probes (Exposure track).

Written from the stage-1 spec text only. Each probe resets the service through
POST /_test/reset, drives the HTTP API and prints PASS/FAIL with the spec clause.

Usage:
  python probes.py http://127.0.0.1:8103                 # all probes
  python probes.py http://127.0.0.1:8103 -k 12           # only probes whose clause/name contains "12"
  python probes.py URL --restart-phase before --state f.json   # set up state, then hard-kill + restart the service
  python probes.py URL --restart-phase after  --state f.json   # check that state and replays survived

Exit code: 0 when every probe passed, 1 otherwise. Standard library only.
"""
import argparse
import concurrent.futures
import http.client
import itertools
import json
import sys
import traceback
import urllib.parse

# ---------------------------------------------------------------- HTTP

BASE = None
_KEYS = itertools.count(1)


def new_key():
    return "probe-key-%d" % next(_KEYS)


STRIP_PLAIN = False  # --stage2: drop "ecosystem": "plain" that stage 2 adds to every record
STRIP_S3 = False     # --stage3: also drop "via" and "requires": [] that stage 3 adds
STAGE4 = False       # --stage4: also drop null amended_day/withdrawn_day/accepted_until; late scans allowed


def _drop(k, x):
    if STRIP_PLAIN and k == "ecosystem" and x == "plain":
        return True
    if STRIP_S3 and (k == "via" or (k == "requires" and x == [])):
        return True
    if STAGE4 and k in ("amended_day", "withdrawn_day", "accepted_until") and x is None:
        return True
    return False


def _strip(v):
    if isinstance(v, dict):
        return {k: _strip(x) for k, x in v.items() if not _drop(k, x)}
    if isinstance(v, list):
        return [_strip(x) for x in v]
    return v


class Resp:
    def __init__(self, status, text):
        self.status = status
        self.text = text
        try:
            self.json = json.loads(text) if text else None
        except ValueError:
            self.json = None
        if (STRIP_PLAIN or STRIP_S3 or STAGE4) and self.json is not None:
            self.json = _strip(self.json)

    @property
    def code(self):
        try:
            return self.json["error"]["code"]
        except (TypeError, KeyError):
            return None

    def __repr__(self):
        t = self.text if len(self.text) < 400 else self.text[:400] + "..."
        return "%d %s" % (self.status, t)


def req(method, path, token=None, body=None, key=None, raw=None, auth=None, timeout=15):
    u = urllib.parse.urlparse(BASE)
    conn = http.client.HTTPConnection(u.hostname, u.port or 80, timeout=timeout)
    headers = {}
    if auth is not None:
        headers["Authorization"] = auth
    elif token is not None:
        headers["Authorization"] = "Bearer " + token
    if key is not None:
        headers["Idempotency-Key"] = key
    data = None
    if raw is not None:
        data = raw if isinstance(raw, bytes) else raw.encode()
        headers["Content-Type"] = "application/json"
    elif body is not None:
        data = json.dumps(body).encode()
        headers["Content-Type"] = "application/json"
    conn.request(method, path, body=data, headers=headers)
    r = conn.getresponse()
    text = r.read().decode("utf-8", "replace")
    conn.close()
    return Resp(r.status, text)


def get(token, path):
    return req("GET", path, token=token)


def post(token, path, body, key="auto", raw=None):
    if key == "auto":
        key = new_key()
    return req("POST", path, token=token, body=body, key=key, raw=raw)


# ---------------------------------------------------------------- fixture

FEED, SCAN, OPS, T1, T2 = "tok-feed", "tok-scan", "tok-ops", "tok-t1", "tok-t2"


def fixture(**over):
    f = {
        "teams": [{"team_id": "t1", "token": T1}, {"team_id": "t2", "token": T2}],
        "deployments": [
            {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0, 3]},
            {"deployment_id": "d2", "team_id": "t1", "criticality": 2, "windows": [0, 1, 2, 3, 4, 5, 6]},
            {"deployment_id": "d3", "team_id": "t2", "criticality": 5, "windows": [1]},
        ],
        "feed_token": FEED, "scanner_token": SCAN, "ops_token": OPS,
    }
    f.update(over)
    return f


def reset(body=None):
    r = req("POST", "/_test/reset", body=fixture() if body is None else body, timeout=30)
    if r.status != 204:
        raise AssertionError("reset failed: %r" % r)


def release(pkg, ver, day=0):
    r = post(FEED, "/releases", {"package": pkg, "version": ver, "day": day})
    if r.status != 201:
        raise AssertionError("setup release %s %s failed: %r" % (pkg, ver, r))


def advisory(aid, pkg, ranges, severity=50, likelihood=100, day=0):
    r = post(FEED, "/advisories", {"advisory_id": aid, "package": pkg, "ranges": ranges,
                                   "severity": severity, "likelihood": likelihood, "day": day})
    if r.status != 201:
        raise AssertionError("setup advisory %s failed: %r" % (aid, r))
    return r


def scan(dep, pkgs, day=0):
    r = post(SCAN, "/deployments/%s/scans" % dep,
             {"day": day, "packages": [{"package": p, "version": v} for p, v in pkgs]})
    if r.status != 200:
        raise AssertionError("setup scan %s failed: %r" % (dep, r))
    return r


def rng(i, f):
    return {"introduced": i, "fixed": f}


def exposures(token=OPS, query=""):
    r = get(token, "/exposures" + query)
    if r.status != 200:
        raise AssertionError("GET /exposures%s: %r" % (query, r))
    return r.json["exposures"]


def released_version(versions):
    return versions


# ---------------------------------------------------------------- probe registry

PROBES = []
RESULTS = []


def probe(clause, name):
    def deco(fn):
        PROBES.append((clause, name, fn))
        return fn
    return deco


class Check:
    """Collects sub-checks inside one probe; each sub-check prints its own line."""

    def __init__(self, clause, name):
        self.clause, self.name = clause, name

    def ok(self, cond, what, observed=None, expected=None):
        line = "%s %s :: %s" % (self.clause, self.name, what)
        if cond:
            RESULTS.append(("PASS", line, ""))
        else:
            detail = ""
            if expected is not None:
                detail += " expected: %s;" % expected
            if observed is not None:
                detail += " observed: %r" % (observed,)
            RESULTS.append(("FAIL", line, detail))
        return cond

    def status(self, r, status, code=None, what=""):
        good = r.status == status and (code is None or r.code == code)
        exp = "%d %s" % (status, code or "")
        return self.ok(good, (what + " -> " if what else "") + exp.strip(), observed=r, expected=exp.strip())


# ================================================================ §4 runtime contract

@probe("§4", "health")
def p_health(c):
    c.status(req("GET", "/health"), 200, what="GET /health")


@probe("§4", "error envelope")
def p_error_shape(c):
    reset()
    r = post(FEED, "/releases", {"package": "libz", "version": "x", "day": 0})
    c.status(r, 422, "validation_failed", "bad version")
    j = r.json or {}
    e = j.get("error") if isinstance(j, dict) else None
    c.ok(isinstance(e, dict) and isinstance(e.get("code"), str) and isinstance(e.get("message"), str)
         and set(j.keys()) == {"error"},
         "body is {error:{code,message}}", observed=r)


@probe("§4", "reset validation")
def p_reset_invalid(c):
    reset()
    release("keep", "1.0.0")
    bad = {
        "criticality 0": fixture(deployments=[{"deployment_id": "d1", "team_id": "t1", "criticality": 0, "windows": [0]}]),
        "criticality 6": fixture(deployments=[{"deployment_id": "d1", "team_id": "t1", "criticality": 6, "windows": [0]}]),
        "windows empty": fixture(deployments=[{"deployment_id": "d1", "team_id": "t1", "criticality": 1, "windows": []}]),
        "windows dup": fixture(deployments=[{"deployment_id": "d1", "team_id": "t1", "criticality": 1, "windows": [1, 1]}]),
        "window 7": fixture(deployments=[{"deployment_id": "d1", "team_id": "t1", "criticality": 1, "windows": [7]}]),
        "unknown team": fixture(deployments=[{"deployment_id": "d1", "team_id": "tX", "criticality": 1, "windows": [0]}]),
        "dup team id": fixture(teams=[{"team_id": "t1", "token": "a"}, {"team_id": "t1", "token": "b"}], deployments=[]),
        "dup token": fixture(teams=[{"team_id": "t1", "token": "same"}, {"team_id": "t2", "token": "same"}], deployments=[]),
        "token = ops token": fixture(teams=[{"team_id": "t1", "token": OPS}], deployments=[]),
        "empty token": fixture(feed_token=""),
        "dup deployment id": fixture(deployments=[{"deployment_id": "d1", "team_id": "t1", "criticality": 1, "windows": [0]},
                                                  {"deployment_id": "d1", "team_id": "t1", "criticality": 1, "windows": [1]}]),
        "bad id grammar": fixture(teams=[{"team_id": "t/1", "token": "a"}], deployments=[]),
        "unknown top field": dict(fixture(), extra=1),
        "unknown deployment field": fixture(deployments=[{"deployment_id": "d1", "team_id": "t1", "criticality": 1, "windows": [0], "x": 1}]),
        "missing ops_token": {k: v for k, v in fixture().items() if k != "ops_token"},
        "criticality as string": fixture(deployments=[{"deployment_id": "d1", "team_id": "t1", "criticality": "3", "windows": [0]}]),
    }
    for what, body in bad.items():
        c.status(req("POST", "/_test/reset", body=body, timeout=30), 422, "validation_failed", "reset " + what)
    c.status(req("POST", "/_test/reset", raw="{not json", timeout=30), 422, "validation_failed", "reset malformed JSON")
    r = post(FEED, "/releases", {"package": "keep", "version": "1.0.0", "day": 0})
    c.status(r, 409, "already_released", "state kept after invalid resets")


@probe("§4", "reset clears state and day")
def p_reset_clears(c):
    reset()
    release("libz", "1.0.0", day=50)
    reset()
    c.status(post(FEED, "/releases", {"package": "libz", "version": "1.0.0", "day": 0}), 201,
             what="day back to 0 and no releases after reset")
    r = get(OPS, "/deployments/d1")
    c.ok(r.status == 200 and r.json["deployment"]["last_scan_day"] is None and r.json["deployment"]["packages"] == [],
         "fresh deployment: no scan", observed=r)


@probe("§4", "unknown fields and wrong types")
def p_unknown_fields(c):
    reset()
    release("libz", "1.0.0")
    cases = [
        ("/releases", FEED, {"package": "libz", "version": "1.1.0", "day": 0, "extra": 1}, "release extra field"),
        ("/advisories", FEED, {"advisory_id": "A", "package": "libz", "ranges": [{"introduced": None, "fixed": None, "x": 1}],
                               "severity": 1, "likelihood": 1, "day": 0}, "range extra field"),
        ("/advisories", FEED, {"advisory_id": "A", "package": "libz", "ranges": [{"fixed": "1.0.0"}],
                               "severity": 1, "likelihood": 1, "day": 0}, "range missing introduced"),
        ("/deployments/d1/scans", SCAN, {"day": 0, "packages": [{"package": "libz", "version": "1.0.0", "x": 1}]}, "scan package extra field"),
        ("/deployments/d1/scans", SCAN, {"day": 0}, "scan missing packages"),
        ("/deployments/d1/changes", OPS, {"day": 0, "criticality": 2, "note": "x"}, "change extra field"),
        ("/plans", OPS, {"day": 0, "slots": 1, "x": 1}, "plan extra field"),
        ("/plans", OPS, {"day": 0, "slots": "1"}, "slots as string"),
        ("/plans", OPS, {"day": 0, "slots": 1.0}, "slots as float"),
        ("/plans", OPS, {"day": 0, "slots": True}, "slots as bool"),
        ("/releases", FEED, {"package": "libz", "version": "1.1.0", "day": "0"}, "day as string"),
        ("/releases", FEED, {"package": "libz", "version": "1.1.0", "day": -1}, "negative day"),
        ("/releases", FEED, {"package": "libz", "version": "1.1.0", "day": 1.5}, "fractional day"),
        ("/releases", FEED, {"package": "libz", "version": "1.1.0"}, "missing day"),
        ("/releases", FEED, [1, 2], "array body"),
        ("/advisories/A1/exploited", FEED, {"day": 0, "x": 1}, "exploited extra field (unknown id checked first? see order probe)"),
        ("/tokens", OPS, {"team_id": "t1", "token": "n", "day": 0, "x": 1}, "token extra field"),
    ]
    for path, tok, body, what in cases:
        if path.startswith("/advisories/A1"):
            continue  # path id unknown here; covered in order probe
        c.status(post(tok, path, body), 422, "validation_failed", what)
    c.status(post(FEED, "/releases", None, raw="{bad"), 422, "validation_failed", "malformed JSON")


@probe("§4", "check order")
def p_order(c):
    reset()
    release("libz", "1.0.0", day=5)
    bad_body = {"package": "LIBZ", "version": "x"}
    # token first
    c.status(req("POST", "/releases", body=bad_body), 401, "unauthenticated", "no token + bad body")
    c.status(req("POST", "/releases", token="nope", body=bad_body), 401, "unauthenticated", "unknown token + bad body")
    # caller permission before path ids and body
    c.status(post(T1, "/releases", bad_body), 403, "forbidden", "team posts release with bad body")
    c.status(post(FEED, "/deployments/zz/scans", bad_body), 403, "forbidden", "feed scans unknown deployment")
    c.status(post(T1, "/deployments/zz/scans", bad_body), 403, "forbidden", "team scans unknown deployment")
    c.status(post(OPS, "/advisories/nope/exploited", {"day": 0}), 403, "forbidden", "ops flags exploited")
    c.status(get(T1, "/advisories/nope"), 403, "forbidden", "team GET advisory")
    c.status(get(T1, "/summary"), 403, "forbidden", "team GET summary")
    # path ids before body
    c.status(post(SCAN, "/deployments/zz/scans", bad_body), 404, "not_found", "unknown deployment + bad body")
    c.status(post(FEED, "/advisories/zz/exploited", {"bad": 1}), 404, "not_found", "unknown advisory + bad body")
    c.status(post(OPS, "/deployments/zz/changes", {}), 404, "not_found", "unknown deployment change + bad body")
    # body before key: missing key with valid body -> 422; key ok but bad body -> 422 (not 409 reuse)
    k = new_key()
    c.status(post(FEED, "/releases", {"package": "libz", "version": "1.1.0", "day": 5}, key=k), 201, what="first use of key")
    c.status(post(FEED, "/releases", {"package": "libz", "version": "bad", "day": 5}, key=k), 422, "validation_failed",
             "reused key with invalid body -> body checked first")
    # key reuse before stale_time
    c.status(post(FEED, "/releases", {"package": "libz", "version": "1.2.0", "day": 1}, key=k), 409, "idempotency_key_reuse",
             "reused key, different body, stale day")
    # stale_time before state
    c.status(post(FEED, "/releases", {"package": "libz", "version": "1.0.0", "day": 1}), 409, "stale_time",
             "stale day + already released")
    if STAGE4:  # stage 4: a scan up to 14 days late is not stale; the state check answers
        c.status(post(SCAN, "/deployments/d1/scans", {"day": 1, "packages": [{"package": "nope", "version": "1.0.0"}]}),
                 409, "unknown_release", "late scan (stage 4) + unknown release")
    else:
        c.status(post(SCAN, "/deployments/d1/scans", {"day": 1, "packages": [{"package": "nope", "version": "1.0.0"}]}),
                 409, "stale_time", "stale day + unknown release")
    # body before stale: stale day with invalid body -> 422
    c.status(post(FEED, "/releases", {"package": "libz", "version": "01.0.0", "day": 1}), 422, "validation_failed",
             "stale day + invalid body")


@probe("§12", "Idempotency-Key header required")
def p_key_required(c):
    reset()
    body = {"package": "libz", "version": "1.0.0", "day": 0}
    c.status(post(FEED, "/releases", body, key=None), 422, "validation_failed", "missing key")
    c.status(post(FEED, "/releases", body, key="x" * 201), 422, "validation_failed", "201-char key")
    c.status(post(FEED, "/releases", body, key="y" * 200), 201, what="200-char key accepted")
    for path, tok, b in [("/advisories", FEED, {"advisory_id": "A", "package": "libz", "ranges": [rng(None, None)],
                                                 "severity": 1, "likelihood": 1, "day": 0}),
                         ("/deployments/d1/scans", SCAN, {"day": 0, "packages": []}),
                         ("/deployments/d1/changes", OPS, {"day": 0, "criticality": 1}),
                         ("/tokens", OPS, {"team_id": "t1", "token": "fresh", "day": 0}),
                         ("/plans", OPS, {"day": 0, "slots": 0})]:
        c.status(post(tok, path, b, key=None), 422, "validation_failed", "missing key on " + path)
    advisory("A1", "libz", [rng(None, None)])
    c.status(post(FEED, "/advisories/A1/exploited", {"day": 0}, key=None), 422, "validation_failed",
             "missing key on exploited")


# ================================================================ §3 days and versions

@probe("§3", "stale_time")
def p_stale(c):
    reset()
    release("libz", "1.0.0", day=5)
    r = post(FEED, "/releases", {"package": "libz", "version": "2.0.0", "day": 4})
    c.status(r, 409, "stale_time", "day 4 after day 5")
    c.status(post(FEED, "/releases", {"package": "libz", "version": "2.0.0", "day": 5}), 201,
             what="same day 5 accepted; stale request changed nothing")
    # refusals and 422s do not raise the day
    c.status(post(FEED, "/releases", {"package": "libz", "version": "2.0.0", "day": 50}), 409, "already_released",
             "refused at day 50")
    c.status(post(FEED, "/releases", {"package": "libz", "version": "bad", "day": 60}), 422, what="invalid at day 60")
    c.status(post(OPS, "/plans", {"day": 70, "slots": 1001}), 422, what="invalid plan at day 70")
    c.status(post(FEED, "/releases", {"package": "libz", "version": "3.0.0", "day": 6}), 201,
             what="day 6 accepted: refusals did not raise the highest day")
    s = get(OPS, "/summary")
    c.ok(s.status == 200 and s.json.get("day") == 6, "summary day is highest accepted (6)", observed=s)
    if STAGE4:
        c.status(post(SCAN, "/deployments/d1/scans", {"day": 5, "packages": []}), 200, what="late scan 1 day back (stage 4)")
    else:
        c.status(post(SCAN, "/deployments/d1/scans", {"day": 5, "packages": []}), 409, "stale_time", "stale scan")
    c.status(post(OPS, "/deployments/d1/changes", {"day": 5, "criticality": 1}), 409, "stale_time", "stale change")
    c.status(post(OPS, "/plans", {"day": 5, "slots": 1}), 409, "stale_time", "stale plan")
    c.status(post(OPS, "/tokens", {"team_id": "t1", "token": "nt", "day": 5}), 409, "stale_time", "stale token")
    advisory("A1", "libz", [rng(None, None)], day=6)
    c.status(post(FEED, "/advisories/A1/exploited", {"day": 5}), 409, "stale_time", "stale exploited")
    c.status(post(FEED, "/advisories", {"advisory_id": "A2", "package": "libz", "ranges": [rng(None, None)],
                                        "severity": 1, "likelihood": 1, "day": 5}), 409, "stale_time", "stale advisory")
    c.status(get(OPS, "/advisories/A2"), 404, "not_found", "stale advisory not created")


@probe("§3", "version grammar")
def p_versions(c):
    reset()
    bad = ["1.2", "1.2.3.4", "01.2.3", "1.02.3", "1.2.03", "1.2.-1", "1234567890.0.0", " 1.2.3", "1.2.3 ",
           "1.2.3-beta", "v1.2.3", "1..3", "", "a.b.c", "+1.2.3", "1.2.3\n", "１.2.3"]
    for v in bad:
        c.status(post(FEED, "/releases", {"package": "libz", "version": v, "day": 0}), 422, "validation_failed",
                 "release version %r" % v)
    c.status(post(FEED, "/releases", {"package": "libz", "version": 123, "day": 0}), 422, "validation_failed",
             "version as number")
    for v in ["0.0.0", "999999999.999999999.999999999", "10.0.1"]:
        c.status(post(FEED, "/releases", {"package": "libz", "version": v, "day": 0}), 201, what="release %r" % v)
    c.status(post(FEED, "/advisories", {"advisory_id": "A", "package": "libz", "ranges": [rng("1.0", None)],
                                        "severity": 1, "likelihood": 1, "day": 0}), 422, "validation_failed",
             "bad version in range")
    c.status(post(SCAN, "/deployments/d1/scans", {"day": 0, "packages": [{"package": "libz", "version": "00.0.0"}]}),
             422, "validation_failed", "bad version in scan")


@probe("§3", "range rules")
def p_ranges(c):
    reset()
    for what, r in [("introduced == fixed", rng("1.0.0", "1.0.0")), ("introduced > fixed", rng("2.0.0", "1.10.0"))]:
        c.status(post(FEED, "/advisories", {"advisory_id": "A", "package": "libz", "ranges": [r],
                                            "severity": 1, "likelihood": 1, "day": 0}), 422, "validation_failed", what)
    c.status(post(FEED, "/advisories", {"advisory_id": "A", "package": "libz", "ranges": [rng("1.9.0", "1.10.0")],
                                        "severity": 1, "likelihood": 1, "day": 0}), 201,
             what="1.9.0 < 1.10.0 numerically accepted")
    c.status(post(FEED, "/advisories", {"advisory_id": "B", "package": "libz", "ranges": [rng(None, None)],
                                        "severity": 1, "likelihood": 1, "day": 0}), 201, what="null/null range")


@probe("§3", "names and ids grammar")
def p_names(c):
    reset()
    for p in ["Libz", "-libz", "lib_z", "lib.z", "a" * 65, "", "lib z"]:
        c.status(post(FEED, "/releases", {"package": p, "version": "1.0.0", "day": 0}), 422, "validation_failed",
                 "package %r" % p[:20])
    for p in ["a" * 64, "0lib-", "z"]:
        c.status(post(FEED, "/releases", {"package": p, "version": "1.0.0", "day": 0}), 201, what="package %r" % p[:20])
    for a in ["a/b", "a" * 65, "", "a b", "é"]:
        c.status(post(FEED, "/advisories", {"advisory_id": a, "package": "libz", "ranges": [rng(None, None)],
                                            "severity": 1, "likelihood": 1, "day": 0}), 422, "validation_failed",
                 "advisory_id %r" % a[:20])
    c.status(post(FEED, "/advisories", {"advisory_id": "CVE-2026:1_x." + "a" * 50, "package": "libz",
                                        "ranges": [rng(None, None)], "severity": 1, "likelihood": 1, "day": 0}),
             201, what="advisory_id with allowed punctuation (64 chars)")


@probe("§3", "numeric version order")
def p_numeric_order(c):
    reset()
    for v in ["1.9.0", "1.10.0", "1.2.0"]:
        release("libz", v)
    advisory("A1", "libz", [rng("1.0.0", "1.10.0")], severity=50)
    scan("d2", [("libz", "1.9.0")])
    ex = exposures()
    c.ok(len(ex) == 1 and ex[0]["version"] == "1.9.0", "1.9.0 inside [1.0.0,1.10.0)", observed=ex)
    p = post(OPS, "/plans", {"day": 0, "slots": 5})
    ups = p.json["plan"]["upgrades"] if p.status == 201 else None
    c.ok(ups == [{"deployment_id": "d2", "package": "libz", "version": "1.10.0"}],
         "plan upgrades 1.9.0 -> 1.10.0 (not 1.2.0)", observed=p)


# ================================================================ §5 callers and tokens

@probe("§5", "authentication")
def p_auth(c):
    reset()
    for what, kw in [("no header", {}), ("unknown token", {"token": "nope"}), ("Basic scheme", {"auth": "Basic " + OPS}),
                     ("bare token", {"auth": OPS}), ("empty bearer", {"auth": "Bearer "})]:
        c.status(req("GET", "/summary", **kw), 401, "unauthenticated", what)
    c.status(req("GET", "/health"), 200, what="health needs no token")


@probe("§5", "permissions matrix")
def p_perms(c):
    reset()
    release("libz", "1.0.0")
    advisory("A1", "libz", [rng(None, None)])
    rel = {"package": "libz", "version": "2.0.0", "day": 0}
    adv = {"advisory_id": "A9", "package": "libz", "ranges": [rng(None, None)], "severity": 1, "likelihood": 1, "day": 0}
    scn = {"day": 0, "packages": []}
    chg = {"day": 0, "criticality": 1}
    for tok, nm in [(SCAN, "scanner"), (OPS, "ops"), (T1, "team")]:
        c.status(post(tok, "/releases", rel), 403, "forbidden", nm + " POST /releases")
        c.status(post(tok, "/advisories", adv), 403, "forbidden", nm + " POST /advisories")
        c.status(post(tok, "/advisories/A1/exploited", {"day": 0}), 403, "forbidden", nm + " exploited")
    for tok, nm in [(FEED, "feed"), (OPS, "ops"), (T1, "team")]:
        c.status(post(tok, "/deployments/d1/scans", scn), 403, "forbidden", nm + " POST scans")
    for tok, nm in [(FEED, "feed"), (SCAN, "scanner"), (T1, "team")]:
        c.status(post(tok, "/deployments/d1/changes", chg), 403, "forbidden", nm + " POST changes")
        c.status(post(tok, "/plans", {"day": 0, "slots": 1}), 403, "forbidden", nm + " POST plans")
        c.status(post(tok, "/tokens", {"team_id": "t1", "token": "zz", "day": 0}), 403, "forbidden", nm + " POST tokens")
        c.status(get(tok, "/summary"), 403, "forbidden", nm + " GET summary")
        c.status(get(tok, "/advisories/A1"), 403, "forbidden", nm + " GET advisory")
    for tok, nm in [(FEED, "feed"), (SCAN, "scanner")]:
        c.status(get(tok, "/deployments/d1"), 403, "forbidden", nm + " GET deployment")
        c.status(get(tok, "/exposures"), 403, "forbidden", nm + " GET exposures")
    c.status(get(T1, "/deployments/d1"), 200, what="team reads own deployment")
    c.status(get(T2, "/deployments/d1"), 404, "not_found", "other team's deployment")
    c.status(get(T1, "/deployments/zz"), 404, "not_found", "team unknown deployment")
    c.status(get(OPS, "/deployments/d3"), 200, what="ops reads any deployment")
    c.status(get(OPS, "/deployments/zz"), 404, "not_found", "ops unknown deployment")
    c.status(get(OPS, "/advisories/A1"), 200, what="ops reads advisory")
    c.status(get(OPS, "/advisories/zz"), 404, "not_found", "unknown advisory")


@probe("§5", "token rotation")
def p_tokens(c):
    reset()
    r = post(OPS, "/tokens", {"team_id": "t1", "token": "t1-new", "day": 3})
    c.ok(r.status == 200 and r.json == {"token": {"team_id": "t1", "day": 3}}, "team token 200 shape", observed=r)
    c.ok("t1-new" not in r.text, "answer does not repeat the token", observed=r)
    c.status(get(T1, "/deployments/d1"), 401, "unauthenticated", "old team token unknown")
    c.status(get("t1-new", "/deployments/d1"), 200, what="new team token acts as t1")
    c.status(get("t1-new", "/deployments/d3"), 404, "not_found", "new token still scoped to t1")
    r = post(OPS, "/tokens", {"role": "feed", "token": "feed-2", "day": 3})
    c.ok(r.status == 200 and "feed-2" not in r.text, "feed rotation 200, token not echoed", observed=r)
    c.status(post(FEED, "/releases", {"package": "x", "version": "1.0.0", "day": 3}), 401, "unauthenticated", "old feed token")
    c.status(post("feed-2", "/releases", {"package": "x", "version": "1.0.0", "day": 3}), 201, what="new feed token")
    r = post(OPS, "/tokens", {"role": "scanner", "token": "scan-2", "day": 3})
    c.status(r, 200, what="scanner rotation")
    c.status(post("scan-2", "/deployments/d1/scans", {"day": 3, "packages": []}), 200, what="new scanner token")
    # taken tokens: held now or held before, by anyone
    for t, what in [(OPS, "ops token"), (T2, "t2 current"), (T1, "t1 old"), (FEED, "feed old"), ("t1-new", "own current"),
                    (SCAN, "scanner old")]:
        c.status(post(OPS, "/tokens", {"team_id": "t2", "token": t, "day": 3}), 409, "token_taken", what)
    c.status(post(OPS, "/tokens", {"team_id": "tX", "token": "q1", "day": 3}), 404, "not_found", "unknown team")
    for b, what in [({"token": "q2", "day": 3}, "neither role nor team"),
                    ({"role": "feed", "team_id": "t1", "token": "q2", "day": 3}, "both role and team"),
                    ({"role": "ops", "token": "q2", "day": 3}, "role ops"),
                    ({"role": "team", "token": "q2", "day": 3}, "role team"),
                    ({"team_id": "t1", "token": "", "day": 3}, "empty token"),
                    ({"team_id": "t1", "day": 3}, "missing token"),
                    ({"team_id": "t1", "token": 5, "day": 3}, "numeric token")]:
        c.status(post(OPS, "/tokens", b), 422, "validation_failed", what)
    # 422 before 404 for unknown team? order: path ids, body, ... state. unknown team is state -> body error wins
    c.status(post(OPS, "/tokens", {"team_id": "tX", "token": "q3", "day": 3, "x": 1}), 422, "validation_failed",
             "unknown team + extra field -> body first")


@probe("§12", "keys scoped to caller across rotation")
def p_key_scope(c):
    reset()
    k = new_key()
    body = {"package": "libz", "version": "1.0.0", "day": 0}
    first = post(FEED, "/releases", body, key=k)
    c.status(first, 201, what="first release")
    c.status(post(OPS, "/tokens", {"role": "feed", "token": "feed-2", "day": 0}), 200, what="rotate feed")
    again = post("feed-2", "/releases", body, key=k)
    c.ok(again.status == 201 and again.json == first.json, "new feed token replays old key: same 201 body",
         observed=again, expected=repr(first))
    # same key string used by a different caller is independent
    r = post(SCAN, "/deployments/d1/scans", {"day": 0, "packages": [{"package": "libz", "version": "1.0.0"}]}, key=k)
    c.status(r, 200, what="scanner may use the feed's key string")
    r = post(OPS, "/plans", {"day": 0, "slots": 0}, key=k)
    c.status(r, 201, what="ops may use the same key string")
    # team keys: team rotation keeps ops? teams do not POST; rotate t1 twice and ensure ops keys intact
    k2 = new_key()
    a = post(OPS, "/tokens", {"team_id": "t1", "token": "t1-b", "day": 0}, key=k2)
    b = post(OPS, "/tokens", {"team_id": "t1", "token": "t1-b", "day": 0}, key=k2)
    c.ok(a.status == 200 and b.status == 200 and a.json == b.json, "token request replay returns same 200, no token_taken",
         observed=(a, b))
    c.status(post("feed-2", "/releases", {"package": "libz", "version": "1.0.1", "day": 0}, key=k), 409,
             "idempotency_key_reuse", "old key, new body, new token")


@probe("§12", "replay semantics")
def p_replay(c):
    reset()
    release("libz", "1.0.0")
    # replay of a success: no second effect
    k = new_key()
    body = {"advisory_id": "A1", "package": "libz", "ranges": [rng(None, "2.0.0")], "severity": 50, "likelihood": 1, "day": 0}
    a = post(FEED, "/advisories", body, key=k)
    b = post(FEED, "/advisories", body, key=k)
    c.ok(a.status == 201 and b.status == 201 and a.text and a.json == b.json, "advisory replay same 201 body", observed=(a, b))
    # replay of a refusal stays a refusal even after state changes
    k = new_key()
    sbody = {"day": 0, "packages": [{"package": "libz", "version": "2.0.0"}]}
    a = post(SCAN, "/deployments/d1/scans", sbody, key=k)
    c.status(a, 409, "unknown_release", "scan of unreleased version")
    release("libz", "2.0.0")
    b = post(SCAN, "/deployments/d1/scans", sbody, key=k)
    c.ok(b.status == 409 and b.json == a.json, "replayed refusal returns same 409 after release exists", observed=b)
    d = get(OPS, "/deployments/d1").json["deployment"]
    c.ok(d["last_scan_day"] is None and d["packages"] == [], "replayed refusal changed nothing", observed=d)
    # replay of 409 already_released etc.
    k = new_key()
    a = post(FEED, "/releases", {"package": "libz", "version": "1.0.0", "day": 0}, key=k)
    b = post(FEED, "/releases", {"package": "libz", "version": "1.0.0", "day": 0}, key=k)
    c.ok(a.status == 409 and b.status == 409 and a.json == b.json, "replay of already_released", observed=(a, b))
    # replay of a 422? body invalid -> checked before key, still 422
    # plan replay: no second plan, same upgrades
    scan("d2", [("libz", "1.0.0")])
    k = new_key()
    a = post(OPS, "/plans", {"day": 0, "slots": 3}, key=k)
    b = post(OPS, "/plans", {"day": 0, "slots": 3}, key=k)
    c.ok(a.status == 201 and b.status == 201 and a.json == b.json, "plan replay same 201 body", observed=(a, b))
    c.status(post(OPS, "/plans", {"day": 0, "slots": 3}), 409, "already_planned", "new key same day")
    # change replay: applied once (crit stays as set even if another change came between)
    k = new_key()
    a = post(OPS, "/deployments/d1/changes", {"day": 1, "criticality": 4}, key=k)
    post(OPS, "/deployments/d1/changes", {"day": 1, "criticality": 2})
    b = post(OPS, "/deployments/d1/changes", {"day": 1, "criticality": 4}, key=k)
    c.ok(a.status == 200 and b.json == a.json, "change replay returns first response", observed=(a, b))
    cr = get(OPS, "/deployments/d1").json["deployment"]["criticality"]
    c.ok(cr == 2, "change replay did not re-apply (criticality stays 2)", observed=cr)
    # different path same key
    c.status(post(OPS, "/deployments/d2/changes", {"day": 1, "criticality": 4}, key=k), 409, "idempotency_key_reuse",
             "same key, same body, different path")
    # exploited replay: no already_exploited on retry
    k = new_key()
    a = post(FEED, "/advisories/A1/exploited", {"day": 1}, key=k)
    b = post(FEED, "/advisories/A1/exploited", {"day": 1}, key=k)
    c.ok(a.status == 200 and b.status == 200 and a.json == b.json, "exploited replay same 200", observed=(a, b))
    # replay recognised before stale_time
    release("libz", "3.0.0", day=9)
    b2 = post(FEED, "/advisories/A1/exploited", {"day": 1}, key=k)
    c.ok(b2.status == 200 and b2.json == a.json, "replay of day-1 request after day 9 returns first response", observed=b2)
    # body equality: same JSON with different key order / whitespace counts as same body
    k = new_key()
    a = req("POST", "/releases", token=FEED, key=k, raw='{"package":"libq","version":"1.0.0","day":9}')
    b = req("POST", "/releases", token=FEED, key=k, raw='{ "day": 9, "version": "1.0.0", "package": "libq" }')
    c.ok(a.status == 201 and b.status == 201 and a.json == b.json,
         "same JSON body, different key order/whitespace is a replay (not reuse)", observed=(a, b))


@probe("§12", "concurrent same-key requests")
def p_concurrent_key(c):
    reset()
    k = new_key()
    body = {"package": "libz", "version": "1.0.0", "day": 0}
    with concurrent.futures.ThreadPoolExecutor(20) as ex:
        rs = list(ex.map(lambda _: post(FEED, "/releases", body, key=k), range(20)))
    st = sorted(set(r.status for r in rs))
    c.ok(st == [201] and len(set(r.text for r in rs)) == 1, "20 concurrent replays all 201 with one body", observed=st)
    with concurrent.futures.ThreadPoolExecutor(20) as ex:
        rs = list(ex.map(lambda i: post(FEED, "/releases", {"package": "libc", "version": "1.0.%d" % i, "day": 0}),
                         range(20)))
    c.ok(all(r.status == 201 for r in rs), "20 concurrent distinct releases all 201", observed=[r.status for r in rs])
    with concurrent.futures.ThreadPoolExecutor(20) as ex:
        rs = list(ex.map(lambda i: post(FEED, "/releases", {"package": "libd", "version": "1.0.0", "day": 0}), range(20)))
    c.ok(sorted(r.status for r in rs) == [201] + [409] * 19, "20 concurrent same release: exactly one 201",
         observed=sorted(r.status for r in rs))


# ================================================================ §6–§8

@probe("§6", "releases")
def p_releases(c):
    reset()
    r = post(FEED, "/releases", {"package": "libz", "version": "1.2.0", "day": 2})
    c.ok(r.status == 201 and r.json == {"release": {"package": "libz", "version": "1.2.0", "day": 2}}, "201 shape", observed=r)
    c.status(post(FEED, "/releases", {"package": "libz", "version": "1.2.0", "day": 2}), 409, "already_released", "duplicate")
    c.status(post(FEED, "/releases", {"package": "libz", "version": "1.2.1", "day": 2}), 201, what="other version")
    c.status(post(FEED, "/releases", {"package": "libq", "version": "1.2.0", "day": 2}), 201, what="other package")


@probe("§7", "advisories")
def p_advisories(c):
    reset()
    body = {"advisory_id": "A1", "package": "nopkg", "ranges": [rng("1.0.0", "1.2.0")], "severity": 75,
            "likelihood": 120, "day": 3}
    r = post(FEED, "/advisories", body)
    exp = {"advisory": {"advisory_id": "A1", "package": "nopkg", "ranges": [rng("1.0.0", "1.2.0")], "severity": 75,
                        "likelihood": 120, "published_day": 3, "exploited_day": None}}
    c.ok(r.status == 201 and r.json == exp, "201 shape; package need not be released", observed=r)
    c.status(post(FEED, "/advisories", dict(body, package="other")), 409, "already_exists", "known advisory_id")
    g = get(OPS, "/advisories/A1")
    c.ok(g.status == 200 and g.json == exp, "GET advisory", observed=g)
    for what, over in [("0 ranges", {"ranges": []}), ("11 ranges", {"ranges": [rng(None, None)] * 11}),
                       ("severity 101", {"severity": 101}), ("severity -1", {"severity": -1}),
                       ("likelihood 1001", {"likelihood": 1001}), ("likelihood -1", {"likelihood": -1}),
                       ("severity float", {"severity": 50.5}), ("ranges not list", {"ranges": rng(None, None)})]:
        c.status(post(FEED, "/advisories", dict(body, advisory_id="B", **over)), 422, "validation_failed", what)
    c.status(post(FEED, "/advisories", dict(body, advisory_id="C", ranges=[rng(None, None)] * 10, severity=0,
                                            likelihood=1000)), 201, what="10 ranges, severity 0, likelihood 1000")
    c.status(post(FEED, "/advisories", dict(body, advisory_id="D", severity=100, likelihood=0)), 201,
             what="severity 100, likelihood 0")
    r = post(FEED, "/advisories/A1/exploited", {"day": 9})
    c.ok(r.status == 200 and r.json == {"advisory": dict(exp["advisory"], exploited_day=9)}, "exploited 200 shape", observed=r)
    c.status(post(FEED, "/advisories/A1/exploited", {"day": 9}), 409, "already_exploited", "second flag")
    c.status(post(FEED, "/advisories/A1/exploited", {"day": 9, "x": 1}), 422, "validation_failed", "exploited extra field")
    c.status(post(FEED, "/advisories/A1/exploited", {}), 422, "validation_failed", "exploited missing day")


@probe("§8", "scans and deployment record")
def p_scans(c):
    reset()
    d = get(OPS, "/deployments/d1")
    c.ok(d.status == 200 and d.json == {"deployment": {"deployment_id": "d1", "team_id": "t1", "criticality": 3,
                                                       "windows": [0, 3], "packages": [], "last_scan_day": None}},
         "record before first scan", observed=d)
    for p in ["zz", "libz", "aa"]:
        release(p, "1.0.0")
    r = post(SCAN, "/deployments/d1/scans", {"day": 4, "packages": [{"package": "zz", "version": "1.0.0"},
                                                                     {"package": "aa", "version": "1.0.0"},
                                                                     {"package": "libz", "version": "1.0.0"}]})
    c.ok(r.status == 200 and [p["package"] for p in r.json["deployment"]["packages"]] == ["aa", "libz", "zz"]
         and r.json["deployment"]["last_scan_day"] == 4, "scan 200, packages in package order", observed=r)
    c.status(post(SCAN, "/deployments/d1/scans", {"day": 4, "packages": [{"package": "aa", "version": "1.0.0"},
                                                                          {"package": "aa", "version": "1.0.0"}]}),
             422, "validation_failed", "package listed twice")
    c.status(post(SCAN, "/deployments/d1/scans", {"day": 4, "packages": [{"package": "aa", "version": "2.0.0"}]}),
             409, "unknown_release", "unreleased version")
    c.status(post(SCAN, "/deployments/d1/scans", {"day": 4, "packages": [{"package": "nope", "version": "1.0.0"}]}),
             409, "unknown_release", "unknown package")
    d = get(OPS, "/deployments/d1").json["deployment"]
    c.ok(len(d["packages"]) == 3, "refused scans changed nothing", observed=d)
    r = post(SCAN, "/deployments/d1/scans", {"day": 5, "packages": []})
    c.ok(r.status == 200 and r.json["deployment"]["packages"] == [] and r.json["deployment"]["last_scan_day"] == 5,
         "empty scan: runs nothing", observed=r)


@probe("§8", "changes")
def p_changes(c):
    reset()
    r = post(OPS, "/deployments/d1/changes", {"day": 2, "criticality": 5, "windows": [4, 1]})
    c.ok(r.status == 200 and r.json["deployment"]["criticality"] == 5 and sorted(r.json["deployment"]["windows"]) == [1, 4],
         "change applies criticality and windows", observed=r)
    r = post(OPS, "/deployments/d1/changes", {"day": 2, "windows": [6]})
    c.ok(r.status == 200 and r.json["deployment"]["criticality"] == 5 and r.json["deployment"]["windows"] == [6],
         "windows-only change keeps criticality", observed=r)
    for what, b in [("only day", {"day": 2}), ("criticality 0", {"day": 2, "criticality": 0}),
                    ("criticality 6", {"day": 2, "criticality": 6}), ("windows []", {"day": 2, "windows": []}),
                    ("windows dup", {"day": 2, "windows": [1, 1]}), ("window 7", {"day": 2, "windows": [7]}),
                    ("window -1", {"day": 2, "windows": [-1]}), ("criticality null", {"day": 2, "criticality": None}),
                    ("windows null", {"day": 2, "windows": None})]:
        c.status(post(OPS, "/deployments/d1/changes", b), 422, "validation_failed", what)


# ================================================================ §9 exposures

def _days_for(sev):
    return 7 if sev >= 90 else 30 if sev >= 70 else 90 if sev >= 40 else 180


@probe("§9", "fix_by bands")
def p_fixby(c):
    reset()
    release("libz", "1.0.0")
    scan("d2", [("libz", "1.0.0")], day=10)
    sevs = [100, 90, 89, 70, 69, 40, 39, 0]
    for i, s in enumerate(sevs):
        advisory("A%d" % i, "libz", [rng(None, None)], severity=s, day=10)
    ex = {e["advisory_id"]: e for e in exposures()}
    for i, s in enumerate(sevs):
        e = ex.get("A%d" % i)
        c.ok(e is not None and e["fix_by"] == 10 + _days_for(s) and e["opened_day"] == 10,
             "severity %d -> fix_by opened+%d" % (s, _days_for(s)), observed=e)


@probe("§9", "open via scan and via publication; shape")
def p_open(c):
    reset()
    release("libz", "1.0.0")
    release("libz", "1.5.0")
    advisory("A1", "libz", [rng("1.0.0", "1.2.0")], severity=75, day=1)
    scan("d1", [("libz", "1.0.0")], day=4)
    e = exposures()
    c.ok(e == [{"deployment_id": "d1", "advisory_id": "A1", "package": "libz", "version": "1.0.0", "opened_day": 4,
                "fix_by": 34, "exploited": False, "overdue": False}], "opened by scan, exact shape", observed=e)
    scan("d2", [("libz", "1.5.0")], day=5)
    advisory("A2", "libz", [rng(None, "1.2.0"), rng("1.4.0", None)], severity=10, day=6)
    e = {(x["deployment_id"], x["advisory_id"]): x for x in exposures()}
    c.ok(("d2", "A2") in e and e[("d2", "A2")]["opened_day"] == 6, "opened by publication at publish day (2nd range)",
         observed=list(e))
    c.ok(("d1", "A2") in e and ("d2", "A1") not in e, "range membership", observed=list(e))
    advisory("A3", "libz", [rng("1.0.0", "1.0.1")], severity=10, day=6)
    advisory("A4", "libz", [rng("1.0.1", None)], severity=10, day=6)
    e = {(x["deployment_id"], x["advisory_id"]) for x in exposures()}
    c.ok(("d1", "A3") in e and ("d1", "A4") not in e, "introduced inclusive, fixed exclusive", observed=sorted(e))
    advisory("A5", "other", [rng(None, None)], day=6)
    e = {(x["deployment_id"], x["advisory_id"]) for x in exposures()}
    c.ok(not any(a == "A5" for _, a in e), "advisory for a package not run opens nothing", observed=sorted(e))


@probe("§9", "close, re-open, fix_by fixed")
def p_close_reopen(c):
    reset()
    for v in ["1.0.0", "1.2.0"]:
        release("libz", v)
    advisory("A1", "libz", [rng("1.0.0", "1.2.0")], severity=95, day=0)
    scan("d2", [("libz", "1.0.0")], day=1)
    e = exposures()
    c.ok(len(e) == 1 and e[0]["fix_by"] == 8, "open day 1 fix_by 8", observed=e)
    c.status(post(OPS, "/deployments/d2/changes", {"day": 2, "criticality": 5}), 200, what="change")
    e = exposures()
    c.ok(len(e) == 1 and e[0]["fix_by"] == 8 and e[0]["opened_day"] == 1, "change does not move fix_by", observed=e)
    scan("d2", [("libz", "1.0.0")], day=3)
    e = exposures()
    c.ok(len(e) == 1 and e[0]["opened_day"] == 1, "re-scan same version keeps exposure", observed=e)
    scan("d2", [("libz", "1.2.0")], day=4)
    c.ok(exposures() == [], "closed by scan to fixed version")
    scan("d2", [("libz", "1.0.0")], day=20)
    e = exposures()
    c.ok(len(e) == 1 and e[0]["opened_day"] == 20 and e[0]["fix_by"] == 27, "re-open is new exposure (opened 20, fix_by 27)",
         observed=e)
    scan("d2", [], day=21)
    c.ok(exposures() == [], "empty scan closes exposure")


@probe("§9", "exploited and overdue flags")
def p_flags(c):
    reset()
    release("libz", "1.0.0")
    advisory("A1", "libz", [rng(None, None)], severity=95, day=0)
    scan("d2", [("libz", "1.0.0")], day=0)
    e = exposures()[0]
    c.ok(e["exploited"] is False and e["overdue"] is False, "fresh flags false", observed=e)
    post(FEED, "/advisories/A1/exploited", {"day": 7})
    e = exposures()[0]
    c.ok(e["exploited"] is True and e["overdue"] is False, "exploited true; day 7 == fix_by not overdue", observed=e)
    release("other", "1.0.0", day=8)
    e = exposures()[0]
    c.ok(e["overdue"] is True, "day 8 > fix_by 7 -> overdue", observed=e)
    e = exposures(T1)[0]
    c.ok(e["overdue"] is True and e["exploited"] is True, "team view has same flags", observed=e)


@probe("§9", "listing, filters, paging")
def p_paging(c):
    reset()
    release("libz", "1.0.0")
    for a in ["B", "A", "C10", "C9"]:
        advisory(a, "libz", [rng(None, None)])
    for d in ["d3", "d1", "d2"]:
        scan(d, [("libz", "1.0.0")])
    all_ = exposures()
    keys = [(e["deployment_id"], e["advisory_id"]) for e in all_]
    exp = sorted((d, a) for d in ["d1", "d2", "d3"] for a in ["A", "B", "C10", "C9"])
    c.ok(keys == exp, "ordered by deployment_id then advisory_id (string order: C10 < C9)", observed=keys)
    r = get(OPS, "/exposures")
    c.ok(r.json.get("has_more") is False, "has_more false when all fit", observed=r.json.get("has_more"))
    t1 = [(e["deployment_id"], e["advisory_id"]) for e in exposures(T1)]
    c.ok(t1 == [k for k in exp if k[0] in ("d1", "d2")], "team sees only own", observed=t1)
    t1d = [(e["deployment_id"]) for e in exposures(T1, "?deployment_id=d2")]
    c.ok(t1d == ["d2"] * 4, "deployment_id filter", observed=t1d)
    c.status(get(T1, "/exposures?deployment_id=d3"), 404, "not_found", "other team's deployment filter")
    c.status(get(OPS, "/exposures?deployment_id=zz"), 404, "not_found", "unknown deployment filter")
    # paging
    got, after, pages = [], None, 0
    while pages < 20:
        q = "?limit=5" + ("&after=" + urllib.parse.quote(after, safe="/") if after else "")
        r = get(OPS, "/exposures" + q)
        if r.status != 200:
            c.ok(False, "paging request", observed=r)
            break
        page = r.json["exposures"]
        pages += 1
        c.ok(len(page) <= 5, "page size <= limit", observed=len(page))
        got += [(e["deployment_id"], e["advisory_id"]) for e in page]
        if not r.json["has_more"]:
            break
        after = "%s/%s" % got[-1]
    c.ok(got == exp and pages == 3, "limit=5 pages through 12 in 3 pages with has_more", observed=(pages, got))
    r = get(OPS, "/exposures?limit=4")
    c.ok(r.status == 200 and len(r.json["exposures"]) == 4 and r.json["has_more"] is True,
         "exactly-full page has_more true when more remain", observed=r)
    r = get(OPS, "/exposures?limit=12")
    c.ok(r.status == 200 and r.json["has_more"] is False, "limit == total: has_more false", observed=r)
    # after that is not itself an exposure
    r = get(OPS, "/exposures?after=d1/Z")
    c.ok(r.status == 200 and [(e["deployment_id"], e["advisory_id"]) for e in r.json["exposures"]] == exp[4:],
         "after a non-existent key continues by sort order", observed=r)
    r = get(OPS, "/exposures?after=d2/B&deployment_id=d2")
    c.ok(r.status == 200 and [e["advisory_id"] for e in r.json["exposures"]] == ["C10", "C9"],
         "after combined with deployment_id", observed=r)
    for q in ["limit=0", "limit=501", "limit=abc", "limit=-1", "limit=1.5", "after=abc", "after=a/b/c", "after=/b",
              "after=a/", "after=" + "x" * 65 + "/b"]:
        c.status(get(OPS, "/exposures?" + q), 422, "validation_failed", q[:30])
    c.status(get(OPS, "/exposures?limit=500"), 200, what="limit=500")
    c.status(get(OPS, "/exposures?limit=1"), 200, what="limit=1")
    # default limit 100
    reset()
    release("libz", "1.0.0")
    for i in range(60):
        advisory("A%03d" % i, "libz", [rng(None, None)])
    scan("d1", [("libz", "1.0.0")])
    scan("d2", [("libz", "1.0.0")])
    r = get(OPS, "/exposures")
    c.ok(r.status == 200 and len(r.json["exposures"]) == 100 and r.json["has_more"] is True, "default limit 100",
         observed=(r.status, len(r.json["exposures"]) if r.json else None))


# ================================================================ §10 plans

def _plan(c, day, slots, what):
    r = post(OPS, "/plans", {"day": day, "slots": slots})
    c.status(r, 201, what=what)
    return r.json["plan"]["upgrades"] if r.status == 201 else []


@probe("§10", "plan validation and shape")
def p_plan_basic(c):
    reset()
    for s, what in [(-1, "slots -1"), (1001, "slots 1001")]:
        c.status(post(OPS, "/plans", {"day": 0, "slots": s}), 422, "validation_failed", what)
    c.status(post(OPS, "/plans", {"day": 0}), 422, "validation_failed", "slots missing")
    r = post(OPS, "/plans", {"day": 0, "slots": 1000})
    c.ok(r.status == 201 and r.json == {"plan": {"day": 0, "slots": 1000, "upgrades": []}}, "empty plan shape", observed=r)
    c.status(post(OPS, "/plans", {"day": 0, "slots": 3}), 409, "already_planned", "second plan same day")
    c.status(post(OPS, "/plans", {"day": 1, "slots": 0}), 201, what="slots 0 next day")


@probe("§10", "rule 3: windows, packages, newer released, one per pair, <= slots")
def p_rule3(c):
    reset()
    for v in ["0.9.0", "1.0.0", "1.1.0", "2.0.0"]:
        release("libz", v)
    release("libq", "1.0.0")
    release("libq", "1.1.0")
    advisory("A1", "libz", [rng(None, "1.1.0")], severity=80)
    advisory("A2", "libz", [rng(None, "2.0.0")], severity=60)
    advisory("A3", "libq", [rng(None, "1.1.0")], severity=60)
    advisory("A4", "libz", [rng("0.0.0", "0.5.0")], severity=60)  # irrelevant
    scan("d1", [("libz", "1.0.0")])   # windows 0,3
    scan("d2", [("libz", "1.0.0"), ("libq", "1.0.0")])  # all days
    scan("d3", [("libz", "1.0.0")])   # windows 1
    ups = _plan(c, 1, 10, "plan day 1")   # day 1 mod 7 = 1 -> d2, d3 only
    deps = {u["deployment_id"] for u in ups}
    c.ok("d1" not in deps, "deployment outside windows not upgraded", observed=ups)
    pairs = [(u["deployment_id"], u["package"]) for u in ups]
    c.ok(len(pairs) == len(set(pairs)), "at most one upgrade per deployment and package", observed=ups)
    run = {"d1": {"libz": "1.0.0"}, "d2": {"libz": "1.0.0", "libq": "1.0.0"}, "d3": {"libz": "1.0.0"}}
    rel = {"libz": ["0.9.0", "1.0.0", "1.1.0", "2.0.0"], "libq": ["1.0.0", "1.1.0"]}
    vk = lambda v: tuple(int(x) for x in v.split("."))
    ok = all(u["package"] in run[u["deployment_id"]] and u["version"] in rel[u["package"]]
             and vk(u["version"]) > vk(run[u["deployment_id"]][u["package"]]) for u in ups)
    c.ok(ok, "only packages run, only to released newer versions", observed=ups)
    c.ok(set(pairs) == {("d2", "libz"), ("d2", "libq"), ("d3", "libz")}, "rule 4: every closable pair in window planned",
         observed=ups)
    ups = _plan(c, 7, 1, "plan day 7 slots 1")   # 7 mod 7 = 0 -> d1, d2
    c.ok(len(ups) == 1, "rule 3: at most slots (1)", observed=ups)
    d = get(OPS, "/deployments/d2").json["deployment"]
    c.ok({p["package"]: p["version"] for p in d["packages"]} == run["d2"], "plan changes nothing a deployment runs",
         observed=d)
    c.ok(len(exposures(query="?deployment_id=d2")) == 3, "exposures still open after plan")
    ups = _plan(c, 8, 0, "plan slots 0")
    c.ok(ups == [], "slots 0 -> no upgrades", observed=ups)


@probe("§10", "rule 4: no under-filling")
def p_rule4(c):
    reset()
    release("libz", "1.0.0")
    release("libz", "1.1.0")
    release("libq", "1.0.0")
    release("libq", "1.1.0")
    release("libn", "1.0.0")   # no newer version: cannot be fixed
    advisory("A1", "libz", [rng(None, "1.1.0")], severity=10)
    advisory("A2", "libq", [rng(None, "1.1.0")], severity=10)
    advisory("A3", "libn", [rng(None, None)], severity=100)
    advisory("A4", "libz", [rng(None, None)], severity=100)  # every libz version: unclosable via libz? A1 still closable
    scan("d2", [("libz", "1.0.0"), ("libq", "1.0.0"), ("libn", "1.0.0")])
    ups = _plan(c, 0, 5, "plan slots 5")
    pairs = {(u["deployment_id"], u["package"]) for u in ups}
    c.ok(pairs == {("d2", "libz"), ("d2", "libq")}, "both closable pairs planned; unfixable libn not", observed=ups)
    # an upgrade that closes nothing must not crowd out one that does
    reset()
    for v in ["1.0.0", "1.1.0", "2.0.0"]:
        release("libz", v)
    release("liba", "1.0.0")
    release("liba", "1.0.1")
    advisory("Z", "libz", [rng(None, None)], severity=100)       # no libz version closes it
    advisory("Q", "liba", [rng(None, "1.0.1")], severity=1)
    scan("d2", [("libz", "1.0.0"), ("liba", "1.0.0")])
    ups = _plan(c, 0, 1, "plan slots 1, one useless upgrade available")
    c.ok(ups == [{"deployment_id": "d2", "package": "liba", "version": "1.0.1"}],
         "the one slot goes to the closing upgrade", observed=ups)
    # exposures where newest release is still inside another range: closes one exposure at least
    reset()
    for v in ["1.0.0", "1.1.0", "1.2.0"]:
        release("libz", v)
    advisory("X", "libz", [rng(None, "1.1.0")], severity=50)
    advisory("Y", "libz", [rng("1.1.0", "1.2.0")], severity=50)
    scan("d2", [("libz", "1.0.0")])
    ups = _plan(c, 0, 3, "plan with ranges chain")
    c.ok(len(ups) == 1 and ups[0]["version"] in ("1.1.0", "1.2.0"), "one upgrade per pair, to a closing version",
         observed=ups)
    # many deployments: fill exactly slots when more closable than slots
    reset(fixture(deployments=[{"deployment_id": "e%02d" % i, "team_id": "t1", "criticality": 1 + i % 5,
                                "windows": [0]} for i in range(12)]))
    release("libz", "1.0.0")
    release("libz", "1.1.0")
    advisory("A", "libz", [rng(None, "1.1.0")], severity=50)
    for i in range(12):
        scan("e%02d" % i, [("libz", "1.0.0")])
    ups = _plan(c, 0, 7, "12 closable, 7 slots")
    c.ok(len(ups) == 7, "exactly 7 upgrades", observed=len(ups))
    ups = _plan(c, 7, 20, "12 closable, 20 slots")
    c.ok(len(ups) == 12, "all 12 when slots exceed", observed=len(ups))


@probe("§10", "plan uses changed windows")
def p_plan_change(c):
    reset()
    release("libz", "1.0.0")
    release("libz", "1.1.0")
    advisory("A", "libz", [rng(None, "1.1.0")], severity=50)
    scan("d1", [("libz", "1.0.0")])  # windows 0,3
    post(OPS, "/deployments/d1/changes", {"day": 1, "windows": [2]})
    ups = _plan(c, 3, 5, "plan day 3 after windows -> [2]")
    c.ok(ups == [], "old window no longer used", observed=ups)
    ups = _plan(c, 9, 5, "plan day 9 (mod 7 = 2)")
    c.ok([u["deployment_id"] for u in ups] == ["d1"], "new window used", observed=ups)


# ================================================================ §11 summary

@probe("§11", "summary and risk")
def p_summary(c):
    reset()
    s = get(OPS, "/summary")
    c.ok(s.status == 200 and s.json == {"day": 0, "open_exposures": 0, "overdue": 0, "exploited_open": 0, "risk": 0},
         "empty summary", observed=s)
    release("libz", "1.0.0")
    release("libq", "1.0.0")
    advisory("A1", "libz", [rng(None, None)], severity=95)   # fix_by 7
    advisory("A2", "libq", [rng(None, None)], severity=20)   # fix_by 180
    scan("d1", [("libz", "1.0.0")])                           # crit 3
    scan("d3", [("libz", "1.0.0"), ("libq", "1.0.0")])        # crit 5
    s = get(OPS, "/summary").json
    c.ok(s == {"day": 0, "open_exposures": 3, "overdue": 0, "exploited_open": 0, "risk": 3 * 95 + 5 * 95 + 5 * 20},
         "risk = sum crit*sev", observed=s)
    post(FEED, "/advisories/A2/exploited", {"day": 2})
    s = get(OPS, "/summary").json
    c.ok(s["exploited_open"] == 1 and s["risk"] == 3 * 95 + 5 * 95 + 5 * 20 * 10 and s["day"] == 2, "exploited x10",
         observed=s)
    post(OPS, "/deployments/d1/changes", {"day": 5, "criticality": 1})
    s = get(OPS, "/summary").json
    c.ok(s["risk"] == 1 * 95 + 5 * 95 + 5 * 200, "new criticality used from change day", observed=s)
    release("x", "1.0.0", day=8)
    s = get(OPS, "/summary").json
    c.ok(s["day"] == 8 and s["overdue"] == 2 and s["risk"] == 1 * 95 * 5 + 5 * 95 * 5 + 5 * 200,
         "overdue x5 when day > fix_by", observed=s)
    post(FEED, "/advisories/A1/exploited", {"day": 8})
    s = get(OPS, "/summary").json
    c.ok(s["exploited_open"] == 3 and s["risk"] == 1 * 95 * 50 + 5 * 95 * 50 + 5 * 200, "exploited and overdue x50",
         observed=s)
    scan("d3", [], day=9)
    s = get(OPS, "/summary").json
    c.ok(s["open_exposures"] == 1 and s["risk"] == 95 * 50, "closed exposures leave the summary", observed=s)


# ================================================================ §13 export / import

@probe("§13", "export/import round trip")
def p_export(c):
    reset()
    release("libz", "1.0.0")
    release("libz", "1.1.0")
    advisory("A1", "libz", [rng(None, "1.1.0")], severity=95)
    scan("d1", [("libz", "1.0.0")], day=1)
    post(OPS, "/deployments/d1/changes", {"day": 2, "criticality": 4})
    post(OPS, "/tokens", {"team_id": "t1", "token": "t1-x", "day": 2})
    k = new_key()
    first = post(OPS, "/plans", {"day": 3, "slots": 2}, key=k)
    kr = new_key()
    refused = post(FEED, "/releases", {"package": "libz", "version": "1.0.0", "day": 3}, key=kr)
    release("z", "1.0.0", day=9)
    snap = {p: get(OPS, p).text for p in ["/summary", "/exposures", "/deployments/d1", "/advisories/A1"]}
    ex = req("GET", "/_test/export", timeout=30)
    c.status(ex, 200, what="export")
    doc = ex.text
    reset()
    release("other", "1.0.0", day=50)
    r = req("POST", "/_test/import", raw=doc, timeout=30)
    c.status(r, 204, what="import")
    for p, t in snap.items():
        g = get(OPS, p)
        c.ok(g.status == 200 and g.json == Resp(200, t).json, "GET %s same after import" % p, observed=g)
    c.status(post(FEED, "/releases", {"package": "other", "version": "1.0.0", "day": 9}), 201,
             what="pre-import state replaced")
    c.status(post(FEED, "/releases", {"package": "z", "version": "2.0.0", "day": 8}), 409, "stale_time",
             "highest day restored")
    c.status(get(T1, "/deployments/d1"), 401, "unauthenticated", "rotated token stays rotated")
    c.status(get("t1-x", "/deployments/d1"), 200, what="new token works")
    c.status(post(OPS, "/tokens", {"team_id": "t2", "token": T1, "day": 9}), 409, "token_taken", "old tokens remembered")
    again = post(OPS, "/plans", {"day": 3, "slots": 2}, key=k)
    c.ok(again.status == 201 and again.json == first.json, "plan replay after import", observed=again)
    again = post(FEED, "/releases", {"package": "libz", "version": "1.0.0", "day": 3}, key=kr)
    c.ok(again.status == 409 and again.json == refused.json, "refusal replay after import", observed=again)
    c.status(post(OPS, "/plans", {"day": 3, "slots": 2}, key=new_key()), 409, "stale_time",
             "plan for day 3 is stale (and planned)")


@probe("§13", "foreign document 422, changes nothing")
def p_import_foreign(c):
    reset()
    release("keep", "1.0.0", day=4)
    ex = req("GET", "/_test/export", timeout=30)
    docs = {"empty object": "{}", "array": "[]", "null": "null", "garbage": "not json", "number": "42",
            "reset body": json.dumps(fixture())}
    try:
        j = json.loads(ex.text)
        if isinstance(j, dict) and j:
            k0 = sorted(j)[0]
            docs["export missing key %r" % k0] = json.dumps({k: v for k, v in j.items() if k != k0})
            docs["export with extra key"] = json.dumps(dict(j, zz_foreign_field=1))
    except ValueError:
        pass
    for what, d in docs.items():
        c.status(req("POST", "/_test/import", raw=d, timeout=30), 422, "validation_failed", "import " + what)
    c.status(post(FEED, "/releases", {"package": "keep", "version": "1.0.0", "day": 4}), 409, "already_released",
             "state unchanged after refused imports")
    c.status(post(FEED, "/releases", {"package": "keep", "version": "1.0.1", "day": 3}), 409, "stale_time",
             "day unchanged after refused imports")


# ================================================================ restart (two phases)

def restart_before(state_file):
    reset()
    release("libz", "1.0.0")
    release("libz", "1.1.0")
    advisory("A1", "libz", [rng(None, "1.1.0")], severity=95)
    scan("d2", [("libz", "1.0.0")], day=1)
    post(OPS, "/tokens", {"team_id": "t1", "token": "t1-r", "day": 2})
    k_plan, k_ref = new_key(), new_key()
    plan = post(OPS, "/plans", {"day": 3, "slots": 1}, key=k_plan)
    ref = post(FEED, "/releases", {"package": "libz", "version": "1.0.0", "day": 3}, key=k_ref)
    last = post(FEED, "/releases", {"package": "libz", "version": "9.0.0", "day": 5})
    snap = {p: get(OPS, p).text for p in ["/summary", "/exposures", "/deployments/d2", "/advisories/A1"]}
    with open(state_file, "w") as f:
        json.dump({"k_plan": k_plan, "plan": plan.text, "k_ref": k_ref, "ref": ref.text, "snap": snap,
                   "last_status": last.status}, f)
    print("state written to %s; now hard-kill the service, restart it, and run --restart-phase after" % state_file)


def restart_after(c, state_file):
    with open(state_file) as f:
        st = json.load(f)
    c.ok(st["last_status"] == 201, "last pre-kill request was 201", observed=st["last_status"])
    for p, t in st["snap"].items():
        g = get(OPS, p)
        c.ok(g.status == 200 and g.json == Resp(200, t).json, "GET %s same after restart" % p, observed=g)
    c.status(post(FEED, "/releases", {"package": "libz", "version": "9.0.0", "day": 5}), 409, "already_released",
             "last acknowledged release persisted")
    c.status(post(FEED, "/releases", {"package": "libz", "version": "9.0.1", "day": 4}), 409, "stale_time",
             "highest day persisted")
    c.status(get(T1, "/deployments/d2"), 401, "unauthenticated", "rotated token persisted")
    c.status(get("t1-r", "/deployments/d2"), 200, what="new token persisted")
    r = post(OPS, "/plans", {"day": 3, "slots": 1}, key=st["k_plan"])
    c.ok(r.status == 201 and r.json == Resp(201, st["plan"]).json, "plan replay after restart", observed=r)
    r = post(FEED, "/releases", {"package": "libz", "version": "1.0.0", "day": 3}, key=st["k_ref"])
    c.ok(r.status == 409 and r.json == Resp(409, st["ref"]).json, "refusal replay after restart", observed=r)


# ================================================================ main

def main():
    global BASE
    ap = argparse.ArgumentParser()
    ap.add_argument("base_url")
    ap.add_argument("-k", default=None, help="only probes whose clause or name contains this text")
    ap.add_argument("--restart-phase", choices=["before", "after"])
    ap.add_argument("--state", default="restart-state.json")
    ap.add_argument("-q", action="store_true", help="print only failures and the totals")
    ap.add_argument("--stage2", action="store_true",
                    help="target is a stage-2 service: ignore the added \"ecosystem\": \"plain\" fields")
    ap.add_argument("--stage4", action="store_true", help="target is a stage-4 service")
    ap.add_argument("--stage3", action="store_true",
                    help="target is a stage-3 service: like --stage2, and ignore \"via\" and empty \"requires\"")
    a = ap.parse_args()
    BASE = a.base_url.rstrip("/")
    global STRIP_PLAIN, STRIP_S3, STAGE4
    STRIP_PLAIN = a.stage2 or a.stage3 or a.stage4
    STRIP_S3 = a.stage3 or a.stage4
    STAGE4 = a.stage4
    global _KEYS
    import random
    _KEYS = itertools.count(random.randint(1, 10 ** 9) * 1000)

    if a.restart_phase == "before":
        restart_before(a.state)
        return 0
    if a.restart_phase == "after":
        targets = [("§2/§12", "restart", lambda c: restart_after(c, a.state))]
    else:
        targets = [(cl, nm, fn) for cl, nm, fn in PROBES if not a.k or a.k in cl or a.k in nm]
    for clause, name, fn in targets:
        c = Check(clause, name)
        try:
            fn(c)
        except Exception as e:  # noqa
            RESULTS.append(("FAIL", "%s %s :: probe aborted" % (clause, name),
                            " %s: %s" % (type(e).__name__, str(e)[:500])))
    fails = 0
    for verdict, line, detail in RESULTS:
        if verdict == "FAIL":
            fails += 1
        if verdict == "FAIL" or not a.q:
            print("%s %s%s" % (verdict, line, (" --" + detail) if detail else ""))
    print("TOTAL %d checks, %d passed, %d failed" % (len(RESULTS), len(RESULTS) - fails, fails))
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
