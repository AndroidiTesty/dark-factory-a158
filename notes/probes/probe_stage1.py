"""Spec-judge probes for stage 1 (exposure). Stdlib only.

Usage: python probe_stage1.py http://127.0.0.1:8103 [filter]
Each probe resets the service and prints PASS/FAIL <row> <name> with detail on failure.
Expected values come from challenges/exposure/spec/stage-1.md (section in the row id map of
notes/stage-1-spec-matrix.md).
"""
import json
import sys
import uuid
import urllib.request
import urllib.error

BASE = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8103"
ONLY = sys.argv[2] if len(sys.argv) > 2 else ""
FEED, SCAN, OPS, T1, T2 = "feed-tok", "scan-tok", "ops-tok", "t1-tok", "t2-tok"
RESULTS = []


def req(method, path, body=None, token=None, key=None, raw=None, headers=None, timeout=10):
    data = raw if raw is not None else (None if body is None else json.dumps(body).encode())
    h = {"Content-Type": "application/json"}
    if token is not None:
        h["Authorization"] = f"Bearer {token}"
    if key is not None:
        h["Idempotency-Key"] = key
    h.update(headers or {})
    r = urllib.request.Request(BASE + path, data=data, method=method, headers=h)
    try:
        with urllib.request.urlopen(r, timeout=timeout) as resp:
            status, text = resp.status, resp.read().decode()
    except urllib.error.HTTPError as e:
        status, text = e.code, e.read().decode()
    try:
        js = json.loads(text) if text else None
    except ValueError:
        js = {"_raw": text}
    return status, js


def post(path, body, token, key=None, **kw):
    return req("POST", path, body, token, key or uuid.uuid4().hex, **kw)


def get(path, token):
    return req("GET", path, token=token)


def code(js):
    try:
        return js["error"]["code"]
    except (TypeError, KeyError):
        return None


def check(row, name, got, status, ecode=None):
    s, js = got
    ok = s == status and (ecode is None or code(js) == ecode)
    if ok and s >= 400:
        ok = isinstance(js, dict) and isinstance(js.get("error"), dict) and \
            isinstance(js["error"].get("message"), str) and code(js) is not None
    RESULTS.append((ok, row, name))
    print(("PASS" if ok else "FAIL"), row, name,
          "" if ok else f"-> expected {status} {ecode or ''}, got {s} {json.dumps(js)[:300]}")
    return js


def expect(row, name, cond, detail=""):
    RESULTS.append((bool(cond), row, name))
    print(("PASS" if cond else "FAIL"), row, name, "" if cond else f"-> {detail}")


FLEET = {
    "teams": [{"team_id": "t1", "token": T1}, {"team_id": "t2", "token": T2}],
    "deployments": [
        {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0]},
        {"deployment_id": "d2", "team_id": "t2", "criticality": 5, "windows": [0, 3]},
        {"deployment_id": "d3", "team_id": "t1", "criticality": 1, "windows": [0, 1, 2, 3, 4, 5, 6]},
        {"deployment_id": "d10", "team_id": "t1", "criticality": 2, "windows": [0, 1, 2, 3, 4, 5, 6]},
    ],
    "feed_token": FEED, "scanner_token": SCAN, "ops_token": OPS,
}


def reset(body=FLEET):
    s, js = req("POST", "/_test/reset", body)
    assert s == 204, (s, js)


def rel(pkg, v, day=0):
    return post("/releases", {"package": pkg, "version": v, "day": day}, FEED)


def adv(aid, pkg="libz", ranges=None, sev=50, lik=100, day=0):
    return post("/advisories", {"advisory_id": aid, "package": pkg,
                                "ranges": ranges or [{"introduced": "1.0.0", "fixed": "1.2.0"}],
                                "severity": sev, "likelihood": lik, "day": day}, FEED)


def scan(dep, day=0, **pk):
    return post(f"/deployments/{dep}/scans",
                {"day": day, "packages": [{"package": p, "version": v} for p, v in pk.items()]},
                SCAN)


def exposures(token=OPS, q=""):
    return get("/exposures" + q, token)


def summary():
    return get("/summary", OPS)[1]


PROBES = []


def probe(fn):
    PROBES.append(fn)
    return fn


# ---------------- §3 days ----------------
@probe
def days():
    reset()
    for bad in (-1, 1.5, "3", True, None):
        check("D1", f"release day={bad!r}", post("/releases", {"package": "a", "version": "1.0.0", "day": bad}, FEED), 422, "validation_failed")
    check("D1", "release without day", post("/releases", {"package": "a", "version": "1.0.0"}, FEED), 422, "validation_failed")
    check("D2", "release day 5", rel("a", "1.0.0", 5), 201)
    check("D2", "release day 4 stale", rel("a", "1.1.0", 4), 409, "stale_time")
    check("D2", "release day 5 equal ok", rel("a", "1.1.0", 5), 201)
    check("D2", "stale release changed nothing (1.1.0 released once only)", rel("a", "1.1.0", 5), 409, "already_released")
    check("D2", "stale scan changed nothing", rel("a", "1.0.1", 5), 201)
    check("D3", "refused release with higher day (dup)", rel("a", "1.0.0", 9), 409, "already_released")
    expect("D3", "refusal did not raise day", summary().get("day") == 5, summary())
    check("D3", "422 with higher day", post("/releases", {"package": "A", "version": "1.0.0", "day": 9}, FEED), 422)
    check("D3", "404 with higher day", post("/deployments/nope/scans", {"day": 9, "packages": []}, SCAN), 404)
    check("D3", "release day 6 still accepted", rel("a", "1.3.0", 6), 201)
    check("D3", "plan 403 for feed at day 20", post("/plans", {"day": 20, "slots": 1}, FEED), 403)
    expect("D3", "day still 6", summary().get("day") == 6, summary())
    # GET summary day after reset
    reset()
    expect("T1", "reset: day 0", summary().get("day") == 0, summary())


# ---------------- §3 versions ----------------
@probe
def versions():
    reset()
    bad = ["01.2.3", "1.02.3", "1.2.03", "1.2", "1.2.3.4", " 1.2.3", "1.2.3 ", "1.2.3-rc1",
           "+1.2.3", "1.2.3\n", "1234567890.0.0", "1.2.3a", "v1.2.3", "1..3", "", "١.٢.٣",
           "-1.2.3", "1.2.-3", "00.1.1"]
    for v in bad:
        check("V1", f"release version {v!r}", rel("p", v), 422, "validation_failed")
    for v in (1, None, [1, 2, 3]):
        check("V1", f"release version {v!r}", post("/releases", {"package": "p", "version": v, "day": 0}, FEED), 422, "validation_failed")
    for v in ("0.0.0", "999999999.999999999.999999999", "10.0.1"):
        check("V1", f"release ok {v}", rel("p", v), 201)
    check("V1", "advisory bad version in range", adv("AV1", "p", [{"introduced": "01.0.0", "fixed": None}]), 422, "validation_failed")
    check("V1", "scan bad version", scan("d1", 0, p="1.0"), 422, "validation_failed")
    # numeric compare
    reset()
    for v in ("1.9.0", "1.10.0", "1.11.0"):
        rel("q", v)
    check("V2", "advisory introduced 1.9.0 fixed 1.10.0", adv("AQ", "q", [{"introduced": "1.9.0", "fixed": "1.10.0"}], sev=50), 201)
    scan("d3", 0, q="1.9.0")
    ex = exposures()[1]["exposures"]
    expect("V2", "1.9.0 exposed", len(ex) == 1, ex)
    js = check("V2", "plan", post("/plans", {"day": 0, "slots": 5}, OPS), 201)
    ups = (js or {}).get("plan", {}).get("upgrades", [])
    expect("V2", "plan upgrades q to a numerically newer closing version (1.10.0 or 1.11.0; §14 oldest-pick not required)", [u.get("version") for u in ups] in (["1.10.0"], ["1.11.0"]), ups)
    scan("d1", 0, q="1.10.0")
    expect("V2", "1.10.0 not inside (fixed exclusive)", all(e["deployment_id"] != "d1" for e in exposures()[1]["exposures"]))
    # ranges
    reset()
    check("V4", "introduced == fixed", adv("R1", ranges=[{"introduced": "1.0.0", "fixed": "1.0.0"}]), 422, "validation_failed")
    check("V4", "introduced > fixed", adv("R2", ranges=[{"introduced": "1.10.0", "fixed": "1.9.0"}]), 422, "validation_failed")
    check("V3", "both null ok", adv("R3", "libn", ranges=[{"introduced": None, "fixed": None}]), 201)
    check("C4", "range missing fixed", adv("R4", ranges=[{"introduced": "1.0.0"}]), 422, "validation_failed")
    check("C4", "range extra field", adv("R5", ranges=[{"introduced": "1.0.0", "fixed": None, "x": 1}]), 422, "validation_failed")
    rel("libn", "0.0.1")
    scan("d1", 0, libn="0.0.1")
    expect("V3", "null/null range covers everything", len(exposures(q="?deployment_id=d1")[1]["exposures"]) == 1)
    rel("libz", "1.0.0"); rel("libz", "1.1.0"); rel("libz", "1.2.0"); rel("libz", "0.9.0")
    adv("R6", "libz", [{"introduced": "1.0.0", "fixed": "1.1.0"}])
    scan("d3", 0, libz="1.0.0")
    expect("V3", "introduced inclusive", len(exposures(q="?deployment_id=d3")[1]["exposures"]) == 1)
    scan("d3", 0, libz="0.9.0")
    expect("V3", "below introduced not exposed", len(exposures(q="?deployment_id=d3")[1]["exposures"]) == 0)


# ---------------- §3 names ----------------
@probe
def names():
    reset()
    for p in ("Libz", "-libz", "lib_z", "a" * 65, "", "lib z", "libé"):
        check("N1", f"package {p!r}", rel(p, "1.0.0"), 422, "validation_failed")
    check("N1", "package 64 chars ok", rel("a" * 64, "1.0.0"), 201)
    check("N1", "package single digit ok", rel("0", "1.0.0"), 201)
    for a in ("a/b", "a b", "x" * 65, ""):
        check("N2", f"advisory_id {a!r}", adv(a), 422, "validation_failed")
    check("N2", "advisory_id 64 chars with _.:- ok", adv("A_.:-" + "x" * 59), 201)
    check("T2", "reset with bad id", req("POST", "/_test/reset", {**FLEET, "teams": FLEET["teams"] + [{"team_id": "t/3", "token": "zz"}]}), 422, "validation_failed")


# ---------------- §4 contract & order ----------------
@probe
def contract():
    reset()
    check("C3", "malformed JSON", post("/releases", None, FEED, raw=b"{nope"), 422, "validation_failed")
    check("C3", "body array", post("/releases", [1], FEED), 422, "validation_failed")
    check("C3", "empty body", post("/releases", None, FEED, raw=b""), 422, "validation_failed")
    check("C4", "extra field", post("/releases", {"package": "a", "version": "1.0.0", "day": 0, "x": 1}, FEED), 422, "validation_failed")
    rel("libz", "1.0.0")
    check("C4", "scan entry extra field", post("/deployments/d1/scans", {"day": 0, "packages": [{"package": "libz", "version": "1.0.0", "x": 1}]}, SCAN), 422, "validation_failed")
    check("C5", "scan unknown dep", scan("nope", 0), 404, "not_found")
    check("C5", "changes unknown dep", post("/deployments/nope/changes", {"day": 0, "criticality": 2}, OPS), 404, "not_found")
    check("C5", "exploited unknown adv", post("/advisories/nope/exploited", {"day": 0}, FEED), 404, "not_found")
    check("C5", "GET unknown adv", get("/advisories/nope", OPS), 404, "not_found")
    check("C5", "GET unknown dep", get("/deployments/nope", OPS), 404, "not_found")
    # order: token first
    check("C6", "bad token + bad body -> 401", post("/plans", {"x": 1}, "nobody"), 401, "unauthenticated")
    check("C6", "no auth header", req("GET", "/summary"), 401, "unauthenticated")
    check("A1", "Basic scheme", req("GET", "/summary", headers={"Authorization": "Basic " + OPS}), 401, "unauthenticated")
    check("C6", "forbidden + bad body -> 403", post("/plans", {"x": 1}, FEED), 403, "forbidden")
    check("C6", "forbidden + unknown path id -> 403", post("/deployments/nope/scans", {"x": 1}, FEED), 403, "forbidden")
    check("C6", "forbidden w/o idempotency key -> 403", req("POST", "/plans", {"day": 0, "slots": 1}, FEED), 403, "forbidden")
    check("C6", "unknown path id + bad body -> 404", post("/deployments/nope/scans", {"x": 1}, SCAN), 404, "not_found")
    check("C6", "unknown path id + missing key -> 404", req("POST", "/deployments/nope/scans", {"day": 0, "packages": []}, SCAN), 404, "not_found")
    check("C6", "bad body + missing key -> 422", req("POST", "/releases", {"x": 1}, FEED), 422, "validation_failed")
    rel("libz", "2.0.0", 5)
    check("C6", "bad body + stale -> 422", post("/releases", {"package": "BAD", "version": "1.0.0", "day": 1}, FEED), 422, "validation_failed")
    check("C6", "stale + already_released -> stale_time", rel("libz", "1.0.0", 1), 409, "stale_time")
    check("C6", "stale + unknown_release -> stale_time", scan("d1", 1, libz="9.9.9"), 409, "stale_time")
    check("C6", "stale + already_planned? stale first", post("/plans", {"day": 1, "slots": 1}, OPS), 409, "stale_time")
    # team on other team's dep exposures/deployment with bad query
    check("A3", "team other team's dep in exposures filter", exposures(T2, "?deployment_id=d1"), 404, "not_found")
    check("C6", "team POST changes forbidden (403 before 404)", post("/deployments/nope/changes", {"day": 9, "criticality": 1}, T1), 403, "forbidden")


@probe
def permissions():
    reset()
    rel("libz", "1.0.0"); adv("A1")
    matrix = [
        ("POST", "/releases", {"package": "x", "version": "1.0.0", "day": 0}, FEED),
        ("POST", "/advisories", {"advisory_id": "Z", "package": "x", "ranges": [{"introduced": None, "fixed": "1.0.0"}], "severity": 1, "likelihood": 1, "day": 0}, FEED),
        ("POST", "/advisories/A1/exploited", {"day": 0}, FEED),
        ("POST", "/deployments/d1/scans", {"day": 0, "packages": []}, SCAN),
        ("POST", "/deployments/d1/changes", {"day": 0, "criticality": 2}, OPS),
        ("POST", "/tokens", {"role": "feed", "token": "zzz", "day": 0}, OPS),
        ("POST", "/plans", {"day": 0, "slots": 0}, OPS),
        ("GET", "/advisories/A1", None, OPS),
        ("GET", "/summary", None, OPS),
    ]
    for m, p, b, owner in matrix:
        for who in (FEED, SCAN, OPS, T1):
            if who == owner:
                continue
            got = post(p, b, who) if m == "POST" else get(p, who)
            check("A2", f"{who} {m} {p}", got, 403, "forbidden")
    check("A2", "scanner GET deployment", get("/deployments/d1", SCAN), 403, "forbidden")
    check("A2", "feed GET exposures", exposures(FEED), 403, "forbidden")
    check("A3", "team own dep", get("/deployments/d1", T1), 200)
    check("A3", "team other dep 404", get("/deployments/d2", T1), 404, "not_found")
    check("A3", "team unknown dep 404", get("/deployments/zz", T1), 404, "not_found")


# ---------------- §4 reset ----------------
@probe
def resets():
    reset()
    rel("libz", "1.0.0")
    bads = {
        "dup team id": {**FLEET, "teams": FLEET["teams"] + [{"team_id": "t1", "token": "x9"}]},
        "dup token": {**FLEET, "teams": FLEET["teams"] + [{"team_id": "t9", "token": FEED}]},
        "empty token": {**FLEET, "ops_token": ""},
        "crit 0": {**FLEET, "deployments": [{**FLEET["deployments"][0], "criticality": 0}]},
        "crit 6": {**FLEET, "deployments": [{**FLEET["deployments"][0], "criticality": 6}]},
        "windows empty": {**FLEET, "deployments": [{**FLEET["deployments"][0], "windows": []}]},
        "windows dup": {**FLEET, "deployments": [{**FLEET["deployments"][0], "windows": [1, 1]}]},
        "windows 7": {**FLEET, "deployments": [{**FLEET["deployments"][0], "windows": [7]}]},
        "unknown team": {**FLEET, "deployments": [{**FLEET["deployments"][0], "team_id": "t9"}]},
        "dup dep id": {**FLEET, "deployments": [FLEET["deployments"][0]] * 2},
        "extra field": {**FLEET, "x": 1},
        "extra nested": {**FLEET, "teams": [{"team_id": "t1", "token": T1, "x": 1}]},
        "missing ops": {k: v for k, v in FLEET.items() if k != "ops_token"},
        "crit bool": {**FLEET, "deployments": [{**FLEET["deployments"][0], "criticality": True}]},
    }
    for name, b in bads.items():
        check("T2", f"reset {name}", req("POST", "/_test/reset", b), 422, "validation_failed")
    check("T2", "state kept after bad resets (libz 1.0.0 still released)", rel("libz", "1.0.0"), 409, "already_released")
    check("T1", "reset with no teams/deployments", req("POST", "/_test/reset", {**FLEET, "teams": [], "deployments": []}), 204)


# ---------------- §5 tokens ----------------
@probe
def tokens():
    reset()
    check("K1", "both role and team_id", post("/tokens", {"role": "feed", "team_id": "t1", "token": "n1", "day": 0}, OPS), 422, "validation_failed")
    check("K1", "neither", post("/tokens", {"token": "n1", "day": 0}, OPS), 422, "validation_failed")
    check("K1", "role ops", post("/tokens", {"role": "ops", "token": "n1", "day": 0}, OPS), 422, "validation_failed")
    check("K1", "empty token", post("/tokens", {"role": "feed", "token": "", "day": 0}, OPS), 422, "validation_failed")
    check("K2", "unknown team", post("/tokens", {"team_id": "t9", "token": "n1", "day": 0}, OPS), 404, "not_found")
    check("K3", "taken: ops current", post("/tokens", {"role": "feed", "token": OPS, "day": 0}, OPS), 409, "token_taken")
    check("K3", "taken: other team's", post("/tokens", {"team_id": "t1", "token": T2, "day": 0}, OPS), 409, "token_taken")
    check("K3", "taken: own current", post("/tokens", {"team_id": "t1", "token": T1, "day": 0}, OPS), 409, "token_taken")
    js = check("K4", "rotate t1", post("/tokens", {"team_id": "t1", "token": "t1-new", "day": 1}, OPS), 200)
    expect("K4", "answer shape, no token", js == {"token": {"team_id": "t1", "day": 1}}, js)
    check("K4", "old team token 401", get("/deployments/d1", T1), 401, "unauthenticated")
    check("K4", "new team token works", get("/deployments/d1", "t1-new"), 200)
    check("K3", "retired token taken", post("/tokens", {"role": "scanner", "token": T1, "day": 1}, OPS), 409, "token_taken")
    js = check("K4", "rotate scanner", post("/tokens", {"role": "scanner", "token": "scan-2", "day": 1}, OPS), 200)
    expect("K4", "scanner answer has day, no token value", isinstance(js, dict) and js.get("token", {}).get("day") == 1 and "scan-2" not in json.dumps(js), js)
    check("K4", "old scanner 401", scan("d1", 1), 401, "unauthenticated")
    check("K3", "a previously given token taken", post("/tokens", {"role": "feed", "token": "scan-2", "day": 1}, OPS), 409, "token_taken")


# ---------------- §6/§7 ----------------
@probe
def feed():
    reset()
    check("P1", "release", rel("libz", "1.0.0"), 201)
    check("P2", "dup release", rel("libz", "1.0.0"), 409, "already_released")
    check("AD2", "advisory without release", adv("A0", "nopkg"), 201)
    for name, b in {"0 ranges": {"ranges": []}, "11 ranges": {"ranges": [{"introduced": None, "fixed": "1.0.0"}] * 11},
                    "sev 101": {"severity": 101}, "sev -1": {"severity": -1}, "lik 1001": {"likelihood": 1001},
                    "sev float": {"severity": 50.0}, "sev str": {"severity": "50"}, "ranges not list": {"ranges": {}}}.items():
        body = {"advisory_id": "AX", "package": "libz", "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
                "severity": 50, "likelihood": 100, "day": 0, **b}
        check("AD1", f"advisory {name}", post("/advisories", body, FEED), 422, "validation_failed")
    check("AD1", "10 ranges ok, bounds 0/1000", post("/advisories", {"advisory_id": "A10", "package": "libz", "ranges": [{"introduced": None, "fixed": "1.0.0"}] * 10, "severity": 0, "likelihood": 1000, "day": 0}, FEED), 201)
    check("AD3", "dup advisory", adv("A0", "libz"), 409, "already_exists")
    js = check("AD4", "exploited", post("/advisories/A0/exploited", {"day": 2}, FEED), 200)
    expect("AD4", "exploited_day 2, published_day 0", (js or {}).get("advisory", {}).get("exploited_day") == 2 and js["advisory"].get("published_day") == 0, js)
    check("AD4", "exploited again", post("/advisories/A0/exploited", {"day": 3}, FEED), 409, "already_exploited")
    check("AD4", "exploited extra field", post("/advisories/A10/exploited", {"day": 3, "x": 1}, FEED), 422, "validation_failed")
    js = check("AD5", "GET advisory", get("/advisories/A0", OPS), 200)
    want = {"advisory_id": "A0", "package": "nopkg", "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
            "severity": 50, "likelihood": 100, "published_day": 0, "exploited_day": 2}
    expect("AD5", "GET advisory fields", js and all(js["advisory"].get(k) == v for k, v in want.items()), js)


# ---------------- §8 scans / changes ----------------
@probe
def scans_changes():
    reset()
    js = get("/deployments/d1", OPS)[1]
    expect("S4", "last_scan_day null, packages []", js["deployment"].get("last_scan_day") is None and js["deployment"].get("packages") == [], js)
    rel("zz", "1.0.0"); rel("aa", "1.0.0"); rel("mm", "2.0.0")
    adv("A1", "zz", [{"introduced": None, "fixed": None}])
    check("S2", "dup package", post("/deployments/d1/scans", {"day": 0, "packages": [{"package": "zz", "version": "1.0.0"}] * 2}, SCAN), 422, "validation_failed")
    check("S3", "unknown release", scan("d1", 0, zz="9.0.0"), 409, "unknown_release")
    check("S3", "unknown package", scan("d1", 0, qq="1.0.0"), 409, "unknown_release")
    js = check("S4", "scan ok", scan("d1", 1, zz="1.0.0", aa="1.0.0", mm="2.0.0"), 200)
    d = (js or {}).get("deployment", {})
    expect("S4", "packages in package order + last_scan_day", [p["package"] for p in d.get("packages", [])] == ["aa", "mm", "zz"] and d.get("last_scan_day") == 1, d)
    expect("S1", "exposure open", len(exposures()[1]["exposures"]) == 1)
    js = check("S1", "empty scan", scan("d1", 2), 200)
    expect("S1", "runs nothing, exposure closed", js and js["deployment"]["packages"] == [] and exposures()[1]["exposures"] == [], js)
    check("CH1", "change with neither", post("/deployments/d1/changes", {"day": 2}, OPS), 422, "validation_failed")
    check("CH1", "change crit 6", post("/deployments/d1/changes", {"day": 2, "criticality": 6}, OPS), 422, "validation_failed")
    check("CH1", "change windows []", post("/deployments/d1/changes", {"day": 2, "windows": []}, OPS), 422, "validation_failed")
    check("CH1", "change windows dup", post("/deployments/d1/changes", {"day": 2, "windows": [2, 2]}, OPS), 422, "validation_failed")
    check("CH1", "change extra field", post("/deployments/d1/changes", {"day": 2, "criticality": 2, "team_id": "t2"}, OPS), 422, "validation_failed")
    js = check("CH2", "change windows", post("/deployments/d1/changes", {"day": 2, "windows": [3, 1]}, OPS), 200)
    expect("CH2", "record updated, crit kept", js and js["deployment"]["criticality"] == 3 and sorted(js["deployment"]["windows"]) == [1, 3], js)


# ---------------- §9 exposures ----------------
@probe
def exposure_lifecycle():
    reset()
    for v in ("1.0.0", "1.1.0", "1.2.0", "2.0.0"):
        rel("libz", v)
    scan("d1", 0, libz="1.0.0")
    adv("A1", ranges=[{"introduced": "1.0.0", "fixed": "1.1.0"}, {"introduced": "1.1.0", "fixed": "1.2.0"}], sev=75, day=3)
    e = exposures()[1]["exposures"]
    expect("E1", "opens via publication day 3, fix_by 33", len(e) == 1 and e[0]["opened_day"] == 3 and e[0]["fix_by"] == 33, e)
    post("/deployments/d1/changes", {"day": 4, "criticality": 5}, OPS)
    scan("d1", 5, libz="1.1.0")
    e = exposures()[1]["exposures"]
    expect("R5/E9", "upgrade into another range: still open, same opened_day/fix_by, version updated", len(e) == 1 and e[0]["opened_day"] == 3 and e[0]["fix_by"] == 33 and e[0]["version"] == "1.1.0", e)
    post("/advisories/A1/exploited", {"day": 6}, FEED)
    e = exposures()[1]["exposures"]
    expect("R5", "exploit keeps fix_by", e and e[0]["fix_by"] == 33 and e[0]["exploited"] is True, e)
    rel("libz", "3.0.0", 33)
    e = exposures()[1]["exposures"]
    expect("E4", "day 33 == fix_by: not overdue", e and e[0]["overdue"] is False, e)
    s = summary()
    expect("SU2", "risk day 33 = 5*75*10", s.get("risk") == 5 * 75 * 10 and s.get("overdue") == 0 and s.get("exploited_open") == 1, s)
    rel("libz", "3.1.0", 34)
    e = exposures()[1]["exposures"]
    expect("E4", "day 34 > fix_by: overdue", e and e[0]["overdue"] is True, e)
    s = summary()
    expect("SU2", "risk day 34 = 5*75*10*5", s.get("risk") == 5 * 75 * 10 * 5 and s.get("overdue") == 1, s)
    scan("d1", 35, libz="1.2.0")
    expect("E1", "closed by scan", exposures()[1]["exposures"] == [])
    scan("d1", 40, libz="1.0.0")
    e = exposures()[1]["exposures"]
    expect("E1", "reopen = new exposure opened 40 fix_by 70", e and e[0]["opened_day"] == 40 and e[0]["fix_by"] == 70 and e[0]["overdue"] is False, e)
    # change criticality affects summary
    post("/deployments/d1/changes", {"day": 41, "criticality": 1}, OPS)
    s = summary()
    expect("SU3", "criticality change applies to risk (1*75*10)", s.get("risk") == 750, s)
    expect("CH3", "change keeps fix_by", exposures()[1]["exposures"][0]["fix_by"] == 70)


@probe
def fix_by_table():
    reset()
    rel("libz", "1.0.0")
    scan("d1", 0, libz="1.0.0")
    table = {100: 7, 90: 7, 89: 30, 70: 30, 69: 90, 40: 90, 39: 180, 0: 180}
    for sev in table:
        adv(f"S{sev:03d}", sev=sev, day=2, ranges=[{"introduced": None, "fixed": None}])
    got = {e["advisory_id"]: e["fix_by"] for e in exposures()[1]["exposures"]}
    for sev, add in table.items():
        expect("E2", f"severity {sev} -> +{add}", got.get(f"S{sev:03d}") == 2 + add, got)


@probe
def listing():
    reset()
    rel("libz", "1.0.0")
    deps = ["d1", "d10", "d2", "d3"]
    for d in deps:
        scan(d, 0, libz="1.0.0")
    for a in ("B", "a", "A", "A_"):
        adv(a, ranges=[{"introduced": None, "fixed": None}])
    all_ = exposures(q="?limit=500")[1]
    order = [(e["deployment_id"], e["advisory_id"]) for e in all_["exposures"]]
    want = [(d, a) for d in sorted(deps) for a in sorted(["B", "a", "A", "A_"])]
    expect("N3/E5", "order deployment_id then advisory_id (codepoint)", order == want, order)
    expect("E5", "has_more false", all_["has_more"] is False)
    p1 = exposures(q="?limit=5")[1]
    expect("E6", "limit 5 -> 5 + has_more", len(p1["exposures"]) == 5 and p1["has_more"] is True, p1)
    last = p1["exposures"][-1]
    p2 = exposures(q=f"?limit=500&after={last['deployment_id']}/{last['advisory_id']}")[1]
    expect("E7", "after continues", [(e["deployment_id"], e["advisory_id"]) for e in p2["exposures"]] == want[5:], p2)
    p3 = exposures(q="?after=d10/Z")[1]
    expect("E7", "after non-existent pair", [(e["deployment_id"], e["advisory_id"]) for e in p3["exposures"]] == [w for w in want if w > ("d10", "Z")], p3)
    p4 = exposures(q=f"?limit=4&after=d3/{sorted(['B','a','A','A_'])[-1]}")[1]
    expect("E7", "after last -> empty, has_more false", p4 == {"exposures": [], "has_more": False}, p4)
    p5 = exposures(q="?limit=16")[1]
    expect("E5", "exactly limit items: has_more false", len(p5["exposures"]) == 16 and p5["has_more"] is False, p5)
    for q in ("?limit=0", "?limit=501", "?limit=abc", "?limit=", "?after=d1", "?after=d1/A/x", "?after=/A", "?after=d1/", "?after=d%201/A"):
        check("E6/E7", f"exposures{q}", exposures(q=q), 422, "validation_failed")
    check("E8", "deployment_id unknown", exposures(q="?deployment_id=zz"), 404, "not_found")
    js = check("E8", "deployment_id filter", exposures(q="?deployment_id=d2"), 200)
    expect("E8", "only d2", js and {e["deployment_id"] for e in js["exposures"]} == {"d2"}, js)
    js = check("A3", "team t2 sees only own", exposures(T2), 200)
    expect("A3", "t2 -> d2 only", js and {e["deployment_id"] for e in js["exposures"]} == {"d2"}, js)
    check("E8", "team other dep filter 404", exposures(T1, "?deployment_id=d2"), 404, "not_found")
    check("A2", "team GET advisory 403", get("/advisories/A", T1), 403, "forbidden")


# ---------------- §10 plans ----------------
@probe
def plans():
    reset()
    for v in ("1.0.0", "1.1.0", "1.2.0"):
        rel("libz", v)
    for v in ("2.0.0", "2.1.0"):
        rel("libq", v)
    adv("A1", "libz", [{"introduced": "1.0.0", "fixed": "1.1.0"}], sev=50)
    adv("A2", "libq", [{"introduced": None, "fixed": "2.1.0"}], sev=60)
    adv("A3", "libz", [{"introduced": "1.0.0", "fixed": "1.2.0"}], sev=10)
    scan("d1", 0, libz="1.0.0", libq="2.0.0")
    scan("d2", 0, libz="1.0.0")
    check("PL1", "slots 1001", post("/plans", {"day": 0, "slots": 1001}, OPS), 422, "validation_failed")
    check("PL1", "slots -1", post("/plans", {"day": 0, "slots": -1}, OPS), 422, "validation_failed")
    check("PL1", "slots missing", post("/plans", {"day": 0}, OPS), 422, "validation_failed")
    js = check("PL1", "plan day 0 slots 10", post("/plans", {"day": 0, "slots": 10}, OPS), 201)
    ups = {(u["deployment_id"], u["package"]): u["version"] for u in (js or {}).get("plan", {}).get("upgrades", [])}
    expect("R3", "one per (dep,pkg)", len(ups) == len((js or {}).get("plan", {}).get("upgrades", [])), js)
    expect("R4", "d1 libz, d1 libq, d2 libz all planned", set(ups) == {("d1", "libz"), ("d1", "libq"), ("d2", "libz")}, js)
    expect("R3", "libz target closes both A1 and A3? any newer released ok; libq -> 2.1.0", ups.get(("d1", "libq")) == "2.1.0", ups)
    expect("PL3", "plan changed nothing", get("/deployments/d1", OPS)[1]["deployment"]["packages"] == [{"package": "libq", "version": "2.0.0"}, {"package": "libz", "version": "1.0.0"}])
    check("PL2", "second plan same day", post("/plans", {"day": 0, "slots": 1}, OPS), 409, "already_planned")
    js = check("PL1", "slots 0", post("/plans", {"day": 1, "slots": 0}, OPS), 201)
    expect("PL1", "slots 0 -> []", js and js["plan"] == {"day": 1, "slots": 0, "upgrades": []}, js)
    js = check("R3", "day 2: only d3/d10 windowed (run nothing) -> []", post("/plans", {"day": 2, "slots": 5}, OPS), 201)
    expect("R3", "no upgrades outside windows", js and js["plan"]["upgrades"] == [], js)
    js = check("D4", "day 3: d2 windowed (0,3)", post("/plans", {"day": 3, "slots": 5}, OPS), 201)
    expect("D4", "d2 libz upgraded on day 3", js and [(u["deployment_id"], u["package"]) for u in js["plan"]["upgrades"]] == [("d2", "libz")], js)
    js = check("D4", "day 7: window 0", post("/plans", {"day": 7, "slots": 5}, OPS), 201)
    expect("D4", "day 7 includes d1 and d2", js and {u["deployment_id"] for u in js["plan"]["upgrades"]} == {"d1", "d2"}, js)


@probe
def rule4_tricky():
    """Rule 4 where the oldest closer of a higher-weight advisory does not close a lower one
    on the same package: one upgrade per (dep,pkg) is allowed, but the plan must pick a
    version... rule 4 is about further upgrades only, so check the multi-package case and
    no-closer case."""
    reset()
    for v in ("1.0.0", "1.1.0", "1.5.0"):
        rel("libz", v)
    # A1 (sev 90) closed by 1.1.0+, A2 (sev 10) on another dep only closed by 1.5.0
    adv("A1", "libz", [{"introduced": "1.0.0", "fixed": "1.1.0"}], sev=90)
    adv("A2", "libz", [{"introduced": "1.0.0", "fixed": "1.5.0"}], sev=10)
    adv("A3", "libz", [{"introduced": "1.0.0", "fixed": None}], sev=100)  # no closer
    scan("d3", 0, libz="1.0.0")
    scan("d10", 0, libz="1.0.0")
    js = check("R4", "plan slots 5", post("/plans", {"day": 0, "slots": 5}, OPS), 201)
    ups = (js or {}).get("plan", {}).get("upgrades", [])
    expect("R4", "both d3 and d10 get libz upgrades", {u["deployment_id"] for u in ups} == {"d3", "d10"}, ups)
    expect("R3", "no upgrade beyond", len(ups) == 2, ups)


# ---------------- §12 idempotency ----------------
@probe
def idempotency():
    reset()
    check("I1", "missing key", req("POST", "/releases", {"package": "a", "version": "1.0.0", "day": 0}, FEED), 422, "validation_failed")
    check("I1", "empty key", req("POST", "/releases", {"package": "a", "version": "1.0.0", "day": 0}, FEED, key=""), 422, "validation_failed")
    check("I1", "201-char key", post("/releases", {"package": "a", "version": "1.0.0", "day": 0}, FEED, key="k" * 201), 422, "validation_failed")
    check("I1", "200-char key ok", post("/releases", {"package": "a", "version": "1.0.0", "day": 0}, FEED, key="k" * 200), 201)
    b = {"package": "a", "version": "1.1.0", "day": 1}
    first = post("/releases", b, FEED, key="r1")
    again = post("/releases", b, FEED, key="r1")
    expect("I2", "replay identical", first == again and first[0] == 201, (first, again))
    check("P2", "no second release created (dup new key -> already_released)", post("/releases", b, FEED), 409, "already_released")
    # refusal replay: first refused, then state changes so it would succeed
    s1 = scan("d1", 1, a="9.0.0")
    k = "scan-refused"
    body = {"day": 1, "packages": [{"package": "a", "version": "9.0.0"}]}
    r1 = post("/deployments/d1/scans", body, SCAN, key=k)
    rel("a", "9.0.0", 1)
    r2 = post("/deployments/d1/scans", body, SCAN, key=k)
    expect("I3", "refusal replayed (409 unknown_release) after release exists", r1 == r2 and r1[0] == 409, (r1, r2))
    expect("I3", "replay changed nothing", get("/deployments/d1", OPS)[1]["deployment"]["packages"] == [], get("/deployments/d1", OPS))
    # 422 refusal replay? spec: body checked before key -> 422 not stored; skip
    check("I4", "same key different body", post("/releases", {**b, "version": "1.2.0"}, FEED, key="r1"), 409, "idempotency_key_reuse")
    check("I4", "same key different path (feed advisories)", post("/advisories", {"advisory_id": "X", "package": "a", "ranges": [{"introduced": None, "fixed": "1.0.0"}], "severity": 1, "likelihood": 1, "day": 1}, FEED, key="r1"), 409, "idempotency_key_reuse")
    check("I4", "same key, path differs by id (exploited)", post("/advisories/X/exploited", {"day": 1}, FEED, key="r1"), 404)
    # key scoped to caller: ops using key r1 is independent
    check("I5", "other caller same key independent", post("/plans", {"day": 1, "slots": 0}, OPS, key="r1"), 201)
    # rotate feed; keys kept
    post("/tokens", {"role": "feed", "token": "feed-2", "day": 1}, OPS)
    again = post("/releases", b, "feed-2", key="r1")
    expect("I5", "replay via new token returns first response", again == first, (again, first))
    check("I5", "reuse via new token different body -> 409", post("/releases", {**b, "version": "7.0.0"}, "feed-2", key="r1"), 409, "idempotency_key_reuse")
    # replay before stale_time
    rel_day5 = post("/releases", {"package": "a", "version": "5.0.0", "day": 5}, "feed-2", key="d5")
    late = post("/releases", b, "feed-2", key="r1")
    expect("I6", "replay of day-1 request after day 5 returns original", late == first, (late, first))
    ph = post("/plans", {"day": 1, "slots": 0}, OPS, key="r1")
    expect("I6", "plan replay after day moved", ph[0] == 201, ph)
    # team rotation keys? teams make no POSTs. Ops rotation:
    post("/tokens", {"role": "scanner", "token": "scan-2", "day": 5}, OPS, key="tok1")
    post("/tokens", {"team_id": "t1", "token": "t1-2", "day": 5}, OPS, key="tok2")
    r = post("/tokens", {"team_id": "t1", "token": "t1-2", "day": 5}, OPS, key="tok2")
    expect("I2", "token replay returns 200 not token_taken", r[0] == 200, r)
    # stale replay of a stale refusal
    st1 = post("/releases", {"package": "a", "version": "8.0.0", "day": 2}, "feed-2", key="stale1")
    st2 = post("/releases", {"package": "a", "version": "8.0.0", "day": 2}, "feed-2", key="stale1")
    expect("I3", "stale_time refusal replayed identically", st1 == st2 and st1[0] == 409, (st1, st2))


# ---------------- §13 export/import ----------------
@probe
def transfer():
    reset()
    rel("libz", "1.0.0"); rel("libz", "1.2.0", 2)
    adv("A1", day=2)
    first = post("/deployments/d1/scans", {"day": 3, "packages": [{"package": "libz", "version": "1.0.0"}]}, SCAN, key="sk")
    post("/tokens", {"role": "feed", "token": "feed-2", "day": 3}, OPS)
    s, doc = req("GET", "/_test/export")
    expect("X1", "export 200 JSON", s == 200 and doc is not None, s)
    before_ex = exposures()[1]
    before_sum = summary()
    for name, foreign in {"{}": {}, "[]": [], "null": None, "reset body": FLEET}.items():
        check("X2", f"import foreign {name}", req("POST", "/_test/import", foreign, raw=json.dumps(foreign).encode()), 422, "validation_failed")
    if isinstance(doc, dict) and doc:
        k = next(iter(doc))
        tampered = {kk: vv for kk, vv in doc.items() if kk != k}
        check("X2", f"import with key {k!r} removed", req("POST", "/_test/import", tampered), 422, "validation_failed")
        t2 = dict(doc); t2["zz_extra"] = 1
        check("X2", "import with extra top-level field", req("POST", "/_test/import", t2), 422, "validation_failed")
    expect("X2", "unchanged after refused imports", exposures()[1] == before_ex and summary() == before_sum)
    reset()
    check("X1", "import own export", req("POST", "/_test/import", doc), 204)
    expect("X1", "exposures restored", exposures()[1] == before_ex)
    expect("X1", "summary restored", summary() == before_sum, (summary(), before_sum))
    again = post("/deployments/d1/scans", {"day": 3, "packages": [{"package": "libz", "version": "1.0.0"}]}, SCAN, key="sk")
    expect("X1", "idempotent replay restored", again == first, (again, first))
    check("X1", "rotated token restored (old feed 401)", rel("libz", "3.0.0", 3), 401)
    check("X1", "new feed token works", post("/releases", {"package": "libz", "version": "3.0.0", "day": 3}, "feed-2"), 201)
    check("X1", "day restored (stale)", post("/releases", {"package": "libz", "version": "3.1.0", "day": 2}, "feed-2"), 409, "stale_time")


def main():
    for fn in PROBES:
        if ONLY and ONLY not in fn.__name__:
            continue
        print(f"== {fn.__name__}")
        try:
            fn()
        except Exception as e:  # noqa: BLE001
            RESULTS.append((False, "?", f"{fn.__name__} crashed: {e!r}"))
            print("FAIL ? crashed", repr(e))
    bad = [r for r in RESULTS if not r[0]]
    print(f"\n{len(RESULTS) - len(bad)}/{len(RESULTS)} passed")
    for _, row, name in bad:
        print("  FAIL", row, name)


if __name__ == "__main__":
    main()
