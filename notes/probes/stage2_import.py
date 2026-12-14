"""Stage-1 export -> stage-2 import (stage-2 spec "Upgrades"; DECISIONS 10).

Usage: python stage2_import.py <stage-1 url> <stage-2 url>
"""
import json
import sys
import urllib.error
import urllib.request

S1, S2 = sys.argv[1], sys.argv[2]
FEED, SCAN, OPS, T1, T2 = "feed-tok", "scan-tok", "ops-tok", "t1-tok", "t2-tok"
FLEET = {
    "teams": [{"team_id": "t1", "token": T1}, {"team_id": "t2", "token": T2}],
    "deployments": [
        {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0]},
        {"deployment_id": "d2", "team_id": "t2", "criticality": 5, "windows": [0, 3]},
        {"deployment_id": "d3", "team_id": "t1", "criticality": 1, "windows": [0, 1, 2, 3, 4, 5, 6]},
    ],
    "feed_token": FEED, "scanner_token": SCAN, "ops_token": OPS,
}
RESULTS = []


def raw(base, method, path, body=None, token=None, key=None, timeout=10):
    h = {"Content-Type": "application/json"}
    if token:
        h["Authorization"] = f"Bearer {token}"
    if key:
        h["Idempotency-Key"] = key
    data = None if body is None else json.dumps(body).encode()
    r = urllib.request.Request(base + path, data=data, method=method, headers=h)
    try:
        with urllib.request.urlopen(r, timeout=timeout) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()


def j(b):
    return json.loads(b) if b else None


def expect(row, name, cond, detail=""):
    RESULTS.append(bool(cond))
    print("PASS" if cond else "FAIL", row, name, "" if cond else f"-> {detail}")


def main():
    s, _ = raw(S1, "POST", "/_test/reset", FLEET)
    assert s == 204, s
    log = []   # (caller, path, body, key, status, bytes)

    def send(caller_token, caller, path, body, key):
        st, b = raw(S1, "POST", path, body, caller_token, key)
        log.append((caller, path, body, key, st, b))
        return st, b

    send(FEED, "feed", "/releases", {"package": "libz", "version": "1.0.0", "day": 0}, "r1")
    send(FEED, "feed", "/releases", {"package": "libz", "version": "1.2.0", "day": 1}, "r2")
    send(FEED, "feed", "/releases", {"package": "libz", "version": "1.0.0", "day": 1}, "r3-refused")
    send(FEED, "feed", "/advisories", {"advisory_id": "A1", "package": "libz", "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}], "severity": 75, "likelihood": 100, "day": 1}, "a1")
    send(SCAN, "scanner", "/deployments/d1/scans", {"day": 2, "packages": [{"package": "libz", "version": "1.0.0"}]}, "s1")
    send(SCAN, "scanner", "/deployments/d3/scans", {"day": 2, "packages": [{"package": "libz", "version": "1.0.0"}]}, "s3")
    send(SCAN, "scanner", "/deployments/d2/scans", {"day": 2, "packages": [{"package": "libz", "version": "9.9.9"}]}, "s2-refused")
    send(FEED, "feed", "/advisories/A1/exploited", {"day": 3}, "x1")
    send(OPS, "ops", "/deployments/d3/changes", {"day": 3, "criticality": 4}, "c1")
    send(OPS, "ops", "/plans", {"day": 3, "slots": 2}, "p1")
    send(OPS, "ops", "/tokens", {"role": "feed", "token": "feed-2", "day": 4}, "t1")
    send(OPS, "ops", "/releases", {"package": "libz", "version": "1.3.0", "day": 4}, "forbidden")
    send(FEED, "feed", "/releases", {"package": "libz", "version": "1.3.0", "day": 2}, "stale")   # old token now 401
    send("feed-2", "feed", "/releases", {"package": "libz", "version": "1.1.0", "day": 4}, "r4")
    send("feed-2", "feed", "/releases", {"package": "libz", "version": "1.1.5", "day": 3}, "r5-stale")
    current = {"feed": "feed-2", "scanner": SCAN, "ops": OPS}

    st, doc = raw(S1, "GET", "/_test/export")
    expect("U1", "stage-1 export 200", st == 200, st)
    before = {p: raw(S1, "GET", p, token=OPS)[1] for p in ("/summary", "/exposures", "/deployments/d1", "/deployments/d3", "/advisories/A1")}
    st, b = raw(S2, "POST", "/_test/import", j(doc))
    expect("U1", "stage-2 imports stage-1 export -> 204", st == 204, (st, b[:300]))

    # replays byte-identical
    for caller, path, body, key, st1, b1 in log:
        if st1 == 401:
            continue      # unauthenticated requests are not a caller's
        st2, b2 = raw(S2, "POST", path, body, current[caller], key)
        expect("U3", f"replay {caller} {path} key={key}: same status+bytes", (st2, b2) == (st1, b1), f"s1 {st1} {b1[:200]!r} / s2 {st2} {b2[:200]!r}")

    # state continues
    expect("U2", "old feed token unknown", raw(S2, "POST", "/releases", {"package": "libz", "version": "2.0.0", "day": 4}, FEED, "z1")[0] == 401)
    st, b = raw(S2, "POST", "/releases", {"package": "libz", "version": "2.0.0", "day": 3}, "feed-2", "z2")
    expect("U2", "highest day kept (day 3 stale)", st == 409 and j(b)["error"]["code"] == "stale_time", (st, b))
    st, b = raw(S2, "POST", "/releases", {"package": "libz", "version": "1.0.0", "day": 4}, "feed-2", "z3")
    expect("U2", "plain libz 1.0.0 already released after import", st == 409 and j(b)["error"]["code"] == "already_released", (st, b))
    st, b = raw(S2, "POST", "/releases", {"ecosystem": "plain", "package": "libz", "version": "1.0.0", "day": 4}, "feed-2", "z4")
    expect("U1", "explicit plain = imported package", st == 409, (st, b))
    st, b = raw(S2, "POST", "/releases", {"ecosystem": "wren", "package": "libz", "version": "1.0.0", "day": 4}, "feed-2", "z5")
    expect("U1", "wren libz is a different package", st == 201, (st, b))
    st, b = raw(S2, "GET", "/deployments/d1", token=OPS)
    d = j(b)["deployment"] if st == 200 else {}
    expect("U1", "deployment packages now plain", d.get("packages") == [{"ecosystem": "plain", "package": "libz", "version": "1.0.0"}], d)
    want1 = j(before["/deployments/d1"])["deployment"]
    expect("U2", "deployment fields kept", all(d.get(k) == v for k, v in want1.items() if k != "packages"), (d, want1))
    ex1 = j(before["/exposures"])["exposures"]
    st, b = raw(S2, "GET", "/exposures", token=OPS)
    ex2 = j(b)["exposures"] if st == 200 else []
    expect("U2", "exposures kept, now with ecosystem plain", [{**e, "ecosystem": "plain"} for e in ex1] == [{k: e.get(k) for k in list(ex1[0]) + ["ecosystem"]} for e in ex2] if ex1 else ex2 == [], (ex1, ex2))
    expect("U2", "summary kept", raw(S2, "GET", "/summary", token=OPS)[1] == before["/summary"] or j(raw(S2, "GET", "/summary", token=OPS)[1]) == j(before["/summary"]), (raw(S2, "GET", "/summary", token=OPS)[1], before["/summary"]))
    a2 = j(raw(S2, "GET", "/advisories/A1", token=OPS)[1])["advisory"]
    a1 = j(before["/advisories/A1"])["advisory"]
    expect("U1", "advisory kept with ecosystem plain", {**a1, "ecosystem": "plain"} == {k: a2.get(k) for k in list(a1) + ["ecosystem"]}, (a1, a2))
    st, b = raw(S2, "POST", "/plans", {"day": 3, "slots": 1}, OPS, "p-again")
    expect("U2", "plan for day 3 exists -> stale or already_planned (day 4 accepted)", st == 409, (st, b))
    st, b = raw(S2, "POST", "/plans", {"day": 7, "slots": 3}, OPS, "p7")
    pl = j(b).get("plan", {}) if st == 201 else {}
    expect("U2", "new plan works, upgrades carry ecosystem plain", st == 201 and all(u.get("ecosystem") == "plain" for u in pl.get("upgrades", [])) and pl.get("upgrades"), (st, b[:300]))
    # own export round trip + foreign
    st, doc2 = raw(S2, "GET", "/_test/export")
    snap = raw(S2, "GET", "/exposures", token=OPS)[1]
    for name, foreign in {"{}": {}, "reset body": FLEET, "stage-2 export minus a key": {k: v for k, v in list(j(doc2).items())[1:]} if isinstance(j(doc2), dict) else []}.items():
        st, b = raw(S2, "POST", "/_test/import", foreign)
        expect("U4", f"foreign import {name} -> 422", st == 422, (st, b[:200]))
    expect("U4", "unchanged after refused imports", raw(S2, "GET", "/exposures", token=OPS)[1] == snap)
    raw(S2, "POST", "/_test/reset", FLEET)
    st, _ = raw(S2, "POST", "/_test/import", j(doc2))
    expect("U4", "own stage-2 export imports", st == 204, st)
    expect("U4", "exposures restored", raw(S2, "GET", "/exposures", token=OPS)[1] == snap)
    st, b = raw(S2, "POST", "/plans", {"day": 7, "slots": 3}, OPS, "p7")
    expect("U4", "replay after stage-2 round trip", st == 201, st)
    print(f"\n{sum(RESULTS)}/{len(RESULTS)} passed")


if __name__ == "__main__":
    main()
