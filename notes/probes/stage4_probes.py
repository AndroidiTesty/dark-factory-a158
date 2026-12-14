"""Stage-4 probes (spec: challenges/exposure/spec/stage-4.md). Stdlib only.

Usage: python stage4_probes.py http://127.0.0.1:8403 [filter]
Row ids refer to notes/stage-4-spec-matrix.md.
"""
import sys
import urllib.parse

sys.argv += [] if len(sys.argv) > 1 else ["http://127.0.0.1:8403"]
import probe_stage1 as p  # noqa: E402

p.BASE = sys.argv[1]
ONLY = sys.argv[2] if len(sys.argv) > 2 else ""
check, expect, post, req, get, OPS, FEED, SCAN, T1, T2 = (
    p.check, p.expect, p.post, p.req, p.get, p.OPS, p.FEED, p.SCAN, p.T1, p.T2)


def rel(v, day=0, pkg="libz"):
    return post("/releases", {"package": pkg, "version": v, "day": day}, FEED)


def adv(aid, fixed="1.1.0", sev=50, day=0, introduced=None, pkg="libz"):
    return post("/advisories", {"advisory_id": aid, "package": pkg, "ranges": [{"introduced": introduced, "fixed": fixed}],
                                "severity": sev, "likelihood": 10, "day": day}, FEED)


def scan(dep, day, v=None, pkg="libz"):
    return post(f"/deployments/{dep}/scans", {"day": day, "packages": [] if v is None else [{"package": pkg, "version": v}]}, SCAN)


def amend(aid, day, **f):
    return post(f"/advisories/{aid}/amendments", {"day": day, **f}, FEED)


def withdraw(aid, day):
    return post(f"/advisories/{aid}/withdrawal", {"day": day}, FEED)


def flag(aid, day, **f):
    return post(f"/advisories/{aid}/exploited", {"day": day, **f}, FEED)


def accept(dep, aid, until, day, token=OPS):
    return post("/acceptances", {"deployment_id": dep, "advisory_id": aid, "until": until, "day": day}, token)


def q(path, token=OPS, **params):
    return get(path + ("?" + urllib.parse.urlencode(params) if params else ""), token)


def ex(**params):
    s, js = q("/exposures", limit=500, **params)
    return js.get("exposures", []) if s == 200 else ("ERR", s, js)


def rows(**params):
    got = ex(**params)
    return got if isinstance(got, tuple) else [(e["deployment_id"], e["advisory_id"], e["opened_day"], e["fix_by"]) for e in got]


def base():
    """libz 1.0.0/1.1.0/1.2.0 day 0; release day 0 only."""
    p.reset()
    for v in ("1.0.0", "1.1.0", "1.2.0"):
        rel(v)


PROBES = []


def probe(fn):
    PROBES.append(fn)
    return fn


@probe
def amendments():
    base()
    js = check("W3", "advisory publish", adv("A1"), 201)
    a = (js or {}).get("advisory", {})
    expect("W3", "new record has amended_day/withdrawn_day null", "amended_day" in a and a.get("amended_day") is None and "withdrawn_day" in a and a.get("withdrawn_day") is None, a)
    scan("d3", 0, "1.0.0")
    scan("d1", 0, "1.1.0")
    check("AM1", "amend neither field", amend("A1", 1), 422, "validation_failed")
    check("AM1", "amend extra field", amend("A1", 1, severity=60, likelihood=5), 422, "validation_failed")
    check("AM1", "amend bad severity", amend("A1", 1, severity=101), 422, "validation_failed")
    check("AM1", "amend empty ranges", amend("A1", 1, ranges=[]), 422, "validation_failed")
    check("AM1", "amend bad range order", amend("A1", 1, ranges=[{"introduced": "1.2.0", "fixed": "1.0.0"}]), 422, "validation_failed")
    check("AM1", "amend unknown advisory", amend("ZZ", 1, severity=60), 404, "not_found")
    for who in (OPS, SCAN, T1):
        check("AM1", f"amend by {who} -> 403", post("/advisories/A1/amendments", {"day": 1, "severity": 60}, who), 403, "forbidden")
        check("W1", f"withdraw by {who} -> 403", post("/advisories/A1/withdrawal", {"day": 1}, who), 403, "forbidden")
    check("AM3", "amend missing key", req("POST", "/advisories/A1/amendments", {"day": 1, "severity": 60}, FEED), 422, "validation_failed")
    rel("9.0.0", 2, pkg="other")
    check("AM3", "amend stale", amend("A1", 1, severity=60), 409, "stale_time")
    first = post("/advisories/A1/amendments", {"day": 3, "ranges": [{"introduced": None, "fixed": "1.2.0"}]}, FEED, key="am1")
    expect("AM2", "amend 200", first[0] == 200, first)
    a = first[1].get("advisory", {})
    expect("AM2", "record: new ranges, amended_day 3, severity kept", a.get("ranges") == [{"introduced": None, "fixed": "1.2.0"}] and a.get("amended_day") == 3 and a.get("severity") == 50, a)
    again = post("/advisories/A1/amendments", {"day": 3, "ranges": [{"introduced": None, "fixed": "1.2.0"}]}, FEED, key="am1")
    expect("AM3", "amend replay identical", again == first, again)
    expect("AM2", "d1 (1.1.0) now exposed, opened 3; d3 still opened 0", rows() == [("d1", "A1", 3, 93), ("d3", "A1", 0, 90)], rows())
    expect("AM2", "as_of 2 shows only d3", rows(as_of=2) == [("d3", "A1", 0, 90)], rows(as_of=2))
    # severity amendment moves fix_by of open exposures
    check("FB1", "amend severity 95 on day 5", amend("A1", 5, severity=95), 200)
    expect("FB1", "fix_by now opened+7", rows() == [("d1", "A1", 3, 10), ("d3", "A1", 0, 7)], rows())
    expect("FB1", "as_of 4 keeps severity 50 fix_by", rows(as_of=4) == [("d1", "A1", 3, 93), ("d3", "A1", 0, 90)], rows(as_of=4))
    s = q("/summary")[1]
    expect("FB1", "summary day 5: neither overdue (5 <= 7)", s.get("overdue") == 0, s)
    rel("9.0.1", 8, pkg="other")
    s = q("/summary")[1]
    expect("FB1", "day 8: d3 overdue (8 > 7), d1 not (fix_by 10)", s.get("overdue") == 1 and s.get("risk") == 3 * 95 * 1 + 1 * 95 * 5, s)
    js = check("AM2", "GET advisory", q("/advisories/A1"), 200)
    expect("AM2", "GET shows current severity 95, amended_day 5", js and js["advisory"]["severity"] == 95 and js["advisory"]["amended_day"] == 5, js)
    # amend ranges so d3 no longer covered -> closes
    amend("A1", 9, ranges=[{"introduced": "1.1.0", "fixed": "1.2.0"}])
    expect("AM2", "range amended away from 1.0.0: d3 closed, d1 stays (opened 3)", rows() == [("d1", "A1", 3, 10)], rows())


@probe
def withdrawals():
    base()
    adv("A1"); scan("d3", 0, "1.0.0")
    flag("A1", 1)
    js = check("W1", "withdraw", withdraw("A1", 2), 200)
    expect("W1", "withdrawn_day 2", (js or {}).get("advisory", {}).get("withdrawn_day") == 2, js)
    expect("W1", "no open exposures", rows() == [], rows())
    expect("W1", "as_of 1 still shows exposure", len(rows(as_of=1)) == 1, rows(as_of=1))
    check("W2", "flag withdrawn+already flagged -> withdrawn (DECISIONS 15)", flag("A1", 2), 409, "withdrawn")
    check("W2", "amend withdrawn", amend("A1", 2, severity=10), 409, "withdrawn")
    check("W2", "withdraw again", withdraw("A1", 2), 409, "withdrawn")
    check("W1", "withdraw extra field", post("/advisories/A1/withdrawal", {"day": 2, "x": 1}, FEED), 422, "validation_failed")
    check("W1", "withdraw unknown", withdraw("ZZ", 2), 404, "not_found")
    check("W1", "scan after withdrawal: no exposure", scan("d1", 3, "1.0.0"), 200)
    expect("W1", "still none", rows() == [], rows())


@probe
def since():
    base()
    adv("A1", day=3); scan("d3", 3, "1.0.0")
    rel("9.0.0", 10, pkg="other")
    for bad in (-1, 11, 1.5, "4", True, None):
        check("X1", f"since {bad!r}", flag("A1", 10, since=bad), 422, "validation_failed")
    check("X1", "since 2 < published 3 -> before_publication", flag("A1", 10, since=2), 409, "before_publication")
    check("X1", "stale flag with bad since -> 422 first", flag("A1", 9, since=20), 422, "validation_failed")
    check("X1", "stale flag valid since -> stale_time", flag("A1", 9, since=5), 409, "stale_time")
    js = check("X1", "since 6", flag("A1", 10, since=6), 200)
    expect("X1", "exploited_day 6", (js or {}).get("advisory", {}).get("exploited_day") == 6, js)
    check("X1", "flag again -> already_exploited", flag("A1", 10), 409, "already_exploited")
    e = ex(as_of=7)
    expect("X2", "as_of 7 (known now): exploited true", e and e[0]["exploited"] is True, e)
    e = ex(as_of=5)
    expect("X2", "as_of 5: exploited false", e and e[0]["exploited"] is False, e)
    e = ex(as_of=7, known=9)
    expect("X2", "as_of 7 known 9 (before the flag): exploited false", e and not isinstance(e, tuple) and e[0]["exploited"] is False, e)
    s = q("/summary", as_of=7)[1]
    expect("X2", "summary as_of 7 risk = 1*50*10", s.get("risk") == 500 and s.get("exploited_open") == 1, s)
    s = q("/summary", as_of=7, known=9)[1]
    expect("X2", "summary as_of 7 known 9 risk = 50", s.get("risk") == 50, s)
    # order DECISIONS 18: withdrawn before already_exploited before before_publication
    base(); adv("A2", day=4); flag("A2", 4)
    check("X1", "already flagged + since before publication -> already_exploited", flag("A2", 4, since=1), 409, "already_exploited")


@probe
def late_scans():
    base()
    adv("A1")   # covers < 1.1.0
    scan("d3", 0, "1.1.0")
    rel("9.0.0", 20, pkg="other")
    check("LS1", "scan day 5 (20-15) -> stale_time", scan("d1", 5, "1.0.0"), 409, "stale_time")
    js = check("LS1", "scan day 6 (20-14) accepted", scan("d1", 6, "1.0.0"), 200)
    expect("LS4", "last_scan_day 6", (js or {}).get("deployment", {}).get("last_scan_day") == 6, js)
    expect("LS2", "highest day still 20", q("/summary")[1].get("day") == 20)
    check("LS2", "release day 19 still stale", rel("9.0.1", 19, pkg="other"), 409, "stale_time")
    expect("LS5", "d1 opened 6, fix_by 96", rows(deployment_id="d1") == [("d1", "A1", 6, 96)], rows(deployment_id="d1"))
    # later scan exists: late scan only affects until then
    scan("d2", 15, "1.1.0")                   # d2 safe from 15
    scan("d2", 10, "1.0.0")                   # late: vulnerable 10..15
    expect("LS3", "d2 currently not exposed", rows(deployment_id="d2") == [], rows(deployment_id="d2"))
    js = q("/deployments/d2")[1]["deployment"]
    expect("LS3", "d2 still runs 1.1.0, last_scan_day 15", js["packages"][0]["version"] == "1.1.0" and js["last_scan_day"] == 15, js)
    expect("LS7", "as_of 12: d2 exposed opened 10", ("d2", "A1", 10, 100) in rows(as_of=12), rows(as_of=12))
    expect("LS7", "as_of 15: d2 closed", all(r[0] != "d2" for r in rows(as_of=15)), rows(as_of=15))
    expect("LS7", "as_of 12 known 15 (before the late scan arrived on day 20): d2 not exposed", all(r[0] != "d2" for r in rows(as_of=12, known=15)), rows(as_of=12, known=15))
    js = q("/deployments/d2", as_of=12)[1]["deployment"]
    expect("LS7", "deployment as_of 12 runs 1.0.0, last_scan_day 10", js["packages"][0]["version"] == "1.0.0" and js["last_scan_day"] == 10, js)
    # opened_day moves earlier
    scan("d10", 18, "1.0.0")
    expect("LS5", "d10 opened 18", rows(deployment_id="d10") == [("d10", "A1", 18, 108)], rows(deployment_id="d10"))
    scan("d10", 8, "1.0.0")
    expect("LS5", "late scan of same version at 8: opened_day 8, fix_by 98", rows(deployment_id="d10") == [("d10", "A1", 8, 98)], rows(deployment_id="d10"))
    # split: late safe scan between two vulnerable scans
    scan("d3", 12, "1.0.0"); scan("d3", 17, "1.0.0")
    expect("LS6", "d3 opened 12", rows(deployment_id="d3") == [("d3", "A1", 12, 102)], rows(deployment_id="d3"))
    scan("d3", 14, "1.1.0")
    expect("LS6", "safe late scan at 14: current exposure opened 17", rows(deployment_id="d3") == [("d3", "A1", 17, 107)], rows(deployment_id="d3"))
    expect("LS7", "as_of 13: opened 12", rows(as_of=13, deployment_id="d3") == [("d3", "A1", 12, 102)], rows(as_of=13, deployment_id="d3"))
    expect("LS7", "as_of 15: closed", rows(as_of=15, deployment_id="d3") == [], rows(as_of=15, deployment_id="d3"))
    # two scans same day: later accepted wins
    scan("d1", 19, "1.1.0"); scan("d1", 19, "1.0.0")
    expect("LS3", "same-day scans: accepted order, d1 exposed", any(r[0] == "d1" for r in rows()), rows())
    check("LS1", "other requests keep §3: advisory day 19 stale", adv("AX", day=19), 409, "stale_time")


@probe
def known():
    base()
    adv("A1"); scan("d3", 0, "1.0.0")
    rel("9.0.0", 5, pkg="other")
    for params, name in (({"known": 3}, "known without as_of"), ({"as_of": 3, "known": 2}, "known < as_of"),
                         ({"as_of": 3, "known": 6}, "known > highest"), ({"as_of": 3, "known": "x"}, "known not int"),
                         ({"as_of": 3, "known": ""}, "known empty"), ({"as_of": 3, "known": -1}, "known -1")):
        check("K1", f"exposures {name}", q("/exposures", **params), 422, "validation_failed")
        check("K1", f"summary {name}", q("/summary", **params), 422, "validation_failed")
    check("K1", "as_of=known=highest ok", q("/summary", as_of=5, known=5), 200)
    check("K1", "deployment with known? (spec: only exposures/summary)", q("/deployments/d3", as_of=3), 200)
    check("K1", "as_of bad + known bad -> 422", q("/summary", as_of="x", known="y"), 422, "validation_failed")
    check("K1", "limit bad + known -> 422", q("/exposures", limit=0, as_of=1, known=2), 422, "validation_failed")


@probe
def acceptances():
    base()
    adv("A1", sev=95)   # fix_by 0+7
    scan("d3", 0, "1.0.0"); scan("d2", 0, "1.0.0")
    rel("9.0.0", 10, pkg="other")
    s = q("/summary")[1]
    expect("AC4", "day 10: both overdue", s.get("overdue") == 2, s)
    js = check("AC1", "team t1 accepts own d3", accept("d3", "A1", 20, 10, T1), 201)
    expect("AC1", "echo from=day", js == {"acceptance": {"deployment_id": "d3", "advisory_id": "A1", "from": 10, "until": 20}}, js)
    check("AC1", "t1 on t2's d2 -> 404", accept("d2", "A1", 20, 10, T1), 404, "not_found")
    check("AC1", "unknown deployment -> 404", accept("zz", "A1", 20, 10), 404, "not_found")
    check("AC1", "feed -> 403", accept("d3", "A1", 20, 10, FEED), 403, "forbidden")
    check("AC1", "until < day -> 422", accept("d2", "A1", 9, 10), 422, "validation_failed")
    check("AC1", "extra field -> 422", post("/acceptances", {"deployment_id": "d2", "advisory_id": "A1", "until": 20, "day": 10, "from": 10}, OPS), 422, "validation_failed")
    check("AC2", "d1 not exposed -> not_exposed", accept("d1", "A1", 20, 10), 409, "not_exposed")
    check("AC2", "unknown advisory -> not_exposed", accept("d3", "NOPE", 20, 10), 409, "not_exposed")
    check("AC2", "bad advisory id -> 422", accept("d3", "a/b", 20, 10), 422, "validation_failed")
    a = post("/acceptances", {"deployment_id": "d2", "advisory_id": "A1", "until": 12, "day": 10}, OPS, key="ack")
    b = post("/acceptances", {"deployment_id": "d2", "advisory_id": "A1", "until": 12, "day": 10}, OPS, key="ack")
    expect("AC3", "acceptance replay identical", a == b and a[0] == 201, (a, b))
    check("AC3", "acceptance stale", accept("d2", "A1", 20, 9), 409, "stale_time")
    e = {r["deployment_id"]: r for r in ex()}
    expect("AC4", "accepted_until 20 / 12, not overdue", e["d3"].get("accepted_until") == 20 and e["d2"].get("accepted_until") == 12 and not e["d3"]["overdue"] and not e["d2"]["overdue"], e)
    s = q("/summary")[1]
    expect("AC4", "summary: overdue 0, risk 0", s.get("overdue") == 0 and s.get("risk") == 0, s)
    e9 = {r["deployment_id"]: r for r in ex(as_of=9)}
    expect("AC4", "as_of 9: accepted_until null, overdue", e9["d3"].get("accepted_until", "missing") is None and e9["d3"]["overdue"] is True, e9)
    accept("d3", "A1", 15, 11)
    e = {r["deployment_id"]: r for r in ex()}
    expect("AC4", "two acceptances: highest until (20)", e["d3"].get("accepted_until") == 20, e)
    rel("9.0.1", 13, pkg="other")
    e = {r["deployment_id"]: r for r in ex()}
    expect("AC4", "day 13: d2 acceptance ended -> null, overdue; d3 still 20", e["d2"].get("accepted_until", "missing") is None and e["d2"]["overdue"] and e["d3"]["accepted_until"] == 20, e)
    s = q("/summary")[1]
    expect("AC4", "risk = d2 only: 5*95*5", s.get("risk") == 5 * 95 * 5, s)
    js = check("AC5", "plan day 14 (d2, d3 windowed; d3 accepted)", post("/plans", {"day": 14, "slots": 3}, OPS), 201)
    ds = [u["deployment_id"] for u in (js or {}).get("plan", {}).get("upgrades", [])]
    expect("AC5", "rule 4: d2 (not accepted) must be upgraded; d3 optional", "d2" in ds and set(ds) <= {"d2", "d3"}, js)
    check("AC1", "ops acceptance with until == day", accept("d3", "A1", 14, 14), 201)


def main():
    for fn in PROBES:
        if ONLY and ONLY not in fn.__name__:
            continue
        print(f"== {fn.__name__}")
        try:
            fn()
        except Exception as e:  # noqa: BLE001
            p.RESULTS.append((False, "?", f"{fn.__name__} crashed: {e!r}"))
            print("FAIL ? crashed", repr(e))
    bad = [r for r in p.RESULTS if not r[0]]
    print(f"\n{len(p.RESULTS) - len(bad)}/{len(p.RESULTS)} passed")
    for _, row, name in bad:
        print("  FAIL", row, name)


if __name__ == "__main__":
    main()
