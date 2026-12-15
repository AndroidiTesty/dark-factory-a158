#!/usr/bin/env python3
"""Stage-4 spec-conformance probes (Exposure track).

Written from the stage-4 spec text only. Reuses the helpers of the stage-1..3 probes, which
are re-run against stage 4 with --stage4.

Usage:
  python probes.py http://127.0.0.1:8403 [--stage3-url http://127.0.0.1:8303] [-k text] [-q]
  python probes.py URL --restart-phase before|after --state f.json

--stage3-url points at a stage-3 service started from stage-3/; it is reset and used to build
a stage-3 export for the import probe. Exit code 0 only when every check passed.
"""
import argparse
import importlib.util
import itertools
import json
import os
import random
import sys

_here = os.path.dirname(os.path.abspath(__file__))
_spec = importlib.util.spec_from_file_location("s3probes", os.path.join(_here, "..", "stage-3", "probes.py"))
s3 = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(s3)
s2, s1 = s3.s2, s3.s1

req, get, post, new_key, Check, RESULTS = s1.req, s1.get, s1.post, s1.new_key, s1.Check, s1.RESULTS
FEED, SCAN, OPS, T1, T2 = s1.FEED, s1.SCAN, s1.OPS, s1.T1, s1.T2
fixture, reset, rng = s1.fixture, s1.reset, s1.rng
adv, scan, plan, exposures, all_days_fixture = s2.adv, s2.scan, s2.plan, s2.exposures, s2.all_days_fixture
rel = s3.rel

PROBES = []


def probe(clause, name):
    def deco(fn):
        PROBES.append((clause, name, fn))
        return fn
    return deco


def amend(aid, day, ranges=None, severity=None, key="auto"):
    b = {"day": day}
    if ranges is not None:
        b["ranges"] = ranges
    if severity is not None:
        b["severity"] = severity
    return post(FEED, "/advisories/%s/amendments" % aid, b, key=key)


def withdraw(aid, day):
    return post(FEED, "/advisories/%s/withdrawal" % aid, {"day": day})


def tick(day):
    """Raise the highest accepted day with a harmless release."""
    r = post(FEED, "/releases", {"package": "tick", "version": "%d.0.0" % day, "day": day})
    if r.status != 201:
        raise AssertionError("tick %d: %r" % (day, r))


def ex_map(q=""):
    return {(e["deployment_id"], e["advisory_id"]): e for e in exposures(query=q)}


def summ(q=""):
    r = get(OPS, "/summary" + q)
    return r.json if r.status == 200 else r


def accept(tok, dep, aid, until, day, key="auto"):
    return post(tok, "/acceptances", {"deployment_id": dep, "advisory_id": aid, "until": until, "day": day}, key=key)


def base():
    """libz 1.0.0 (vulnerable), 1.1.0, 1.2.0; A covers libz < 1.1.0, severity 50, day 0."""
    reset()
    for v in ("1.0.0", "1.1.0", "1.2.0"):
        rel(None, "libz", v)
    return adv("A", None, "libz", [rng(None, "1.1.0")], severity=50)


# ================================================================ amendments and withdrawals

@probe("S4 Amendments", "validation, record, refusals")
def p_amend_validation(c):
    r = base()
    a = r.json["advisory"]
    c.ok(a.get("amended_day", "missing") is None and a.get("withdrawn_day", "missing") is None,
         "published record carries amended_day and withdrawn_day null", observed=a)
    g = get(OPS, "/advisories/A")
    c.ok(g.status == 200 and g.json["advisory"].get("amended_day", "x") is None, "GET shows them too", observed=g)
    r = amend("A", 2, severity=85)
    c.ok(r.status == 200 and r.json["advisory"]["severity"] == 85 and r.json["advisory"]["amended_day"] == 2
         and r.json["advisory"]["ranges"] == [rng(None, "1.1.0")] and r.json["advisory"]["published_day"] == 0,
         "severity-only amendment: 200, current values, amended_day", observed=r)
    r = amend("A", 3, ranges=[rng("0.5.0", "1.1.0")])
    c.ok(r.status == 200 and r.json["advisory"]["ranges"] == [rng("0.5.0", "1.1.0")]
         and r.json["advisory"]["severity"] == 85 and r.json["advisory"]["amended_day"] == 3,
         "ranges-only amendment keeps severity", observed=r)
    c.ok(get(OPS, "/advisories/A").json == r.json, "GET shows the amended record")
    for what, b in [("day only", {"day": 3}), ("severity 101", {"day": 3, "severity": 101}),
                    ("severity -1", {"day": 3, "severity": -1}), ("ranges []", {"day": 3, "ranges": []}),
                    ("11 ranges", {"day": 3, "ranges": [rng(None, None)] * 11}),
                    ("bad version", {"day": 3, "ranges": [rng("1.0", None)]}),
                    ("introduced not older", {"day": 3, "ranges": [rng("2.0.0", "1.0.0")]}),
                    ("extra field", {"day": 3, "severity": 5, "package": "libz"}),
                    ("likelihood (not amendable)", {"day": 3, "likelihood": 5}),
                    ("severity as string", {"day": 3, "severity": "5"}), ("missing day", {"severity": 5})]:
        c.status(post(FEED, "/advisories/A/amendments", b), 422, "validation_failed", "amendment " + what)
    c.status(post(FEED, "/advisories/A/amendments", {"day": 3, "severity": 5}, key=None), 422, "validation_failed",
             "amendment without Idempotency-Key")
    c.status(amend("ZZ", 3, severity=5), 404, "not_found", "amend unknown advisory")
    for tok, nm in [(OPS, "ops"), (SCAN, "scanner"), (T1, "team")]:
        c.status(post(tok, "/advisories/A/amendments", {"day": 3, "severity": 5}), 403, "forbidden", nm + " amends")
        c.status(post(tok, "/advisories/A/withdrawal", {"day": 3}), 403, "forbidden", nm + " withdraws")
    tick(4)
    c.status(amend("A", 3, severity=5), 409, "stale_time", "stale amendment")
    k = new_key()
    a1, a2 = amend("A", 4, severity=60, key=k), amend("A", 4, severity=60, key=k)
    c.ok(a1.status == 200 and a1.json == a2.json, "amendment replay", observed=(a1, a2))
    for what, b in [("extra field", {"day": 5, "severity": 1}), ("missing day", {})]:
        c.status(post(FEED, "/advisories/A/withdrawal", b), 422, "validation_failed", "withdrawal " + what)
    c.status(post(FEED, "/advisories/A/withdrawal", {"day": 5}, key=None), 422, "validation_failed",
             "withdrawal without Idempotency-Key")
    c.status(withdraw("ZZ", 5), 404, "not_found", "withdraw unknown advisory")
    k = new_key()
    w1 = post(FEED, "/advisories/A/withdrawal", {"day": 5}, key=k)
    c.ok(w1.status == 200 and w1.json["advisory"]["withdrawn_day"] == 5 and w1.json["advisory"]["amended_day"] == 4,
         "withdrawal 200 with withdrawn_day", observed=w1)
    w2 = post(FEED, "/advisories/A/withdrawal", {"day": 5}, key=k)
    c.ok(w2.status == 200 and w2.json == w1.json, "withdrawal replay is not 409 withdrawn", observed=w2)
    c.status(amend("A", 5, severity=10), 409, "withdrawn", "amend a withdrawn advisory")
    c.status(withdraw("A", 5), 409, "withdrawn", "withdraw again")
    c.status(post(FEED, "/advisories/A/exploited", {"day": 5}), 409, "withdrawn", "flag a withdrawn advisory")
    c.status(post(FEED, "/advisories", {"advisory_id": "A", "package": "libz", "ranges": [rng(None, None)],
                                        "severity": 1, "likelihood": 1, "day": 5}), 409, "already_exists",
             "re-publish a withdrawn id")


@probe("S4 Amendments", "effects over time")
def p_amend_effects(c):
    base()
    scan("d2", [("plain", "libz", "1.0.0")], day=0)     # crit 2, exposed, fix_by 90
    scan("d1", [("plain", "libz", "1.1.0")], day=0)     # crit 3, not exposed
    e = ex_map()
    c.ok(list(e) == [("d2", "A")] and e[("d2", "A")]["fix_by"] == 90, "opened day 0, fix_by 90", observed=e)
    amend("A", 3, severity=95)
    e = ex_map()[("d2", "A")]
    c.ok(e["fix_by"] == 7 and e["opened_day"] == 0, "severity 95 from day 3: fix_by moves to 7", observed=e)
    e2 = ex_map("?as_of=2").get(("d2", "A"))
    c.ok(e2 is not None and e2["fix_by"] == 90, "as_of 2: fix_by from severity 50 on that day", observed=e2)
    c.ok(summ()["risk"] == 2 * 95 and summ("?as_of=2")["risk"] == 2 * 50, "weights use the severity on the day read",
         observed=(summ(), summ("?as_of=2")))
    tick(8)
    c.ok(ex_map()[("d2", "A")]["overdue"] is True and ex_map("?as_of=7")[("d2", "A")]["overdue"] is False,
         "overdue from the moved fix_by", observed=ex_map())
    amend("A", 10, ranges=[rng(None, "1.2.0")])
    e = ex_map()
    c.ok(set(e) == {("d1", "A"), ("d2", "A")} and e[("d1", "A")]["opened_day"] == 10 and e[("d1", "A")]["fix_by"] == 17
         and e[("d2", "A")]["opened_day"] == 0, "widened range opens d1 on the amendment day", observed=e)
    amend("A", 12, ranges=[rng("1.1.0", "1.2.0")])
    e = ex_map()
    c.ok(set(e) == {("d1", "A")}, "narrowed range closes d2", observed=e)
    c.ok(set(ex_map("?as_of=11")) == {("d1", "A"), ("d2", "A")}, "as_of 11 still shows both")
    amend("A", 14, ranges=[rng(None, "1.2.0")])
    e = ex_map()
    c.ok(e.get(("d2", "A"), {}).get("opened_day") == 14 and e[("d2", "A")]["fix_by"] == 21,
         "re-covered: a new exposure from day 14", observed=e)
    withdraw("A", 16)
    c.ok(exposures() == [], "withdrawal closes every exposure", observed=exposures())
    c.ok(set(ex_map("?as_of=15")) == {("d1", "A"), ("d2", "A")}, "as_of 15 before the withdrawal")
    s = summ()
    c.ok(s["open_exposures"] == 0 and s["risk"] == 0, "summary after withdrawal", observed=s)
    # same day, acceptance order: the last request of a day wins
    rel(None, "libq", "1.0.0", day=16)
    rel(None, "libq", "2.0.0", day=16)
    adv("Q", None, "libq", [rng(None, "2.0.0")], day=16)
    scan("d1", [("plain", "libq", "1.0.0")], day=18)
    scan("d1", [("plain", "libq", "2.0.0")], day=18)
    c.ok(("d1", "Q") not in ex_map(), "vulnerable then fixed on one day: not open")
    scan("d2", [("plain", "libq", "2.0.0")], day=18)
    scan("d2", [("plain", "libq", "1.0.0")], day=18)
    e = ex_map().get(("d2", "Q"))
    c.ok(e is not None and e["opened_day"] == 18, "fixed then vulnerable on one day: open from 18", observed=e)
    amend("Q", 18, ranges=[rng(None, "0.1.0")])
    c.ok(("d2", "Q") not in ex_map() and ("d2", "Q") not in ex_map("?as_of=18"),
         "amendment later the same day closes it", observed=ex_map())


@probe("S4 Exploits found late", "since")
def p_since(c):
    reset()
    rel(None, "libz", "1.0.0")
    for aid in ("E1", "E2", "E3", "E4"):
        adv(aid, None, "libz", [rng(None, None)], severity=10, day=5)
    scan("d2", [("plain", "libz", "1.0.0")], day=5)
    tick(30)
    r = post(FEED, "/advisories/E1/exploited", {"day": 30, "since": 24})
    c.ok(r.status == 200 and r.json["advisory"]["exploited_day"] == 24, "since 24 -> exploited_day 24", observed=r)
    for what, b in [("since > day", {"day": 30, "since": 31}), ("since -1", {"day": 30, "since": -1}),
                    ("since as string", {"day": 30, "since": "24"}), ("since 1.5", {"day": 30, "since": 1.5})]:
        c.status(post(FEED, "/advisories/E2/exploited", b), 422, "validation_failed", what)
    c.status(post(FEED, "/advisories/E2/exploited", {"day": 30, "since": 4}), 409, "before_publication",
             "since before published_day 5")
    r = post(FEED, "/advisories/E2/exploited", {"day": 30, "since": 5})
    c.ok(r.status == 200 and r.json["advisory"]["exploited_day"] == 5, "since == published_day", observed=r)
    r = post(FEED, "/advisories/E3/exploited", {"day": 30, "since": 30})
    c.ok(r.status == 200 and r.json["advisory"]["exploited_day"] == 30, "since == day", observed=r)
    r = post(FEED, "/advisories/E4/exploited", {"day": 30})
    c.ok(r.status == 200 and r.json["advisory"]["exploited_day"] == 30, "without since: the day", observed=r)
    c.status(post(FEED, "/advisories/E1/exploited", {"day": 30, "since": 25}), 409, "already_exploited", "second flag")
    e = ex_map("?as_of=24")
    c.ok(e[("d2", "E1")]["exploited"] is True and e[("d2", "E2")]["exploited"] is True
         and e[("d2", "E3")]["exploited"] is False, "as_of 24 now: E1 and E2 exploited", observed=e)
    c.ok(ex_map("?as_of=23")[("d2", "E1")]["exploited"] is False, "as_of 23: E1 not yet")
    c.ok(summ("?as_of=24")["risk"] == 2 * 10 * 10 * 2 + 2 * 10 * 2, "risk as_of 24: two exploited x10",
         observed=summ("?as_of=24"))
    e = ex_map("?as_of=24&known=29")
    c.ok(e[("d2", "E1")]["exploited"] is False, "as_of 24 known 29: the day-30 flag was not known yet", observed=e)


# ================================================================ late scans and known

def late_setup():
    """A covers libz < 1.1.0 (severity 50). Highest day 20.
    d2: safe on 2, safe on 12, then a late scan on day 8 says vulnerable.
    d1: safe on 3, then a late scan on day 10 says vulnerable (no later scan).
    d3: vulnerable on 15, then a late scan on day 7 says vulnerable too."""
    base()
    scan("d2", [("plain", "libz", "1.1.0")], day=2)
    scan("d1", [("plain", "libz", "1.1.0")], day=3)
    scan("d2", [("plain", "libz", "1.1.0")], day=12)
    scan("d3", [("plain", "libz", "1.0.0")], day=15)
    tick(20)
    r = [post(SCAN, "/deployments/d2/scans", {"day": 8, "packages": [{"package": "libz", "version": "1.0.0"}]}),
         post(SCAN, "/deployments/d1/scans", {"day": 10, "packages": [{"package": "libz", "version": "1.0.0"}]}),
         post(SCAN, "/deployments/d3/scans", {"day": 7, "packages": [{"package": "libz", "version": "1.0.0"}]})]
    return r


@probe("S4 Late scans", "late scans rewrite the past")
def p_late(c):
    rs = late_setup()
    c.ok(all(r.status == 200 for r in rs), "late scans 8, 10 and 7 days back accepted", observed=rs)
    c.status(post(SCAN, "/deployments/d2/scans", {"day": 6, "packages": []}), 200, what="exactly 14 back")
    c.status(post(SCAN, "/deployments/d2/scans", {"day": 5, "packages": []}), 409, "stale_time", "15 back")
    c.status(post(FEED, "/releases", {"package": "libz", "version": "9.0.0", "day": 19}), 409, "stale_time",
             "other requests keep §3 (release 1 back)")
    c.status(post(OPS, "/deployments/d1/changes", {"day": 19, "criticality": 1}), 409, "stale_time", "change 1 back")
    c.ok(summ()["day"] == 20, "late scans do not move the highest day", observed=summ())
    d = get(OPS, "/deployments/d2").json["deployment"]
    c.ok(d["last_scan_day"] == 12 and [p["version"] for p in d["packages"]] == ["1.1.0"],
         "d2 now: the day-12 scan still rules; last_scan_day 12", observed=d)
    d = get(OPS, "/deployments/d1").json["deployment"]
    c.ok(d["last_scan_day"] == 10 and [p["version"] for p in d["packages"]] == ["1.0.0"],
         "d1 now: the late day-10 scan is its latest", observed=d)
    e = ex_map()
    c.ok(set(e) == {("d1", "A"), ("d3", "A")}, "open now: d1 and d3, not d2", observed=e)
    c.ok(e[("d1", "A")]["opened_day"] == 10 and e[("d3", "A")]["opened_day"] == 7 and e[("d3", "A")]["fix_by"] == 97,
         "d3's exposure now starts on day 7 (fix_by 97)", observed=e)
    e = ex_map("?as_of=9")
    c.ok(set(e) == {("d2", "A"), ("d3", "A")} and e[("d2", "A")]["opened_day"] == 8, "as_of 9 shows d2 from the late scan",
         observed=e)
    c.ok(("d2", "A") not in ex_map("?as_of=12"), "as_of 12: d2's day-12 scan closes it")
    d = get(OPS, "/deployments/d2?as_of=9").json["deployment"]
    c.ok(d["last_scan_day"] == 8 and [p["version"] for p in d["packages"]] == ["1.0.0"], "deployment as_of 9",
         observed=d)
    d = get(OPS, "/deployments/d2?as_of=7").json["deployment"]
    c.ok(d["last_scan_day"] == 6 and d["packages"] == [], "deployment as_of 7: the day-6 late scan (empty)", observed=d)
    # same day, accepted later wins
    scan("d1", [("plain", "libz", "1.1.0")], day=20)
    c.ok(("d1", "A") not in ex_map(), "scan on day 20 closes d1")
    c.status(post(SCAN, "/deployments/d1/scans", {"day": 20, "packages": [{"package": "libz", "version": "1.0.0"}]}),
             200, what="second scan, same day 20")
    e = ex_map().get(("d1", "A"))
    c.ok(e is not None and e["opened_day"] == 20, "later same-day scan wins: a new exposure from day 20", observed=e)
    k = new_key()
    a = post(SCAN, "/deployments/d3/scans", {"day": 8, "packages": [{"package": "libz", "version": "1.0.0"}]}, key=k)
    tick(30)
    b = post(SCAN, "/deployments/d3/scans", {"day": 8, "packages": [{"package": "libz", "version": "1.0.0"}]}, key=k)
    c.ok(a.status == 200 and b.status == 200 and a.json == b.json, "replay of a late scan after it became stale",
         observed=(a, b))


@probe("S4 Reading what was known", "known")
def p_known(c):
    late_setup()
    e9 = set(ex_map("?as_of=9&known=9"))
    c.ok(e9 == set(), "as_of 9 known 9: no late scan known yet, nothing open", observed=e9)
    e = set(ex_map("?as_of=9&known=19"))
    c.ok(e == set(), "known 19: late scans came after the first day-20 request", observed=e)
    e = set(ex_map("?as_of=9&known=20"))
    c.ok(e == {("d2", "A"), ("d3", "A")}, "known 20 = now", observed=e)
    c.ok(ex_map("?as_of=9&known=20") == ex_map("?as_of=9"), "known highest equals as_of alone")
    e = ex_map("?as_of=15&known=15")
    c.ok(set(e) == {("d3", "A")} and e[("d3", "A")]["opened_day"] == 15, "as_of 15 known 15: d3 from its day-15 scan",
         observed=e)
    s = summ("?as_of=9&known=9")
    c.ok(s.get("day") == 9 and s.get("open_exposures") == 0, "summary as_of 9 known 9", observed=s)
    s = summ("?as_of=9&known=20")
    c.ok(s.get("open_exposures") == 2 and s.get("risk") == 2 * 50 + 5 * 50, "summary as_of 9 known 20", observed=s)
    for q in ["known=9", "as_of=9&known=8", "as_of=9&known=21", "as_of=9&known=x", "as_of=9&known=",
              "as_of=9&known=9.5", "as_of=x&known=9", "as_of=21&known=21"]:
        for p in ["/exposures", "/summary"]:
            c.status(get(OPS, "%s?%s" % (p, q)), 422, "validation_failed", "%s?%s" % (p, q))
    c.ok(exposures(query="?as_of=9&known=20&deployment_id=d3&limit=1")[0]["deployment_id"] == "d3",
         "known with filters and limit")


# ================================================================ acceptances

def accept_setup():
    """A severity 95 (fix_by 7) on d1 (t1, crit 3), d2 (t1, crit 2), d3 (t2, crit 5), all from day 0."""
    reset()
    rel(None, "libz", "1.0.0")
    rel(None, "libz", "1.1.0")
    adv("A", None, "libz", [rng(None, "1.1.0")], severity=95)
    adv("B", None, "libq", [rng(None, None)], severity=95)
    for d in ("d1", "d2", "d3"):
        scan(d, [("plain", "libz", "1.0.0")])


@probe("S4 Accepted risk", "acceptances")
def p_accept(c):
    accept_setup()
    r = accept(OPS, "d2", "A", 10, 1)
    c.ok(r.status == 201 and r.json == {"acceptance": {"deployment_id": "d2", "advisory_id": "A", "from": 1, "until": 10}},
         "ops acceptance 201 shape", observed=r)
    c.status(accept(T1, "d1", "A", 5, 1), 201, what="team accepts own deployment")
    c.status(accept(T1, "d3", "A", 5, 1), 404, "not_found", "team, another team's deployment")
    c.status(accept(OPS, "zz", "A", 5, 1), 404, "not_found", "unknown deployment")
    for tok, nm in [(FEED, "feed"), (SCAN, "scanner")]:
        c.status(accept(tok, "d1", "A", 5, 1), 403, "forbidden", nm)
    c.status(accept(OPS, "d1", "ZZ", 5, 1), 409, "not_exposed", "unknown advisory")
    c.status(accept(OPS, "d1", "B", 5, 1), 409, "not_exposed", "advisory the deployment is not exposed to")
    for what, b in [("until < day", {"deployment_id": "d1", "advisory_id": "A", "until": 0, "day": 1}),
                    ("missing until", {"deployment_id": "d1", "advisory_id": "A", "day": 1}),
                    ("extra field", {"deployment_id": "d1", "advisory_id": "A", "until": 5, "day": 1, "from": 1}),
                    ("until as string", {"deployment_id": "d1", "advisory_id": "A", "until": "5", "day": 1})]:
        c.status(post(OPS, "/acceptances", b), 422, "validation_failed", what)
    c.status(accept(OPS, "d1", "A", 5, 1, key=None), 422, "validation_failed", "no Idempotency-Key")
    k = new_key()
    a, b = accept(OPS, "d3", "A", 3, 1, key=k), accept(OPS, "d3", "A", 3, 1, key=k)
    c.ok(a.status == 201 and a.json == b.json, "replay", observed=(a, b))
    c.status(accept(OPS, "d3", "A", 4, 1, key=k), 409, "idempotency_key_reuse", "same key, other body")
    c.status(accept(OPS, "d2", "A", 20, 2), 201, what="second acceptance of d2 until 20")
    c.status(accept(OPS, "d2", "A", 20, 1), 409, "stale_time", "stale acceptance")
    e = ex_map()
    c.ok(e[("d2", "A")]["accepted_until"] == 20 and e[("d1", "A")]["accepted_until"] == 5
         and e[("d3", "A")]["accepted_until"] == 3, "accepted_until: highest covering until", observed=e)
    tick(4)
    e = ex_map()
    c.ok(e[("d3", "A")]["accepted_until"] is None and e[("d1", "A")]["accepted_until"] == 5, "day 4: d3's ran out",
         observed=e)
    tick(8)
    e = ex_map()
    c.ok(e[("d2", "A")]["overdue"] is False and e[("d2", "A")]["accepted_until"] == 20
         and e[("d1", "A")]["overdue"] is True and e[("d1", "A")]["accepted_until"] is None
         and e[("d3", "A")]["overdue"] is True, "day 8: accepted d2 not overdue; d1, d3 overdue", observed=e)
    s = summ()
    c.ok(s == {"day": 8, "open_exposures": 3, "overdue": 2, "exploited_open": 0, "risk": 3 * 95 * 5 + 5 * 95 * 5},
         "summary: accepted weight 0, not counted overdue", observed=s)
    s = summ("?as_of=4")
    c.ok(s["risk"] == 5 * 95, "as_of 4: d1 and d2 accepted, only d3 weighs", observed=s)
    c.ok(summ("?as_of=2")["risk"] == 0, "as_of 2: all three accepted, risk 0", observed=summ("?as_of=2"))
    e = ex_map("?as_of=2")
    c.ok(e[("d2", "A")]["accepted_until"] == 20 and e[("d3", "A")]["accepted_until"] == 3,
         "accepted_until as of day 2", observed=e)
    e = ex_map("?as_of=0")
    c.ok(e[("d2", "A")]["accepted_until"] is None, "as_of 0: before from", observed=e)
    tick(21)
    c.ok(ex_map()[("d2", "A")]["accepted_until"] is None, "day 21: d2 no longer accepted")
    scan("d1", [("plain", "libz", "1.1.0")], day=21)
    c.status(accept(OPS, "d1", "A", 30, 21), 409, "not_exposed", "closed exposure")


@probe("S4 Accepted risk", "decision 16: accepted still open and exploited")
def p_accept_exploited(c):
    accept_setup()
    accept(OPS, "d2", "A", 10, 1)
    post(FEED, "/advisories/A/exploited", {"day": 2})
    s = summ()
    c.ok(s == {"day": 2, "open_exposures": 3, "overdue": 0, "exploited_open": 3, "risk": (3 + 5) * 95 * 10},
         "accepted d2 counts in open_exposures and exploited_open, weighs 0", observed=s)


@probe("S4 Accepted risk", "plans and accepted exposures")
def p_accept_plans(c):
    reset(fixture(deployments=[{"deployment_id": "e1", "team_id": "t1", "criticality": 5, "windows": [0, 1, 2, 3, 4, 5, 6]},
                               {"deployment_id": "e2", "team_id": "t1", "criticality": 1, "windows": [0, 1, 2, 3, 4, 5, 6]}]))
    rel(None, "libz", "1.0.0")
    rel(None, "libz", "1.1.0")
    adv("A", None, "libz", [rng(None, "1.1.0")], severity=100)
    scan("e1", [("plain", "libz", "1.0.0")])
    scan("e2", [("plain", "libz", "1.0.0")])
    accept(OPS, "e1", "A", 10, 0)
    ups = plan(c, 0, 2, "2 slots, e1 accepted")
    c.ok("e2" in [u["deployment_id"] for u in ups], "rule 4: the unaccepted e2 is planned", observed=ups)


# ================================================================ stage-3 import

@probe("S4 Upgrades", "import of a stage-3 export")
def p_import_s3(c):
    url3 = ARGS.stage3_url
    if not url3:
        c.ok(False, "not run: pass --stage3-url")
        return
    S = lambda f, *a, **kw: s2.s1_call(url3, f, *a, **kw)
    S(reset)
    S(post, FEED, "/releases", {"package": "libz", "version": "1.0.0", "day": 0})
    S(post, FEED, "/releases", {"package": "libz", "version": "1.1.0", "day": 0})
    S(post, FEED, "/releases", {"package": "app", "version": "1.0.0", "day": 0,
                                "requires": [{"package": "libz", "range": rng(None, None)}]})
    S(post, FEED, "/advisories", {"advisory_id": "A1", "package": "libz", "ranges": [rng(None, "1.1.0")],
                                  "severity": 50, "likelihood": 10, "day": 1})
    S(post, SCAN, "/deployments/d2/scans", {"day": 2, "packages": [{"package": "libz", "version": "1.0.0"},
                                                                   {"package": "app", "version": "1.0.0"}]})
    kp, kr = new_key(), new_key()
    p1 = S(post, OPS, "/plans", {"day": 4, "slots": 1}, key=kp)
    r1 = S(post, FEED, "/releases", {"package": "libz", "version": "1.0.0", "day": 5}, key=kr)
    S(post, FEED, "/releases", {"package": "x", "version": "1.0.0", "day": 10})
    ex = S(req, "GET", "/_test/export", timeout=30)
    c.status(ex, 200, what="stage-3 export")
    reset()
    c.status(req("POST", "/_test/import", raw=ex.text, timeout=30), 204, what="stage-4 imports a stage-3 export")
    a = get(OPS, "/advisories/A1")
    c.ok(a.status == 200 and a.json["advisory"].get("amended_day", "x") is None
         and a.json["advisory"].get("withdrawn_day", "x") is None, "advisories never amended or withdrawn", observed=a)
    e = exposures()
    c.ok(len(e) == 1 and e[0].get("accepted_until", "x") is None and e[0].get("via") == ["app"]
         and e[0]["opened_day"] == 2, "no acceptances; via and opened_day kept", observed=e)
    for k, first, path, body, tok in [(kp, p1, "/plans", {"day": 4, "slots": 1}, OPS),
                                      (kr, r1, "/releases", {"package": "libz", "version": "1.0.0", "day": 5}, FEED)]:
        again = post(tok, path, body, key=k)
        c.ok(again.status == first.status and json.loads(again.text) == json.loads(first.text),
             "stage-3 response on %s repeated exactly" % path, observed=again, expected=repr(first))
    c.status(post(SCAN, "/deployments/d1/scans", {"day": 9, "packages": []}), 409, "stale_time",
             "scan before the document's highest day (10)")
    c.status(post(SCAN, "/deployments/d1/scans", {"day": 10, "packages": []}), 200, what="scan on day 10")
    c.status(get(OPS, "/exposures?as_of=5"), 200, what="as_of before the floor still reads history")
    c.status(get(OPS, "/exposures?as_of=5&known=9"), 422, "validation_failed", "known below the floor")
    c.status(get(OPS, "/summary?as_of=5&known=10"), 200, what="known at the floor")
    c.status(post(FEED, "/releases", {"package": "x", "version": "2.0.0", "day": 9}), 409, "stale_time", "highest day")
    c.status(accept(OPS, "d2", "A1", 20, 10), 201, what="acceptance after import")
    S(reset)


# ================================================================ export/import and restart

def history():
    late_setup()
    amend("A", 20, severity=95)
    accept(OPS, "d3", "A", 25, 20)
    post(FEED, "/advisories/A/exploited", {"day": 20, "since": 9})


QS = ["/exposures", "/summary", "/exposures?as_of=9", "/exposures?as_of=9&known=9", "/summary?as_of=9&known=19",
      "/summary?as_of=12", "/deployments/d2?as_of=9", "/deployments/d1", "/advisories/A"]


@probe("S4 Exposures over time", "history survives export/import")
def p_export(c):
    history()
    before = {q: get(OPS, q).text for q in QS}
    ex = req("GET", "/_test/export", timeout=30)
    reset()
    c.status(req("POST", "/_test/import", raw=ex.text, timeout=30), 204, what="import own export")
    for q in QS:
        g = get(OPS, q)
        c.ok(g.status == 200 and g.json == s1.Resp(200, before[q]).json, "%s same after import" % q, observed=g)


def restart_before(path):
    history()
    with open(path, "w") as f:
        json.dump({q: get(OPS, q).text for q in QS}, f)
    print("state written to %s; now hard-kill the service, restart it, and run --restart-phase after" % path)


def restart_after(c, path):
    with open(path) as f:
        snap = json.load(f)
    for q, t in snap.items():
        g = get(OPS, q)
        c.ok(g.status == 200 and g.json == s1.Resp(200, t).json, "%s same after restart" % q, observed=g)


ARGS = None


def main():
    global ARGS
    ap = argparse.ArgumentParser()
    ap.add_argument("base_url")
    ap.add_argument("--stage3-url", default=None)
    ap.add_argument("-k", default=None)
    ap.add_argument("-q", action="store_true")
    ap.add_argument("--restart-phase", choices=["before", "after"])
    ap.add_argument("--state", default="restart4-state.json")
    ARGS = ap.parse_args()
    s1.BASE = ARGS.base_url.rstrip("/")
    if ARGS.stage3_url:
        ARGS.stage3_url = ARGS.stage3_url.rstrip("/")
    s1._KEYS = itertools.count(random.randint(1, 10 ** 9) * 1000)
    if ARGS.restart_phase == "before":
        restart_before(ARGS.state)
        return 0
    if ARGS.restart_phase == "after":
        targets = [("S4/§2", "restart keeps the full history", lambda c: restart_after(c, ARGS.state))]
    else:
        targets = [(cl, nm, fn) for cl, nm, fn in PROBES if not ARGS.k or ARGS.k in cl or ARGS.k in nm]
    for clause, name, fn in targets:
        c = Check(clause, name)
        try:
            fn(c)
        except Exception as e:  # noqa
            RESULTS.append(("FAIL", "%s %s :: probe aborted" % (clause, name), " %s: %s" % (type(e).__name__, str(e)[:500])))
    fails = 0
    for verdict, line, detail in RESULTS:
        if verdict == "FAIL":
            fails += 1
        if verdict == "FAIL" or not ARGS.q:
            print("%s %s%s" % (verdict, line, (" --" + detail) if detail else ""))
    print("TOTAL %d checks, %d passed, %d failed" % (len(RESULTS), len(RESULTS) - fails, fails))
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
