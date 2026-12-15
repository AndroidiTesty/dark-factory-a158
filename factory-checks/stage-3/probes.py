#!/usr/bin/env python3
"""Stage-3 spec-conformance probes (Exposure track).

Written from the stage-3 spec text only. Reuses the helpers of ../stage-1/probes.py and
../stage-2/probes.py. Stage-1 and stage-2 clauses are re-checked by running those scripts
with --stage3 against the same service.

Usage:
  python probes.py http://127.0.0.1:8303 [--stage2-url http://127.0.0.1:8203] [-k text] [-q]
  python probes.py URL --restart-phase before --state f.json   # then hard-kill + restart the service
  python probes.py URL --restart-phase after  --state f.json

--stage2-url points at a stage-2 service started from stage-2/; it is reset and used to build
a stage-2 export for the import probe. Exit code 0 only when every check passed.
"""
import argparse
import importlib.util
import itertools
import json
import os
import random
import sys
import urllib.parse

_here = os.path.dirname(os.path.abspath(__file__))
_spec = importlib.util.spec_from_file_location("s2probes", os.path.join(_here, "..", "stage-2", "probes.py"))
s2 = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(s2)
s1 = s2.s1

req, get, post, new_key, Check, RESULTS = s1.req, s1.get, s1.post, s1.new_key, s1.Check, s1.RESULTS
FEED, SCAN, OPS, T1, T2 = s1.FEED, s1.SCAN, s1.OPS, s1.T1, s1.T2
fixture, reset, rng = s1.fixture, s1.reset, s1.rng
adv, scan, plan, exposures, all_days_fixture = s2.adv, s2.scan, s2.plan, s2.exposures, s2.all_days_fixture

PROBES = []


def probe(clause, name):
    def deco(fn):
        PROBES.append((clause, name, fn))
        return fn
    return deco


def rel(eco, pkg, ver, requires=None, day=0):
    b = {"package": pkg, "version": ver, "day": day}
    if eco is not None:
        b["ecosystem"] = eco
    if requires is not None:
        b["requires"] = [{"package": p, "range": rng(i, f)} for p, i, f in requires]
    r = post(FEED, "/releases", b)
    if r.status != 201:
        raise AssertionError("setup release %s %s %s: %r" % (eco, pkg, ver, r))
    return r


def via_of(query=""):
    return {(e["deployment_id"], e["advisory_id"]): e.get("via") for e in exposures(query=query)}


def vk(v):
    return tuple(int(x) for x in v.split("."))


# ================================================================ requires

@probe("S3 Requirements", "requires on releases")
def p_requires(c):
    reset()
    body = {"ecosystem": "wren", "package": "app", "version": "2.1.0", "day": 3,
            "requires": [{"package": "libz", "range": {"introduced": "1.2.0", "fixed": "2.0.0"}}]}
    r = post(FEED, "/releases", body)
    c.ok(r.status == 201 and r.json == {"release": body}, "spec example: 201, record shows requires as given",
         observed=r)
    r = post(FEED, "/releases", {"package": "libz", "version": "1.0.0", "day": 3})
    c.ok(r.status == 201 and r.json["release"].get("requires") == [], "record shows requires [] when absent", observed=r)
    r = post(FEED, "/releases", {"package": "libq", "version": "1.0.0", "day": 3, "requires": []})
    c.ok(r.status == 201 and r.json["release"].get("requires") == [], "explicit empty requires", observed=r)
    ten = [{"package": "p%d" % i, "range": rng(None, None)} for i in range(10)]
    c.status(post(FEED, "/releases", {"package": "ten", "version": "1.0.0", "day": 3, "requires": ten}), 201,
             what="10 requirements")
    eleven = ten + [{"package": "p10", "range": rng(None, None)}]
    bad = [
        ("11 requirements", {"package": "x", "version": "1.0.0", "requires": eleven}),
        ("own package", {"package": "x", "version": "1.0.0", "requires": [{"package": "x", "range": rng(None, None)}]}),
        ("same package twice", {"package": "x", "version": "1.0.0", "requires": [
            {"package": "y", "range": rng(None, "1.0.0")}, {"package": "y", "range": rng("2.0.0", None)}]}),
        ("wren text in a plain requirement", {"package": "x", "version": "1.0.0", "requires": [
            {"package": "y", "range": rng("1.0.0-rc.1", None)}]}),
        ("crane text in a heron requirement", {"ecosystem": "heron", "package": "x", "version": "1.0", "requires": [
            {"package": "y", "range": rng(None, "1.0-1")}]}),
        ("introduced == fixed written differently (heron)", {"ecosystem": "heron", "package": "x", "version": "1.0",
                                                            "requires": [{"package": "y", "range": rng("1.0", "1.0.0")}]}),
        ("introduced newer than fixed", {"package": "x", "version": "1.0.0", "requires": [
            {"package": "y", "range": rng("2.0.0", "1.10.0")}]}),
        ("requirement with an ecosystem field", {"package": "x", "version": "1.0.0", "requires": [
            {"package": "y", "ecosystem": "plain", "range": rng(None, None)}]}),
        ("requirement missing range", {"package": "x", "version": "1.0.0", "requires": [{"package": "y"}]}),
        ("range missing fixed", {"package": "x", "version": "1.0.0", "requires": [
            {"package": "y", "range": {"introduced": None}}]}),
        ("bad package name", {"package": "x", "version": "1.0.0", "requires": [{"package": "Y", "range": rng(None, None)}]}),
        ("requires not a list", {"package": "x", "version": "1.0.0", "requires": {"package": "y", "range": rng(None, None)}}),
        ("requirement not an object", {"package": "x", "version": "1.0.0", "requires": ["y"]}),
    ]
    for what, b in bad:
        c.status(post(FEED, "/releases", dict(b, day=3)), 422, "validation_failed", what)
    r = post(FEED, "/releases", {"ecosystem": "heron", "package": "h", "version": "1.0", "day": 3,
                                 "requires": [{"package": "y", "range": rng("1.0", "2")}]})
    c.ok(r.status == 201 and r.json["release"]["requires"] == [{"package": "y", "range": rng("1.0", "2")}],
         "range kept as written (heron)", observed=r)


# ================================================================ via

@probe("S3 Top-level", "via: chains, diamonds, cycles, order, ecosystems")
def p_via(c):
    reset()
    # chain + shared middle: zeta -> mid -> libz, alpha -> mid (requirement not holding still links)
    rel(None, "libz", "1.0.0")
    rel(None, "mid", "1.0.0", [("libz", None, None)])
    rel(None, "zeta", "1.0.0", [("mid", None, None)])
    rel(None, "alpha", "1.0.0", [("mid", "5.0.0", None)])
    # diamond: app -> a, app -> b, a -> z2, b -> z2
    rel(None, "z2", "1.0.0")
    rel(None, "a", "1.0.0", [("z2", None, None)])
    rel(None, "b", "1.0.0", [("z2", None, None)])
    rel(None, "app", "1.0.0", [("a", None, None), ("b", None, None)])
    # solo vulnerable, nothing requires it
    rel(None, "solo", "1.0.0", [("notrun", None, None)])
    # cycle c1 <-> c2, c2 -> cv
    rel(None, "c1", "1.0.0", [("c2", None, None)])
    rel(None, "c2", "1.0.0", [("c1", None, None), ("cv", None, None)])
    rel(None, "cv", "1.0.0")
    # ecosystems: wren app2 requires wren libz; the deployment runs plain libz only
    rel("wren", "app2", "1.0.0+a", [("libz", None, None)])
    for aid, p in [("V-libz", "libz"), ("V-z2", "z2"), ("V-solo", "solo"), ("V-cv", "cv"), ("V-zeta", "zeta")]:
        adv(aid, None, p, [rng(None, None)])
    adv("W-libz", "wren", "libz", [rng(None, None)])
    pk = [(None, p, "1.0.0") for p in ["libz", "mid", "zeta", "alpha", "z2", "a", "b", "app", "solo", "c1", "c2", "cv"]]
    scan("d2", [("plain" if e is None else e, p, v) for e, p, v in pk] + [("wren", "app2", "1.0.0+b")])
    v = via_of()
    c.ok(v.get(("d2", "V-libz")) == ["alpha", "zeta"], "libz via both top-level clients, in package order",
         observed=v.get(("d2", "V-libz")))
    c.ok(v.get(("d2", "V-z2")) == ["app"], "diamond: one name, no repeats", observed=v.get(("d2", "V-z2")))
    c.ok(v.get(("d2", "V-solo")) == ["solo"], "top-level package names itself", observed=v.get(("d2", "V-solo")))
    c.ok(v.get(("d2", "V-cv")) == [], "cycle: no top-level reaches it, via []", observed=v.get(("d2", "V-cv")))
    c.ok(v.get(("d2", "V-zeta")) == ["zeta"], "a top-level package that requires others names itself",
         observed=v.get(("d2", "V-zeta")))
    c.ok(("d2", "W-libz") not in v, "wren advisory does not hit plain libz", observed=sorted(v))
    # via changes after a scan
    scan("d2", [("plain", "libz", "1.0.0"), ("plain", "mid", "1.0.0"), ("plain", "zeta", "1.0.0")], day=1)
    v = via_of()
    c.ok(v.get(("d2", "V-libz")) == ["zeta"], "after a rescan without alpha: via [zeta]", observed=v.get(("d2", "V-libz")))
    scan("d2", [("plain", "libz", "1.0.0")], day=2)
    v = via_of()
    c.ok(v.get(("d2", "V-libz")) == ["libz"], "alone again: via [libz]", observed=v.get(("d2", "V-libz")))
    # same-version lookup: runs wren libz and wren app2 written differently from the release
    rel("wren", "libz", "1.0.0", day=2)
    scan("d1", [("wren", "libz", "1.0.0+x"), ("wren", "app2", "1.0.0")], day=2)
    v = via_of()
    c.ok(v.get(("d1", "W-libz")) == ["app2"], "release found by same version (1.0.0 vs 1.0.0+a): via [app2]",
         observed=v.get(("d1", "W-libz")))
    # filter and as_of keep via
    e = exposures(query="?deployment_id=d1&ecosystem=wren")
    c.ok([x.get("via") for x in e] == [["app2"]], "via with filters", observed=e)


# ================================================================ plans

def example(eco, deps, libz_ver=("1.0.0", "1.1.0", "2.0.0")):
    lo, mid, hi = libz_ver
    for v in libz_ver:
        rel(eco, "libz", v)
    rel(eco, "api", "1.0.0", [("libz", None, mid)])
    rel(eco, "worker", "1.0.0", [("libz", None, mid)])
    rel(eco, "api", "2.0.0", [("libz", mid, None)])
    rel(eco, "worker", "2.0.0", [("libz", mid, hi)])
    adv("A", eco, "libz", [rng(None, mid)], severity=90)
    for d in deps:
        scan(d, [(eco or "plain", p, "1.0.0") for p in ("libz", "api", "worker")])


def ups_set(ups):
    return sorted((u["deployment_id"], u["package"], u["version"]) for u in ups)


@probe("S3 Plans", "the spec's api/worker/libz example")
def p_example(c):
    reset(all_days_fixture(1))
    example(None, ["e1"])
    ups = plan(c, 0, 2, "2 slots")
    c.ok(ups == [], "2 slots: no set fits, no upgrade", observed=ups)
    ups = plan(c, 1, 3, "3 slots")
    c.ok(ups_set(ups) == [("e1", "api", "2.0.0"), ("e1", "libz", "1.1.0"), ("e1", "worker", "2.0.0")],
         "3 slots: libz 1.1.0 + api 2.0.0 + worker 2.0.0 (not libz 2.0.0)", observed=ups)
    ups = plan(c, 2, 10, "10 slots")
    c.ok(ups_set(ups) == [("e1", "api", "2.0.0"), ("e1", "libz", "1.1.0"), ("e1", "worker", "2.0.0")],
         "10 slots: the same set", observed=ups)
    # wren: two deployments share the three version slots
    reset(all_days_fixture(2))
    example("wren", ["e1", "e2"])
    ups = plan(c, 0, 4, "wren, 2 deployments, 4 slots")
    c.ok(ups_set(ups) == sorted([(d, p, v) for d in ("e1", "e2") for p, v in
                                 [("api", "2.0.0"), ("libz", "1.1.0"), ("worker", "2.0.0")]]),
         "rule 4: with a slot left, the second deployment's set joins the 3 shared slots", observed=ups)
    # one deployment frozen-out by windows: only e1 in window
    reset(fixture(deployments=[{"deployment_id": "e1", "team_id": "t1", "criticality": 1, "windows": [0]},
                               {"deployment_id": "e2", "team_id": "t1", "criticality": 5, "windows": [1]}]))
    example(None, ["e1", "e2"])
    ups = plan(c, 0, 5, "day 0: only e1 in window")
    c.ok({u["deployment_id"] for u in ups} == {"e1"} and len(ups) == 3, "set for e1 only", observed=ups)


@probe("S3 Plans", "rule 3 both ways")
def p_rule3(c):
    # requirement OF an upgraded package must hold: libz 1.2.0 requires zdep (not run); 1.3.0 requires nothing
    reset(all_days_fixture(1))
    rel(None, "libz", "1.0.0")
    rel(None, "libz", "1.2.0", [("zdep", "1.0.0", None)])
    adv("A", None, "libz", [rng(None, "1.2.0")])
    scan("e1", [("plain", "libz", "1.0.0")])
    ups = plan(c, 0, 5, "only closing release requires a package not run")
    c.ok(ups == [], "no upgrade to libz 1.2.0", observed=ups)
    rel(None, "libz", "1.3.0", day=1)
    ups = plan(c, 1, 5, "libz 1.3.0 requires nothing")
    c.ok(ups_set(ups) == [("e1", "libz", "1.3.0")], "upgrade to 1.3.0", observed=ups)
    # requirement ON an upgraded package must hold: app requires libz < 2.0.0
    reset(all_days_fixture(1))
    for v in ("1.0.0", "1.1.0", "2.0.0"):
        rel(None, "libz", v)
    rel(None, "app", "1.0.0", [("libz", None, "2.0.0")])
    adv("A", None, "libz", [rng(None, "1.1.0")])
    adv("B", None, "libz", [rng("1.1.0", "1.1.1")], severity=1)  # 1.1.0 is itself exposed to a low advisory
    scan("e1", [("plain", "libz", "1.0.0"), ("plain", "app", "1.0.0")])
    ups = plan(c, 0, 5, "app pins libz below 2.0.0")
    c.ok(ups_set(ups) == [("e1", "libz", "1.1.0")], "libz goes to 1.1.0, not 2.0.0", observed=ups)
    # an unrelated broken requirement does not block
    reset(all_days_fixture(1))
    rel(None, "y", "1.0.0")
    rel(None, "x", "1.0.0", [("y", "5.0.0", None)])
    rel(None, "libq", "1.0.0")
    rel(None, "libq", "2.0.0")
    adv("Q", None, "libq", [rng(None, "2.0.0")])
    scan("e1", [("plain", "x", "1.0.0"), ("plain", "y", "1.0.0"), ("plain", "libq", "1.0.0")])
    ups = plan(c, 0, 5, "x's requirement on y already broken")
    c.ok(ups_set(ups) == [("e1", "libq", "2.0.0")], "libq still upgraded", observed=ups)
    # a requirement of an upgraded package satisfied by another upgrade in the same plan
    reset(all_days_fixture(1))
    rel(None, "app", "1.0.0")
    rel(None, "app", "2.0.0", [("libz", "1.1.0", None)])
    rel(None, "libz", "1.0.0")
    rel(None, "libz", "1.1.0")
    adv("A", None, "app", [rng(None, "2.0.0")])
    scan("e1", [("plain", "app", "1.0.0"), ("plain", "libz", "1.0.0")])
    ups = plan(c, 0, 1, "app 2.0.0 needs libz 1.1.0, 1 slot")
    c.ok(all(u["package"] != "app" for u in ups), "1 slot: app not upgraded (needs libz in the same plan)", observed=ups)
    ups = plan(c, 1, 2, "2 slots")
    c.ok(ups_set(ups) == [("e1", "app", "2.0.0"), ("e1", "libz", "1.1.0")], "2 slots: app and libz together",
         observed=ups)


@probe("S3 Plans", "rule 4 under-filling with sets")
def p_rule4(c):
    reset(all_days_fixture(3))
    example(None, ["e1"])                        # needs a set of 3
    rel(None, "libq", "1.0.0")
    rel(None, "libq", "2.0.0")
    adv("Q", None, "libq", [rng(None, "2.0.0")], severity=1)
    scan("e2", [("plain", "libq", "1.0.0")])     # single upgrade
    scan("e3", [("plain", "libq", "1.0.0")])     # single upgrade
    ups = plan(c, 0, 5, "set of 3 + two singles, 5 slots")
    c.ok(len(ups) == 5, "all 5 upgrades (fewer than 5 slots only if nothing else closes)", observed=ups)
    ups = plan(c, 1, 4, "4 slots")
    s4 = ups_set(ups)
    c.ok(len(s4) == 4 or s4 == [("e2", "libq", "2.0.0"), ("e3", "libq", "2.0.0")],
         "4 slots: the set and one single, or both singles (then the set no longer fits)", observed=ups)
    ups = plan(c, 2, 2, "2 slots")
    c.ok(ups_set(ups) == [("e2", "libq", "2.0.0"), ("e3", "libq", "2.0.0")], "2 slots: the singles (no set fits)",
         observed=ups)


# ================================================================ as_of

def timeline():
    """d2 (t1, crit 2, every day) and d1 (t1, crit 3, windows 0,3). Highest day 16."""
    reset()
    rel(None, "libz", "1.0.0")
    rel(None, "libz", "1.1.0")
    rel(None, "app", "1.0.0", [("libz", None, None)])
    adv("A1", None, "libz", [rng(None, "1.1.0")], severity=95, day=1)
    scan("d2", [("plain", "libz", "1.0.0")], day=2)                       # opens: 2, fix_by 9
    post(OPS, "/deployments/d2/changes", {"day": 3, "criticality": 5, "windows": [1]})
    post(FEED, "/advisories/A1/exploited", {"day": 5})
    scan("d2", [("plain", "libz", "1.1.0")], day=6)                       # closes
    scan("d2", [("plain", "libz", "1.0.0"), ("plain", "app", "1.0.0")], day=8)   # re-opens: 8, fix_by 15
    scan("d1", [("plain", "libz", "1.0.0")], day=8)                       # opens: 8, fix_by 15
    post(OPS, "/deployments/d2/changes", {"day": 8, "criticality": 4})
    post(FEED, "/releases", {"package": "other", "version": "1.0.0", "day": 16})


def summ(q):
    r = get(OPS, "/summary" + q)
    return r.json if r.status == 200 else r


@probe("S3 Reading the past", "as_of on exposures, summary and deployments")
def p_as_of(c):
    timeline()
    c.ok(exposures(query="?as_of=1") == [] and exposures(query="?as_of=0") == [], "as_of 0 and 1: nothing open")
    e = exposures(query="?as_of=2")
    c.ok(len(e) == 1 and e[0]["deployment_id"] == "d2" and e[0]["opened_day"] == 2 and e[0]["fix_by"] == 9
         and e[0]["exploited"] is False and e[0]["overdue"] is False and e[0]["version"] == "1.0.0"
         and e[0].get("via") == ["libz"], "as_of 2: the exposure as opened", observed=e)
    c.ok(summ("?as_of=2") == {"day": 2, "open_exposures": 1, "overdue": 0, "exploited_open": 0, "risk": 2 * 95},
         "summary as_of 2: criticality 2 then", observed=summ("?as_of=2"))
    c.ok(summ("?as_of=3")["risk"] == 5 * 95, "summary as_of 3: criticality 5 from the change day",
         observed=summ("?as_of=3"))
    c.ok(summ("?as_of=4")["risk"] == 5 * 95 and summ("?as_of=4")["exploited_open"] == 0, "as_of 4: not exploited yet",
         observed=summ("?as_of=4"))
    e = exposures(query="?as_of=5")
    c.ok(len(e) == 1 and e[0]["exploited"] is True, "as_of 5: exploited", observed=e)
    c.ok(summ("?as_of=5") == {"day": 5, "open_exposures": 1, "overdue": 0, "exploited_open": 1, "risk": 5 * 95 * 10},
         "summary as_of 5", observed=summ("?as_of=5"))
    c.ok(exposures(query="?as_of=6") == [] and exposures(query="?as_of=7") == [], "as_of 6, 7: closed")
    c.ok(summ("?as_of=7") == {"day": 7, "open_exposures": 0, "overdue": 0, "exploited_open": 0, "risk": 0},
         "summary as_of 7 empty", observed=summ("?as_of=7"))
    e = {x["deployment_id"]: x for x in exposures(query="?as_of=8")}
    c.ok(set(e) == {"d1", "d2"} and e["d2"]["opened_day"] == 8 and e["d2"]["fix_by"] == 15
         and e["d2"]["exploited"] is True and e["d2"].get("via") == ["app"], "as_of 8: re-opened, new fix_by, via [app]",
         observed=e)
    c.ok(summ("?as_of=8")["risk"] == (4 + 3) * 95 * 10, "summary as_of 8: both, exploited, crit 4 and 3",
         observed=summ("?as_of=8"))
    s = summ("?as_of=16")
    c.ok(s == {"day": 16, "open_exposures": 2, "overdue": 2, "exploited_open": 2, "risk": 7 * 95 * 50},
         "summary as_of 16 (= highest): overdue x5", observed=s)
    c.ok(summ("") == s, "summary without as_of equals as_of highest", observed=summ(""))
    s15 = summ("?as_of=15")
    c.ok(s15["overdue"] == 0 and s15["risk"] == 7 * 95 * 10, "as_of 15 = fix_by: not overdue", observed=s15)
    c.ok([x["overdue"] for x in exposures(query="?as_of=15")] == [False, False], "exposures as_of 15 not overdue")
    c.ok([x["overdue"] for x in exposures(query="?as_of=16")] == [True, True], "exposures as_of 16 overdue")
    # deployments
    d = get(OPS, "/deployments/d2?as_of=1").json["deployment"]
    c.ok(d["last_scan_day"] is None and d["packages"] == [] and d["criticality"] == 2
         and d["windows"] == [0, 1, 2, 3, 4, 5, 6], "deployment as_of 1: before any scan or change", observed=d)
    d = get(OPS, "/deployments/d2?as_of=3").json["deployment"]
    c.ok(d["last_scan_day"] == 2 and d["criticality"] == 5 and d["windows"] == [1]
         and [p["version"] for p in d["packages"]] == ["1.0.0"], "deployment as_of 3", observed=d)
    d = get(OPS, "/deployments/d2?as_of=7").json["deployment"]
    c.ok(d["last_scan_day"] == 6 and [p["version"] for p in d["packages"]] == ["1.1.0"], "deployment as_of 7",
         observed=d)
    d = get(OPS, "/deployments/d2?as_of=8").json["deployment"]
    c.ok(d["last_scan_day"] == 8 and d["criticality"] == 4 and len(d["packages"]) == 2,
         "deployment as_of 8: every request of day 8 applied", observed=d)
    c.ok(get(OPS, "/deployments/d2?as_of=16").json == get(OPS, "/deployments/d2").json, "as_of highest = now")
    c.status(get(T1, "/deployments/d2?as_of=3"), 200, what="team reads own deployment as_of")
    c.status(get(T2, "/deployments/d2?as_of=3"), 404, "not_found", "other team's deployment as_of")
    c.status(get(OPS, "/deployments/zz?as_of=3"), 404, "not_found", "unknown deployment as_of")
    # validation
    for q in ["17", "-1", "1.5", "x", "", "1e1", "0x2"]:
        for path in ["/exposures", "/summary", "/deployments/d2"]:
            c.status(get(OPS, "%s?as_of=%s" % (path, q)), 422, "validation_failed", "%s as_of=%r" % (path, q))
    # with filters and paging
    e = exposures(query="?as_of=8&deployment_id=d1")
    c.ok([x["deployment_id"] for x in e] == ["d1"], "as_of + deployment_id", observed=e)
    e = exposures(T1, "?as_of=2")
    c.ok(len(e) == 1, "team as_of", observed=e)
    c.ok(exposures(T2, "?as_of=8") == [], "other team sees nothing as_of")
    r = get(OPS, "/exposures?as_of=8&limit=1")
    c.ok(r.status == 200 and [x["deployment_id"] for x in r.json["exposures"]] == ["d1"] and r.json["has_more"] is True,
         "as_of + limit + has_more", observed=r)
    r = get(OPS, "/exposures?as_of=8&after=d1/A1")
    c.ok(r.status == 200 and [x["deployment_id"] for x in r.json["exposures"]] == ["d2"], "as_of + after", observed=r)
    c.ok(exposures(query="?as_of=8&ecosystem=wren") == [], "as_of + ecosystem")
    c.status(get(OPS, "/exposures?as_of=8&deployment_id=zz"), 404, "not_found", "as_of + unknown deployment_id")
    for q in ["as_of=x&limit=0", "as_of=99&after=bad", "limit=0&as_of=3"]:
        c.status(get(OPS, "/exposures?" + q), 422, "validation_failed", q)
    # a plan does not rewrite history
    plan(c, 16, 5, "plan on day 16")
    c.ok(summ("?as_of=8")["risk"] == (4 + 3) * 95 * 10, "history unchanged after a plan", observed=summ("?as_of=8"))
    # stale request does not enter history
    c.status(post(SCAN, "/deployments/d2/scans", {"day": 1, "packages": []}), 409, "stale_time", "stale scan refused")
    c.ok(summ("?as_of=3")["open_exposures"] == 1, "refused request left no trace in as_of 3", observed=summ("?as_of=3"))


@probe("S3 Reading the past", "as_of survives export/import")
def p_as_of_export(c):
    timeline()
    qs = ["/exposures?as_of=%d" % d for d in (2, 5, 7, 8, 16)] + ["/summary?as_of=%d" % d for d in (2, 5, 8, 15)] + \
         ["/deployments/d2?as_of=%d" % d for d in (1, 3, 7, 8)]
    before = {q: get(OPS, q).text for q in qs}
    ex = req("GET", "/_test/export", timeout=30)
    c.status(ex, 200, what="export")
    reset()
    c.status(req("POST", "/_test/import", raw=ex.text, timeout=30), 204, what="import own export")
    for q in qs:
        g = get(OPS, q)
        c.ok(g.status == 200 and g.json == s1.Resp(200, before[q]).json, "%s same after import" % q, observed=g)


# ================================================================ stage-2 import

@probe("S3 Upgrades", "import of a stage-2 export")
def p_import_s2(c):
    url2 = ARGS.stage2_url
    if not url2:
        c.ok(False, "not run: pass --stage2-url")
        return
    S = lambda f, *a, **kw: s2.s1_call(url2, f, *a, **kw)
    S(reset)
    S(post, FEED, "/releases", {"ecosystem": "heron", "package": "libz", "version": "1.0", "day": 0})
    S(post, FEED, "/releases", {"ecosystem": "heron", "package": "libz", "version": "2.0", "day": 0})
    S(post, FEED, "/releases", {"ecosystem": "heron", "package": "app", "version": "1.0", "day": 0})
    S(post, FEED, "/advisories", {"advisory_id": "A1", "ecosystem": "heron", "package": "libz",
                                  "ranges": [rng(None, "2.0")], "severity": 75, "likelihood": 10, "day": 1})
    S(post, SCAN, "/deployments/d2/scans", {"day": 2, "packages": [
        {"ecosystem": "heron", "package": "libz", "version": "1.0.0"},
        {"ecosystem": "heron", "package": "app", "version": "1.0"}]})
    kr, kp, ky = new_key(), new_key(), new_key()
    r1 = S(post, FEED, "/releases", {"ecosystem": "heron", "package": "libz", "version": "3.0", "day": 3}, key=kr)
    p1 = S(post, OPS, "/plans", {"day": 4, "slots": 1}, key=kp)
    y1 = S(post, FEED, "/yanks", {"ecosystem": "heron", "package": "libz", "version": "3", "day": 6}, key=ky)
    S(post, OPS, "/freezes", {"deployment_id": "d2", "from": 8, "until": 9, "day": 6})
    ex = S(req, "GET", "/_test/export", timeout=30)
    c.status(ex, 200, what="stage-2 export")
    reset()
    r = req("POST", "/_test/import", raw=ex.text, timeout=30)
    c.status(r, 204, what="stage-3 imports a stage-2 export")
    e = exposures()
    c.ok(len(e) == 1 and e[0]["ecosystem"] == "heron" and e[0]["version"] == "1.0.0" and e[0]["opened_day"] == 2
         and e[0]["fix_by"] == 32 and e[0].get("via") == ["libz"], "ecosystem kept; releases require nothing (via [libz])",
         observed=e)
    for k, first, path, body, tok in [
            (kr, r1, "/releases", {"ecosystem": "heron", "package": "libz", "version": "3.0", "day": 3}, FEED),
            (kp, p1, "/plans", {"day": 4, "slots": 1}, OPS),
            (ky, y1, "/yanks", {"ecosystem": "heron", "package": "libz", "version": "3", "day": 6}, FEED)]:
        again = post(tok, path, body, key=k)
        c.ok(again.status == first.status and json.loads(again.text) == json.loads(first.text),
             "stage-2 response on %s repeated exactly (no requires added)" % path, observed=again, expected=repr(first))
    for q in ["/exposures?as_of=5", "/summary?as_of=0", "/deployments/d2?as_of=5"]:
        c.status(get(OPS, q), 422, "validation_failed", "%s below the import floor (6)" % q)
    c.status(get(OPS, "/summary?as_of=6"), 200, what="as_of at the floor")
    c.status(post(FEED, "/releases", {"ecosystem": "heron", "package": "libz", "version": "2.0.0", "day": 6}), 409,
             "already_released", "stage-2 release known (same version)")
    c.status(post(FEED, "/releases", {"ecosystem": "heron", "package": "libz", "version": "4.0", "day": 5}), 409,
             "stale_time", "highest day 6 kept")
    ups = plan(c, 8, 5, "plan on a frozen day after import")
    c.ok(ups == [], "imported freeze still holds", observed=ups)
    ups = plan(c, 10, 5, "plan after the freeze")
    c.ok([u["version"] for u in ups] == ["2.0"], "imported yank of 3.0 holds: upgrade to 2.0", observed=ups)
    S(reset)


# ================================================================ restart

RESTART_QS = ["/exposures?as_of=%d" % d for d in (2, 5, 7, 8, 16)] + ["/summary?as_of=%d" % d for d in (2, 5, 8, 15)] + \
             ["/deployments/d2?as_of=%d" % d for d in (1, 3, 7, 8)]


def restart_before(path):
    timeline()
    snap = {q: get(OPS, q).text for q in RESTART_QS}
    with open(path, "w") as f:
        json.dump(snap, f)
    print("state written to %s; now hard-kill the service, restart it, and run --restart-phase after" % path)


def restart_after(c, path):
    with open(path) as f:
        snap = json.load(f)
    for q, t in snap.items():
        g = get(OPS, q)
        c.ok(g.status == 200 and g.json == s1.Resp(200, t).json, "%s same after restart" % q, observed=g)


# ================================================================ main

ARGS = None


def main():
    global ARGS
    ap = argparse.ArgumentParser()
    ap.add_argument("base_url")
    ap.add_argument("--stage2-url", default=None)
    ap.add_argument("-k", default=None)
    ap.add_argument("-q", action="store_true")
    ap.add_argument("--restart-phase", choices=["before", "after"])
    ap.add_argument("--state", default="restart3-state.json")
    ap.add_argument("--stage4", action="store_true", help="target is stage 4: ignore its added null fields")
    ARGS = ap.parse_args()
    s1.BASE = ARGS.base_url.rstrip("/")
    if ARGS.stage4:
        s1.STRIP_S3 = False  # stage-3 probes check via/requires themselves
        s1.STAGE4 = True
    if ARGS.stage2_url:
        ARGS.stage2_url = ARGS.stage2_url.rstrip("/")
    s1._KEYS = itertools.count(random.randint(1, 10 ** 9) * 1000)
    if ARGS.restart_phase == "before":
        restart_before(ARGS.state)
        return 0
    if ARGS.restart_phase == "after":
        targets = [("S3/§2", "restart keeps as_of history", lambda c: restart_after(c, ARGS.state))]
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
