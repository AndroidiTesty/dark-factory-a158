#!/usr/bin/env python3
"""Stage-2 spec-conformance probes (Exposure track), API part.

Written from the stage-2 spec text only. Reuses the HTTP helpers of ../stage-1/probes.py.
The stage-1 clauses are checked by running ../stage-1/probes.py with --stage2 against the
same service; the dashboard is checked by dashboard.py.

Usage:
  python probes.py http://127.0.0.1:8203 [--stage1-url http://127.0.0.1:8103] [-k text] [-q]

--stage1-url points at a running stage-1 service; it is reset and used to build a stage-1
export for the import probe. Without it that probe is skipped (reported as FAIL "not run").
Exit code 0 only when every check passed. Standard library only.
"""
import argparse
import importlib.util
import json
import os
import sys

_here = os.path.dirname(os.path.abspath(__file__))
_spec = importlib.util.spec_from_file_location("s1probes", os.path.join(_here, "..", "stage-1", "probes.py"))
s1 = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(s1)

req, get, post, new_key, Check, RESULTS = s1.req, s1.get, s1.post, s1.new_key, s1.Check, s1.RESULTS
FEED, SCAN, OPS, T1, T2 = s1.FEED, s1.SCAN, s1.OPS, s1.T1, s1.T2
fixture, reset, rng = s1.fixture, s1.reset, s1.rng

ECOS = ["plain", "wren", "heron", "crane"]
PROBES = []


def probe(clause, name):
    def deco(fn):
        PROBES.append((clause, name, fn))
        return fn
    return deco


def body_eco(d, eco):
    if eco is not None:
        d = dict(d, ecosystem=eco)
    return d


def rel(eco, pkg, ver, day=0):
    r = post(FEED, "/releases", body_eco({"package": pkg, "version": ver, "day": day}, eco))
    if r.status != 201:
        raise AssertionError("setup release %s %s %s: %r" % (eco, pkg, ver, r))
    return r


def adv(aid, eco, pkg, ranges, severity=50, day=0):
    r = post(FEED, "/advisories", body_eco({"advisory_id": aid, "package": pkg, "ranges": ranges,
                                            "severity": severity, "likelihood": 100, "day": day}, eco))
    if r.status != 201:
        raise AssertionError("setup advisory %s: %r" % (aid, r))
    return r


def scan(dep, pkgs, day=0):
    r = post(SCAN, "/deployments/%s/scans" % dep,
             {"day": day, "packages": [body_eco({"package": p, "version": v}, e) for e, p, v in pkgs]})
    if r.status != 200:
        raise AssertionError("setup scan %s: %r" % (dep, r))
    return r


def exposures(token=OPS, query=""):
    r = get(token, "/exposures" + query)
    if r.status != 200:
        raise AssertionError("GET /exposures%s: %r" % (query, r))
    return r.json["exposures"]


def plan(c, day, slots, what):
    r = post(OPS, "/plans", {"day": day, "slots": slots})
    c.status(r, 201, what=what)
    return r.json["plan"]["upgrades"] if r.status == 201 else []


def slots_used(ups):
    """Slots per the stage-2 'Plans' section. Versions are grouped by text: every probe below
    releases one text per version, so text equality is version equality here."""
    plain = sum(1 for u in ups if u.get("ecosystem", "plain") == "plain")
    shared = {(u["ecosystem"], u["package"], u["version"]) for u in ups if u.get("ecosystem", "plain") != "plain"}
    return plain + len(shared)


def all_days_fixture(n, prefix="e", team="t1"):
    return fixture(deployments=[{"deployment_id": "%s%d" % (prefix, i), "team_id": team, "criticality": 3,
                                 "windows": [0, 1, 2, 3, 4, 5, 6]} for i in range(1, n + 1)])


# ================================================================ grammar

GRAMMAR = {
    "wren": {
        "valid": ["1.4.0", "1.4.0-rc.2", "1.4.0+exp.7", "1.4.0-rc.2+exp.7", "0.0.0", "1.0.0-0a", "1.0.0+001",
                  "1.0.0-a-b", "1.0.0-rc.0", "1.0.0-A.B.c", "999999999.0.0", "1.0.0+" + "a" * 58],
        "invalid": ["1.4", "1.4.0.1", "01.0.0", "1.00.0", "1.0.0-01", "1.0.0-rc.01", "1.0.0-", "1.0.0+",
                    "1.0.0-a..b", "1.0.0-.a", "1.0.0-rc_1", "1.0.0+a+b", "v1.0.0", "1.0.0 ", "1234567890.0.0",
                    "1.0.0+" + "a" * 59, "1.0.0-rc.1234567890"],
    },
    "heron": {
        "valid": ["2.0", "1.4.2", "1!0.3", "2.0rc1", "2.0.post3", "3.1.dev0", "0", "1.2.3.4.5", "1a0", "1.0b12",
                  "0!1.0", "999999999!1.0"],
        "invalid": ["1.2.3.4.5.6", "01.0", "1.01", "1.0rc", "1.0.rc1", "1.0-rc1", "1.0a1.post1", "1.0RC1",
                    "1.0.post", "!1.0", "1!", "1!!1.0", "01!1.0", "1.0+local", "v1.0", "1.0.dev01", "1.0 ",
                    "1.0c1", "1.0.post1.dev1", "1..0", "1.0."],
    },
    "crane": {
        "valid": ["1.2", "1.2-3", "2:0.9~rc1-1", "1.10+dfsg.1", "0001.2", "1.0~", "1.0-a", "1.0-1.2+b~c", "1",
                  "0:1.0", "1" + "a" * 63, "1.000000001"],
        "invalid": ["a1.0", "1.0-", "-1", "1:2:3", "01:1.0", "1.0_1", "1.0 1", "1234567890", "1.0-1234567890",
                    "", ":1.0", "1.0-1-2", "~1.0", "1" + "a" * 64, "1.0/2"],
    },
    "plain": {
        "valid": ["1.2.3", "0.0.0"],
        "invalid": ["1.2", "1.2.3-rc.1", "2.0rc1", "1.2-3", "1:1.2.3"],
    },
}


@probe("S2 Versions", "grammar per ecosystem (release)")
def p_grammar(c):
    reset()
    for eco, g in GRAMMAR.items():
        for i, v in enumerate(g["valid"]):
            c.status(post(FEED, "/releases", body_eco({"package": "g%d" % i, "version": v, "day": 0}, eco)), 201,
                     what="%s valid %r" % (eco, v[:30]))
        for v in g["invalid"]:
            c.status(post(FEED, "/releases", body_eco({"package": "bad", "version": v, "day": 0}, eco)), 422,
                     "validation_failed", "%s invalid %r" % (eco, v[:30]))


@probe("S2 Versions", "grammar in ranges and scans")
def p_grammar_other(c):
    reset()
    rel("heron", "libz", "2.0")
    c.status(post(FEED, "/advisories", {"advisory_id": "A", "ecosystem": "heron", "package": "libz",
                                        "ranges": [rng("1.0.0-rc.1", None)], "severity": 1, "likelihood": 1,
                                        "day": 0}), 422, "validation_failed", "wren-only text in a heron range")
    c.status(post(FEED, "/advisories", {"advisory_id": "A", "ecosystem": "crane", "package": "libz",
                                        "ranges": [rng("0.9~rc1", "1:2.0-1")], "severity": 1, "likelihood": 1,
                                        "day": 0}), 201, what="crane range bounds in crane grammar")
    c.status(post(FEED, "/advisories", {"advisory_id": "B", "package": "libz", "ranges": [rng("2.0", None)],
                                        "severity": 1, "likelihood": 1, "day": 0}), 422, "validation_failed",
             "heron text in a plain (default) range")
    c.status(post(SCAN, "/deployments/d1/scans", {"day": 0, "packages": [
        {"ecosystem": "heron", "package": "libz", "version": "2.0-1"}]}), 422, "validation_failed",
        "crane-only text in a heron scan")
    c.status(post(SCAN, "/deployments/d1/scans", {"day": 0, "packages": [
        {"ecosystem": "crane", "package": "libz", "version": "1" + "a" * 64}]}), 422, "validation_failed",
        "65-char version in a scan")


# ================================================================ order

ORDER = {
    "plain": {"lt": [("1.9.0", "1.10.0"), ("0.9.9", "1.0.0")], "eq": []},
    "wren": {
        "lt": [("1.9.0", "1.10.0"), ("1.0.0-rc.1", "1.0.0"), ("1.0.0-alpha", "1.0.0-alpha.1"),
               ("1.0.0-rc", "1.0.0-rc.0"), ("1.0.0-alpha.beta", "1.0.0-alpha.1"), ("1.0.0-0a", "1.0.0-1"),
               ("1.0.0-rc.2", "1.0.0-rc.10"), ("1.0.0-9", "1.0.0-10"), ("1.0.0-Beta", "1.0.0-alpha"),
               ("1.0.0-alpha", "1.0.0-beta"), ("1.0.0-rc.1", "1.0.1-alpha"), ("1.0.0-b", "1.0.0-ba")],
        "eq": [("1.0.0+a", "1.0.0+b"), ("1.0.0-rc.1+x", "1.0.0-rc.1"), ("1.0.0", "1.0.0+0")],
    },
    "heron": {
        "lt": [("1.0.dev0", "1.0a0"), ("1.0a9", "1.0b0"), ("1.0b9", "1.0rc0"), ("1.0rc9", "1.0"), ("1.0", "1.0.post0"),
               ("1.0a2", "1.0a10"), ("1.0.post1", "1.0.post2"), ("1.0.dev1", "1.0.dev2"), ("9.9", "1!0.1"),
               ("1.9", "1.10"), ("1.0.post9", "1.0.1"), ("1.0", "1.0.0.0.1"), ("0.9", "1.0.dev0"),
               ("1!1.0", "2!0.1")],
        "eq": [("1.0", "1.0.0"), ("0!2.0", "2.0"), ("2", "2.0.0.0.0"), ("1.0rc1", "1.0.0rc1")],
    },
    "crane": {
        "lt": [("1.0~rc1", "1.0"), ("1.0", "1.0a"), ("1.0a", "1.0."), ("1.0.", "1.0+"), ("1.0.1", "1.0+dfsg"),
               ("1.9", "1.10"), ("1.0", "1.0-1"), ("1.0~~", "1.0~"), ("9.9", "1:0.1"), ("1.0Z", "1.0a"),
               ("1.0-9", "1.0-10"), ("1.0~rc1-5", "1.0-0"), ("2:0.9~rc1-1", "2:0.9-1"), ("1.0-1", "1.0-1a"),
               ("1.0a", "1.0b"), ("1.0~a", "1.0~b")],
        "eq": [("1.01", "1.1"), ("1.0", "1.0-0"), ("0:1.0", "1.0"), ("1.0-00", "1.0"), ("1.000000001", "1.1")],
    },
}


@probe("S2 Versions", "order per ecosystem (via range bounds)")
def p_order(c):
    """A range needs introduced older than fixed (§3): (older, newer) is 201, (newer, older) and
    (same, same) are 422."""
    reset()
    n = [0]

    def try_range(eco, lo, hi):
        n[0] += 1
        return post(FEED, "/advisories", {"advisory_id": "O%d" % n[0], "ecosystem": eco, "package": "libz",
                                          "ranges": [rng(lo, hi)], "severity": 1, "likelihood": 1, "day": 0})

    for eco, o in ORDER.items():
        for a, b in o["lt"]:
            r1, r2 = try_range(eco, a, b), try_range(eco, b, a)
            c.ok(r1.status == 201 and r2.status == 422, "%s %s < %s" % (eco, a, b), observed=(r1.status, r2.status),
                 expected="(201, 422)")
        for a, b in o["eq"]:
            r1, r2 = try_range(eco, a, b), try_range(eco, b, a)
            c.ok(r1.status == 422 and r2.status == 422, "%s %s same as %s" % (eco, a, b),
                 observed=(r1.status, r2.status), expected="(422, 422)")


# ================================================================ ecosystems and records

@probe("S2 Ecosystems", "field, records, package order")
def p_ecosystems(c):
    reset()
    r = post(FEED, "/releases", {"package": "libz", "version": "1.0.0", "day": 0})
    c.ok(r.status == 201 and r.json == {"release": {"ecosystem": "plain", "package": "libz", "version": "1.0.0", "day": 0}},
         "release without ecosystem is plain, record carries it", observed=r)
    r = post(FEED, "/releases", {"ecosystem": "wren", "package": "libz", "version": "1.0.0", "day": 0})
    c.ok(r.status == 201 and r.json["release"]["ecosystem"] == "wren", "same name+version in wren is another package",
         observed=r)
    r = post(FEED, "/releases", {"ecosystem": "heron", "package": "libz", "version": "2.0", "day": 0})
    c.ok(r.status == 201 and r.json == {"release": {"ecosystem": "heron", "package": "libz", "version": "2.0", "day": 0}},
         "heron release record", observed=r)
    for bad in ["Plain", "npm", "", 1, ["wren"]]:
        c.status(post(FEED, "/releases", {"ecosystem": bad, "package": "x", "version": "1.0.0", "day": 0}), 422,
                 "validation_failed", "release ecosystem %r" % (bad,))
    c.status(post(FEED, "/advisories", {"advisory_id": "Z", "ecosystem": "pip", "package": "x", "ranges": [rng(None, None)],
                                        "severity": 1, "likelihood": 1, "day": 0}), 422, "validation_failed",
             "advisory ecosystem 'pip'")
    c.status(post(SCAN, "/deployments/d1/scans", {"day": 0, "packages": [
        {"ecosystem": "WREN", "package": "libz", "version": "1.0.0"}]}), 422, "validation_failed",
        "scan entry ecosystem 'WREN'")
    r = post(FEED, "/advisories", {"advisory_id": "A1", "ecosystem": "heron", "package": "libz",
                                   "ranges": [rng("1.0", "2.0.0")], "severity": 50, "likelihood": 1, "day": 0})
    c.ok(r.status == 201 and r.json["advisory"]["ecosystem"] == "heron"
         and r.json["advisory"]["ranges"] == [rng("1.0", "2.0.0")], "advisory record: ecosystem, ranges as published",
         observed=r)
    g = get(OPS, "/advisories/A1")
    c.ok(g.status == 200 and g.json == r.json, "GET advisory same record", observed=g)
    r = post(FEED, "/advisories", {"advisory_id": "A0", "package": "libz", "ranges": [rng(None, None)],
                                   "severity": 50, "likelihood": 1, "day": 0})
    c.ok(r.status == 201 and r.json["advisory"]["ecosystem"] == "plain", "advisory default plain", observed=r)
    for e, p, v in [("crane", "zzz", "1.0"), ("crane", "aaa", "1.0"), ("wren", "aaa", "1.0.0")]:
        rel(e, p, v)
    rel(None, "bbb", "1.0.0")
    r = post(SCAN, "/deployments/d1/scans", {"day": 0, "packages": [
        {"ecosystem": "wren", "package": "aaa", "version": "1.0.0+build"},
        {"ecosystem": "crane", "package": "zzz", "version": "1.0"},
        {"package": "bbb", "version": "1.0.0"},
        {"ecosystem": "crane", "package": "aaa", "version": "1.0-0"},
        {"ecosystem": "heron", "package": "libz", "version": "2.0.0"},
        {"ecosystem": "wren", "package": "libz", "version": "1.0.0"},
        {"package": "libz", "version": "1.0.0"}]})
    pk = r.json["deployment"]["packages"] if r.status == 200 else r
    c.ok(r.status == 200 and [(p["ecosystem"], p["package"]) for p in pk] ==
         [("crane", "aaa"), ("crane", "zzz"), ("heron", "libz"), ("plain", "bbb"), ("plain", "libz"),
          ("wren", "aaa"), ("wren", "libz")], "packages ordered by ecosystem then name; same name in 3 ecosystems",
         observed=pk)
    vs = {(p["ecosystem"], p["package"]): p["version"] for p in pk} if r.status == 200 else {}
    c.ok(vs.get(("wren", "aaa")) == "1.0.0+build" and vs.get(("crane", "aaa")) == "1.0-0"
         and vs.get(("heron", "libz")) == "2.0.0", "scan versions kept as the scan wrote them (same version, other text)",
         observed=vs)
    c.status(post(SCAN, "/deployments/d1/scans", {"day": 0, "packages": [
        {"ecosystem": "crane", "package": "aaa", "version": "1.0"},
        {"ecosystem": "crane", "package": "aaa", "version": "1.0"}]}), 422, "validation_failed",
        "same ecosystem+package twice")
    c.status(post(SCAN, "/deployments/d1/scans", {"day": 0, "packages": [
        {"ecosystem": "heron", "package": "libz", "version": "2.1"}]}), 409, "unknown_release", "heron 2.1 not released")
    c.status(post(SCAN, "/deployments/d1/scans", {"day": 0, "packages": [
        {"ecosystem": "crane", "package": "libz", "version": "2.0"}]}), 409, "unknown_release",
        "crane libz never released (heron libz is another package)")
    e = exposures()
    c.ok([(x["deployment_id"], x["advisory_id"], x.get("ecosystem"), x["version"]) for x in e] ==
         [("d1", "A0", "plain", "1.0.0")], "heron A1 [1.0,2.0.0) excludes scanned 2.0.0; plain A0 only hits plain libz",
         observed=e)


@probe("S2 Versions", "same version written differently")
def p_same_version(c):
    reset()
    rel("heron", "libz", "2.0")
    c.status(post(FEED, "/releases", {"ecosystem": "heron", "package": "libz", "version": "2.0.0", "day": 0}), 409,
             "already_released", "heron 2.0.0 after 2.0")
    c.status(post(FEED, "/releases", {"ecosystem": "heron", "package": "libz", "version": "0!2.0", "day": 0}), 409,
             "already_released", "heron 0!2.0 after 2.0")
    rel("wren", "libw", "1.0.0+a")
    c.status(post(FEED, "/releases", {"ecosystem": "wren", "package": "libw", "version": "1.0.0+b", "day": 0}), 409,
             "already_released", "wren build metadata ignored")
    rel("crane", "libc", "1.01")
    c.status(post(FEED, "/releases", {"ecosystem": "crane", "package": "libc", "version": "1.1-0", "day": 0}), 409,
             "already_released", "crane 1.1-0 after 1.01")
    # scan with differently written released version; exposure keeps scan text
    adv("A1", "heron", "libz", [rng("1.0", "2.1")])
    r = post(SCAN, "/deployments/d2/scans", {"day": 0, "packages": [
        {"ecosystem": "heron", "package": "libz", "version": "2.0.0.0"}]})
    c.status(r, 200, what="scan heron 2.0.0.0 when 2.0 released")
    e = exposures()
    c.ok(len(e) == 1 and e[0]["version"] == "2.0.0.0" and e[0]["ecosystem"] == "heron",
         "exposure version as the scan wrote it", observed=e)
    # range membership by order, not text: introduced inclusive with other text
    adv("A2", "heron", "libz", [rng("2.0.0", "3")])
    e = {x["advisory_id"] for x in exposures()}
    c.ok("A2" in e, "2.0.0.0 inside [2.0.0, 3)", observed=e)
    # rule 3: same version is not newer: no upgrade from 2.0.0.0 to 2.0
    rel("heron", "libz", "2.1")
    ups = plan(c, 0, 5, "plan")
    c.ok([(u["deployment_id"], u["ecosystem"], u["package"], u["version"]) for u in ups] ==
         [("d2", "heron", "libz", "2.1")], "upgrade to 2.1 only (2.0 is the same version it runs)", observed=ups)


@probe("S2 Ecosystems", "exposures ecosystem filter")
def p_filter(c):
    reset()
    for e in ECOS:
        v = {"plain": "1.0.0", "wren": "1.0.0", "heron": "1.0", "crane": "1.0"}[e]
        rel(e, "libz", v)
        adv("A-" + e, e, "libz", [rng(None, None)])
    scan("d1", [(e, "libz", {"plain": "1.0.0", "wren": "1.0.0", "heron": "1.0", "crane": "1.0"}[e]) for e in ECOS])
    scan("d3", [("heron", "libz", "1.0")])
    allx = exposures()
    c.ok(len(allx) == 5 and all("ecosystem" in x for x in allx), "5 exposures, each with ecosystem", observed=allx)
    for e in ECOS:
        got = exposures(query="?ecosystem=" + e)
        c.ok(got == [x for x in allx if x["ecosystem"] == e], "?ecosystem=%s" % e, observed=got)
    got = exposures(T1, "?ecosystem=heron")
    c.ok([x["deployment_id"] for x in got] == ["d1"], "team + ecosystem filter", observed=got)
    got = exposures(query="?ecosystem=heron&deployment_id=d3")
    c.ok([x["deployment_id"] for x in got] == ["d3"], "ecosystem + deployment_id", observed=got)
    r = get(OPS, "/exposures?ecosystem=heron&limit=1")
    c.ok(r.status == 200 and len(r.json["exposures"]) == 1 and r.json["has_more"] is True, "ecosystem + limit has_more",
         observed=r)
    r = get(OPS, "/exposures?ecosystem=heron&after=d1/A-heron")
    c.ok(r.status == 200 and [x["deployment_id"] for x in r.json["exposures"]] == ["d3"], "ecosystem + after", observed=r)
    for bad in ["HERON", "pip", "plain,wren", ""]:  # "" per DECISIONS.md #8
        c.status(get(OPS, "/exposures?ecosystem=" + bad), 422, "validation_failed", "?ecosystem=%s" % bad)


# ================================================================ plans and slots

@probe("S2 Plans", "slot sharing and rules 3-4 in slots")
def p_slots(c):
    reset(all_days_fixture(4))
    rel("heron", "libz", "1.0")
    rel("heron", "libz", "2.0")
    adv("A", "heron", "libz", [rng(None, "2.0")])
    for i in (1, 2, 3):
        scan("e%d" % i, [("heron", "libz", "1.0")])
    ups = plan(c, 0, 1, "3 heron deployments, slots 1")
    c.ok(slots_used(ups) <= 1 and len(ups) >= 1, "at most 1 slot used", observed=ups)
    ups = plan(c, 1, 2, "3 heron deployments, slots 2")
    c.ok(sorted(u["deployment_id"] for u in ups) == ["e1", "e2", "e3"] and slots_used(ups) == 1,
         "rule 4: with a free slot every deployment shares the one 2.0 slot", observed=ups)
    # plain does not share
    reset(all_days_fixture(4))
    rel(None, "libz", "1.0.0")
    rel(None, "libz", "2.0.0")
    adv("A", None, "libz", [rng(None, "2.0.0")])
    for i in (1, 2, 3):
        scan("e%d" % i, [("plain", "libz", "1.0.0")])
    ups = plan(c, 0, 2, "3 plain deployments, slots 2")
    c.ok(len(ups) == 2, "plain: one slot each, exactly 2 upgrades", observed=ups)
    # the spec's example: heron 2.0 x3 (1 slot) + heron 2.1 (1) + crane 2.0 (1) = 3 slots
    reset(all_days_fixture(5))
    for v in ("1.0", "2.0", "2.1"):
        rel("heron", "libz", v)
    rel("crane", "libz", "1.0")
    rel("crane", "libz", "2.0")
    adv("H1", "heron", "libz", [rng(None, "2.0")])
    adv("H2", "heron", "libz", [rng("2.0", "2.1")])
    adv("C1", "crane", "libz", [rng(None, "2.0")])
    for i in (1, 2, 3):
        scan("e%d" % i, [("heron", "libz", "1.0")])
    scan("e4", [("heron", "libz", "2.0")])
    scan("e5", [("crane", "libz", "1.0")])
    ups = plan(c, 0, 3, "spec example, slots 3")
    c.ok(len(ups) == 5 and slots_used(ups) <= 3, "all 5 deployments fixed within 3 slots", observed=ups)
    pairs = [(u["deployment_id"], u["ecosystem"], u["package"]) for u in ups]
    c.ok(len(pairs) == len(set(pairs)), "one upgrade per deployment and package", observed=ups)
    # under-filling: closable work worth 4 slots, 3 slots -> exactly 3 used
    reset(all_days_fixture(6))
    rel("heron", "libh", "1.0"); rel("heron", "libh", "2.0")
    rel("crane", "libc", "1.0"); rel("crane", "libc", "2.0")
    rel(None, "libp", "1.0.0"); rel(None, "libp", "2.0.0")
    adv("H", "heron", "libh", [rng(None, "2.0")])
    adv("C", "crane", "libc", [rng(None, "2.0")])
    adv("P", None, "libp", [rng(None, "2.0.0")])
    for i in (1, 2, 3):
        scan("e%d" % i, [("heron", "libh", "1.0")])
    scan("e4", [("crane", "libc", "1.0")])
    scan("e5", [("plain", "libp", "1.0.0")])
    scan("e6", [("plain", "libp", "1.0.0")])
    ups = plan(c, 0, 3, "4 slots of work, slots 3")
    c.ok(slots_used(ups) == 3, "rule 4: exactly 3 slots used", observed=ups)
    ups = plan(c, 1, 10, "4 slots of work, slots 10")
    c.ok(slots_used(ups) == 4 and len(ups) == 6, "everything closable planned with slots to spare", observed=ups)


# ================================================================ yanks

@probe("S2 Yanks", "yank endpoint")
def p_yanks(c):
    reset()
    rel("heron", "libz", "2.0")
    rel(None, "libp", "1.0.0")
    r = post(FEED, "/yanks", {"ecosystem": "heron", "package": "libz", "version": "2.0.0", "day": 9})
    c.ok(r.status == 200 and r.json == {"yank": {"ecosystem": "heron", "package": "libz", "version": "2.0", "day": 9}},
         "200, names the release as released", observed=r)
    c.status(post(FEED, "/yanks", {"ecosystem": "heron", "package": "libz", "version": "2.0", "day": 9}), 409,
             "already_yanked", "again, as released")
    c.status(post(FEED, "/yanks", {"ecosystem": "heron", "package": "libz", "version": "0!2.0.0.0", "day": 9}), 409,
             "already_yanked", "again, written differently")
    r = post(FEED, "/yanks", {"package": "libp", "version": "1.0.0", "day": 9})
    c.ok(r.status == 200 and r.json == {"yank": {"ecosystem": "plain", "package": "libp", "version": "1.0.0", "day": 9}},
         "ecosystem optional, plain", observed=r)
    c.status(post(FEED, "/yanks", {"ecosystem": "heron", "package": "libz", "version": "2.1", "day": 9}), 409,
             "unknown_release", "unreleased version")
    c.status(post(FEED, "/yanks", {"ecosystem": "crane", "package": "libz", "version": "2.0", "day": 9}), 409,
             "unknown_release", "same name in another ecosystem")
    c.status(post(FEED, "/yanks", {"ecosystem": "heron", "package": "libz", "version": "2.0-1", "day": 9}), 422,
             "validation_failed", "version not heron grammar")
    c.status(post(FEED, "/yanks", {"ecosystem": "heron", "package": "libz", "version": "2.0", "day": 9, "x": 1}), 422,
             "validation_failed", "extra field")
    c.status(post(FEED, "/yanks", {"ecosystem": "heron", "package": "libz", "day": 9}), 422, "validation_failed",
             "missing version")
    c.status(post(FEED, "/yanks", {"ecosystem": "bogus", "package": "libz", "version": "2.0", "day": 9}), 422,
             "validation_failed", "bad ecosystem")
    c.status(post(FEED, "/yanks", {"ecosystem": "heron", "package": "libz", "version": "2.0", "day": 9}, key=None), 422,
             "validation_failed", "missing Idempotency-Key")
    for tok, nm in [(OPS, "ops"), (SCAN, "scanner"), (T1, "team")]:
        c.status(post(tok, "/yanks", {"package": "libp", "version": "1.0.0", "day": 9}), 403, "forbidden", nm)
    c.status(req("POST", "/yanks", body={"package": "libp", "version": "1.0.0", "day": 9}, key=new_key()), 401,
             "unauthenticated", "no token")
    rel("heron", "libz", "3.0", day=10)
    c.status(post(FEED, "/yanks", {"ecosystem": "heron", "package": "libz", "version": "3.0", "day": 9}), 409,
             "stale_time", "stale day")
    k = new_key()
    a = post(FEED, "/yanks", {"ecosystem": "heron", "package": "libz", "version": "3", "day": 10}, key=k)
    b = post(FEED, "/yanks", {"ecosystem": "heron", "package": "libz", "version": "3", "day": 10}, key=k)
    c.ok(a.status == 200 and b.status == 200 and a.json == b.json and a.json["yank"]["version"] == "3.0",
         "replay returns the first 200 (not already_yanked)", observed=(a, b))
    c.status(post(SCAN, "/deployments/d1/scans", {"day": 10, "packages": [
        {"ecosystem": "heron", "package": "libz", "version": "2.0"}]}), 200, what="scan may report a yanked release")


@probe("S2 Yanks", "plans never upgrade to a yanked release")
def p_yank_plans(c):
    reset(all_days_fixture(2))
    for v in ("1.0", "2.0", "3.0"):
        rel("heron", "libz", v)
    adv("A", "heron", "libz", [rng(None, "2.0")])
    scan("e1", [("heron", "libz", "1.0")])
    post(FEED, "/yanks", {"ecosystem": "heron", "package": "libz", "version": "2.0", "day": 0})
    ups = plan(c, 0, 5, "2.0 yanked, 3.0 available")
    c.ok([u["version"] for u in ups] == ["3.0"], "upgrade goes to 3.0, never to yanked 2.0", observed=ups)
    post(FEED, "/yanks", {"ecosystem": "heron", "package": "libz", "version": "3.0", "day": 1})
    ups = plan(c, 1, 5, "every closing release yanked")
    c.ok(ups == [], "no upgrade at all", observed=ups)
    # a yank in heron does not hide crane's release of the same name/version
    rel("crane", "libz", "1.0", day=1)
    rel("crane", "libz", "2.0", day=1)
    adv("C", "crane", "libz", [rng(None, "2.0")], day=1)
    scan("e2", [("crane", "libz", "1.0")], day=1)
    ups = plan(c, 2, 5, "crane libz 2.0 not yanked")
    c.ok([(u["deployment_id"], u["ecosystem"], u["version"]) for u in ups] == [("e2", "crane", "2.0")],
         "crane 2.0 still planned", observed=ups)


# ================================================================ freezes

@probe("S2 Freezes", "freeze endpoint")
def p_freezes(c):
    reset()
    r = post(OPS, "/freezes", {"deployment_id": "d1", "from": 12, "until": 15, "day": 10})
    c.ok(r.status == 201 and r.json == {"freeze": {"deployment_id": "d1", "from": 12, "until": 15, "day": 10}},
         "ops freeze 201 shape", observed=r)
    c.status(post(T1, "/freezes", {"deployment_id": "d2", "from": 10, "until": 10, "day": 10}), 201,
             what="team freezes own deployment, from == day == until")
    c.status(post(T1, "/freezes", {"deployment_id": "d3", "from": 10, "until": 11, "day": 10}), 404, "not_found",
             "team freezes another team's deployment")
    c.status(post(OPS, "/freezes", {"deployment_id": "zz", "from": 10, "until": 11, "day": 10}), 404, "not_found",
             "unknown deployment")
    for tok, nm in [(FEED, "feed"), (SCAN, "scanner")]:
        c.status(post(tok, "/freezes", {"deployment_id": "d1", "from": 10, "until": 11, "day": 10}), 403, "forbidden", nm)
    for what, b in [("from < day", {"deployment_id": "d1", "from": 9, "until": 11, "day": 10}),
                    ("until < from", {"deployment_id": "d1", "from": 12, "until": 11, "day": 10}),
                    ("negative", {"deployment_id": "d1", "from": -1, "until": 11, "day": 10}),
                    ("missing until", {"deployment_id": "d1", "from": 12, "day": 10}),
                    ("missing day", {"deployment_id": "d1", "from": 12, "until": 13}),
                    ("from as string", {"deployment_id": "d1", "from": "12", "until": 13, "day": 10}),
                    ("extra field", {"deployment_id": "d1", "from": 12, "until": 13, "day": 10, "x": 1}),
                    ("bad id", {"deployment_id": "d/1", "from": 12, "until": 13, "day": 10})]:
        c.status(post(OPS, "/freezes", b), 422, "validation_failed", what)
    c.status(post(OPS, "/freezes", {"deployment_id": "d1", "from": 12, "until": 13, "day": 10}, key=None), 422,
             "validation_failed", "missing Idempotency-Key")
    c.status(post(OPS, "/freezes", {"deployment_id": "d1", "from": 12, "until": 13, "day": 9}), 409, "stale_time",
             "stale day")
    k = new_key()
    a = post(OPS, "/freezes", {"deployment_id": "d1", "from": 20, "until": 21, "day": 10}, key=k)
    b = post(OPS, "/freezes", {"deployment_id": "d1", "from": 20, "until": 21, "day": 10}, key=k)
    c.ok(a.status == 201 and b.status == 201 and a.json == b.json, "replay same 201", observed=(a, b))
    c.status(post(OPS, "/freezes", {"deployment_id": "d1", "from": 20, "until": 22, "day": 10}, key=k), 409,
             "idempotency_key_reuse", "same key other body")


@probe("S2 Freezes", "plans skip frozen deployments")
def p_freeze_plans(c):
    reset(all_days_fixture(2))
    rel(None, "libz", "1.0.0")
    rel(None, "libz", "2.0.0")
    adv("A", None, "libz", [rng(None, "2.0.0")])
    scan("e1", [("plain", "libz", "1.0.0")])
    scan("e2", [("plain", "libz", "1.0.0")])
    post(OPS, "/freezes", {"deployment_id": "e1", "from": 2, "until": 4, "day": 0})
    post(T1, "/freezes", {"deployment_id": "e1", "from": 6, "until": 6, "day": 0})
    ups = plan(c, 1, 1, "day 1, before the freeze")
    c.ok(len(ups) == 1, "1 upgrade", observed=ups)
    ups = plan(c, 2, 5, "day 2 = from")
    c.ok([u["deployment_id"] for u in ups] == ["e2"], "e1 frozen on its from day", observed=ups)
    ups = plan(c, 4, 5, "day 4 = until")
    c.ok([u["deployment_id"] for u in ups] == ["e2"], "e1 frozen on its until day", observed=ups)
    ups = plan(c, 5, 5, "day 5")
    c.ok("e1" in [u["deployment_id"] for u in ups], "e1 plannable the day after until", observed=ups)
    ups = plan(c, 6, 5, "day 6, second freeze")
    c.ok("e1" not in [u["deployment_id"] for u in ups], "every freeze counts", observed=ups)
    # rule 4: a frozen deployment's slot goes to another
    reset(all_days_fixture(2))
    rel(None, "libz", "1.0.0")
    rel(None, "libz", "2.0.0")
    adv("A", None, "libz", [rng(None, "2.0.0")], severity=100)
    adv("B", None, "libq", [rng(None, "2.0.0")], severity=1)
    rel(None, "libq", "1.0.0")
    rel(None, "libq", "2.0.0")
    scan("e1", [("plain", "libz", "1.0.0")])
    scan("e2", [("plain", "libq", "1.0.0")])
    post(OPS, "/freezes", {"deployment_id": "e1", "from": 0, "until": 0, "day": 0})
    ups = plan(c, 0, 1, "1 slot, high-weight deployment frozen")
    c.ok([u["deployment_id"] for u in ups] == ["e2"], "slot used on the unfrozen deployment", observed=ups)


# ================================================================ stage-1 import

def s1_call(url, *a, **kw):
    old = s1.BASE
    s1.BASE = url
    try:
        return a[0](*a[1:], **kw)
    finally:
        s1.BASE = old


@probe("S2 Upgrades", "import of a stage-1 export")
def p_import_s1(c):
    url1 = ARGS.stage1_url
    if not url1:
        c.ok(False, "not run: pass --stage1-url")
        return
    S = lambda f, *a, **kw: s1_call(url1, f, *a, **kw)
    S(reset)
    S(post, FEED, "/releases", {"package": "libz", "version": "1.0.0", "day": 0})
    S(post, FEED, "/releases", {"package": "libz", "version": "1.2.0", "day": 0})
    S(post, FEED, "/advisories", {"advisory_id": "A1", "package": "libz", "ranges": [rng("1.0.0", "1.2.0")],
                                  "severity": 95, "likelihood": 100, "day": 1})
    S(post, SCAN, "/deployments/d1/scans", {"day": 2, "packages": [{"package": "libz", "version": "1.0.0"}]})
    S(post, OPS, "/tokens", {"team_id": "t1", "token": "t1-s1", "day": 2})
    kp, kr, ks = new_key(), new_key(), new_key()
    p1 = S(post, OPS, "/plans", {"day": 3, "slots": 2}, key=kp)
    r1 = S(post, FEED, "/releases", {"package": "libz", "version": "1.0.0", "day": 3}, key=kr)
    sc1 = S(post, SCAN, "/deployments/d2/scans", {"day": 4, "packages": [{"package": "libz", "version": "1.2.0"}]}, key=ks)
    ex = S(req, "GET", "/_test/export", timeout=30)
    c.status(ex, 200, what="stage-1 export")
    reset()
    rel("heron", "other", "1.0", day=0)
    r = req("POST", "/_test/import", raw=ex.text, timeout=30)
    c.status(r, 204, what="stage-2 imports a stage-1 export")
    d = get(OPS, "/deployments/d1")
    c.ok(d.status == 200 and d.json["deployment"]["packages"] == [{"ecosystem": "plain", "package": "libz",
                                                                    "version": "1.0.0"}],
         "imported packages are plain", observed=d)
    e = exposures()
    c.ok(len(e) == 1 and e[0].get("ecosystem") == "plain" and e[0]["opened_day"] == 2 and e[0]["fix_by"] == 9,
         "imported exposure in plain, same opened_day and fix_by", observed=e)
    a = get(OPS, "/advisories/A1")
    c.ok(a.status == 200 and a.json["advisory"].get("ecosystem") == "plain", "imported advisory in plain", observed=a)
    for k, first, body, path, tok in [(kp, p1, {"day": 3, "slots": 2}, "/plans", OPS),
                                      (kr, r1, {"package": "libz", "version": "1.0.0", "day": 3}, "/releases", FEED),
                                      (ks, sc1, {"day": 4, "packages": [{"package": "libz", "version": "1.2.0"}]},
                                       "/deployments/d2/scans", SCAN)]:
        again = post(tok, path, body, key=k)
        c.ok(again.status == first.status and json.loads(again.text) == json.loads(first.text),
             "stage-1 response on %s repeated exactly (no added ecosystem)" % path, observed=again,
             expected=repr(first))
    c.status(post(FEED, "/releases", {"package": "libz", "version": "1.2.0", "day": 4}), 409, "already_released",
             "stage-1 release known in plain")
    c.status(post(FEED, "/releases", {"package": "libz", "version": "9.0.0", "day": 3}), 409, "stale_time",
             "quarter continues: highest day 4 kept")
    c.status(get("t1-s1", "/deployments/d1"), 200, what="stage-1 rotated token works")
    c.status(get(T1, "/deployments/d1"), 401, "unauthenticated", "stage-1 old token unknown")
    c.status(post(FEED, "/releases", {"ecosystem": "heron", "package": "other", "version": "1.0", "day": 4}), 201,
             what="pre-import stage-2 state replaced")
    c.status(post(OPS, "/plans", {"day": 3, "slots": 1}), 409, "stale_time", "day 3 is stale")
    S(reset)


# ================================================================ main

ARGS = None


def main():
    global ARGS
    ap = argparse.ArgumentParser()
    ap.add_argument("base_url")
    ap.add_argument("--stage1-url", default=None)
    ap.add_argument("-k", default=None)
    ap.add_argument("-q", action="store_true")
    ap.add_argument("--stage4", action="store_true", help="target is stage 4")
    ap.add_argument("--stage3", action="store_true", help="target is stage 3: ignore \"via\" and empty \"requires\"")
    ARGS = ap.parse_args()
    s1.STRIP_S3 = ARGS.stage3 or ARGS.stage4
    s1.STAGE4 = ARGS.stage4
    s1.BASE = ARGS.base_url.rstrip("/")
    if ARGS.stage1_url:
        ARGS.stage1_url = ARGS.stage1_url.rstrip("/")
    import itertools
    import random
    s1._KEYS = itertools.count(random.randint(1, 10 ** 9) * 1000)
    for clause, name, fn in PROBES:
        if ARGS.k and ARGS.k not in clause and ARGS.k not in name:
            continue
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
