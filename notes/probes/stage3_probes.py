"""Stage-3 probes (spec: challenges/exposure/spec/stage-3.md). Stdlib only.

Usage: python stage3_probes.py http://127.0.0.1:8303 [filter]
Row ids refer to notes/stage-3-spec-matrix.md.
"""
import json
import sys
import urllib.parse

sys.argv += [] if len(sys.argv) > 1 else ["http://127.0.0.1:8303"]
import probe_stage1 as p  # noqa: E402

p.BASE = sys.argv[1]
ONLY = sys.argv[2] if len(sys.argv) > 2 else ""
check, expect, post, req, get, OPS, FEED, SCAN, T1, T2 = (
    p.check, p.expect, p.post, p.req, p.get, p.OPS, p.FEED, p.SCAN, p.T1, p.T2)


def R(i, f):
    return {"introduced": i, "fixed": f}


_ABSENT = object()


def rel(pkg, v, *requires, eco="wren", day=0, raw_requires=_ABSENT):
    body = {"ecosystem": eco, "package": pkg, "version": v, "day": day}
    if raw_requires is not _ABSENT:
        body["requires"] = raw_requires
    elif requires:
        body["requires"] = [{"package": q, "range": R(i, f)} for q, i, f in requires]
    return post("/releases", body, FEED)


def adv(aid, pkg, fixed, introduced=None, eco="wren", sev=80, day=0):
    return post("/advisories", {"advisory_id": aid, "ecosystem": eco, "package": pkg,
                                "ranges": [R(introduced, fixed)], "severity": sev,
                                "likelihood": 100, "day": day}, FEED)


def scan(dep, day, eco="wren", **running):
    return post(f"/deployments/{dep}/scans", {"day": day, "packages": [
        {"ecosystem": eco, "package": k, "version": v} for k, v in sorted(running.items())]}, SCAN)


def plan(day, slots):
    return post("/plans", {"day": day, "slots": slots}, OPS)


def q(path, **params):
    return get(path + ("?" + urllib.parse.urlencode(params) if params else ""), OPS)


def vias():
    return {(e["deployment_id"], e["advisory_id"]): e.get("via") for e in q("/exposures", limit=500)[1]["exposures"]}


PROBES = []


def probe(fn):
    PROBES.append(fn)
    return fn


@probe
def requires_validation():
    p.reset()
    js = check("RQ5", "release without requires", rel("libz", "1.0.0"), 201)
    expect("RQ5", "record shows requires []", (js or {}).get("release", {}).get("requires") == [], js)
    js = check("RQ5", "explicit []", rel("libz", "1.0.1", raw_requires=[]), 201)
    expect("RQ5", "echo []", (js or {}).get("release", {}).get("requires") == [], js)
    js = check("RQ4", "requires unreleased package", rel("api", "1.0.0", ("nothere", "1.0.0", None)), 201)
    expect("RQ5", "echo requires as written", (js or {}).get("release", {}).get("requires") == [{"package": "nothere", "range": R("1.0.0", None)}], js)
    js = check("RQ5", "spelling kept in range", rel("api", "1.0.1", ("libz", "1.0.0+b", "2.0.0-rc.1")), 201)
    expect("RQ5", "range text kept", (js or {}).get("release", {}).get("requires", [{}])[0].get("range") == R("1.0.0+b", "2.0.0-rc.1"), js)
    ten = [{"package": f"p{i}", "range": R(None, None)} for i in range(10)]
    check("RQ1", "10 requirements ok", rel("big", "1.0.0", raw_requires=ten), 201)
    check("RQ1", "11 requirements", rel("big", "1.0.1", raw_requires=ten + [{"package": "p10", "range": R(None, None)}]), 422, "validation_failed")
    bads = {
        "null": None, "object": {}, "string": "libz",
        "entry missing range": [{"package": "libz"}],
        "entry missing package": [{"range": R(None, None)}],
        "entry extra field": [{"package": "libz", "range": R(None, None), "x": 1}],
        "range extra field": [{"package": "libz", "range": {"introduced": None, "fixed": None, "x": 1}}],
        "range missing fixed": [{"package": "libz", "range": {"introduced": None}}],
        "range not object": [{"package": "libz", "range": "1.0.0"}],
        "own package": [{"package": "app", "range": R(None, None)}],
        "same package twice": [{"package": "libz", "range": R(None, "1.0.0")}, {"package": "libz", "range": R("2.0.0", None)}],
        "bad name": [{"package": "Libz", "range": R(None, None)}],
        "ecosystem field in entry": [{"ecosystem": "wren", "package": "libz", "range": R(None, None)}],
        "heron-only bound in wren": [{"package": "libz", "range": R("1!1.0", None)}],
        "introduced == fixed": [{"package": "libz", "range": R("1.0.0", "1.0.0")}],
        "introduced == fixed other spelling": [{"package": "libz", "range": R("1.0.0", "1.0.0+b")}],
        "introduced > fixed": [{"package": "libz", "range": R("2.0.0", "1.0.0")}],
        "version non-string": [{"package": "libz", "range": R(["1"], None)}],
    }
    for name, value in bads.items():
        check("RQ1-3", f"requires {name}", rel("app", "1.0.0", raw_requires=value), 422, "validation_failed")
    check("RQ3", "crane order range ok (1.0~rc1 < 1.0)", rel("capp", "1.0", eco="crane", raw_requires=[{"package": "clib", "range": R("1.0~rc1", "1.0")}]), 201)
    check("RQ3", "crane reversed (1.0 then 1.0~rc1)", rel("capp", "1.1", eco="crane", raw_requires=[{"package": "clib", "range": R("1.0", "1.0~rc1")}]), 422, "validation_failed")
    check("RQ5", "re-release same version different requires -> already_released", rel("api", "1.0.0+z", ("libz", None, None)), 409, "already_released")


@probe
def via():
    p.reset()
    for pk in ("d", "b", "c", "x", "app", "solo", "cy1", "cy2", "t", "libz", "api"):
        pass
    rel("d", "1.0.0")
    rel("b", "1.0.0", ("d", None, None))
    rel("c", "1.0.0", ("d", None, None))
    rel("app", "1.0.0", ("b", None, None), ("c", None, None))
    rel("x", "1.0.0", ("d", None, None), ("ghost", None, None))
    rel("solo", "1.0.0")
    for a, pk in (("AD", "d"), ("AB", "b"), ("AAPP", "app"), ("ASOLO", "solo")):
        adv(a, pk, None)
    scan("d1", 0, d="1.0.0", b="1.0.0", c="1.0.0", app="1.0.0", x="1.0.0", solo="1.0.0")
    v = vias()
    expect("V2", "diamond: d via [app, x]", v.get(("d1", "AD")) == ["app", "x"], v)
    expect("V2", "b via [app]", v.get(("d1", "AB")) == ["app"], v)
    expect("V2", "top-level includes itself: app via [app]", v.get(("d1", "AAPP")) == ["app"], v)
    expect("V3", "requirement on unrun ghost ignored; solo via [solo]", v.get(("d1", "ASOLO")) == ["solo"], v)
    # cycles
    rel("cy1", "1.0.0", ("cy2", None, None))
    rel("cy2", "1.0.0", ("cy1", None, None))
    rel("t", "1.0.0", ("cy1", None, None))
    adv("ACY", "cy2", None)
    scan("d2", 0, cy1="1.0.0", cy2="1.0.0")
    v = vias()
    expect("V5", "pure cycle -> via [] (DECISIONS 12)", v.get(("d2", "ACY")) == [], v)
    scan("d2", 1, cy1="1.0.0", cy2="1.0.0", t="1.0.0")
    v = vias()
    expect("V5", "cycle reached from top t -> [t]", v.get(("d2", "ACY")) == ["t"], v)
    # non-holding requirement still an edge
    rel("libz", "1.0.0", day=1); rel("libz", "2.5.0", day=1)
    rel("api", "1.0.0", ("libz", "2.0.0", "3.0.0"), day=1)
    adv("AZ", "libz", "9.0.0", day=1)
    scan("d3", 1, libz="1.0.0", api="1.0.0")
    v = vias()
    expect("V4", "broken requirement still makes libz non-top-level: via [api]", v.get(("d3", "AZ")) == ["api"], v)
    # requirements come from the release that matches the scanned version by order (any spelling)
    scan("d3", 2, **{"libz": "1.0.0", "api": "1.0.0+build"})
    v = vias()
    expect("RQ6", "scan api 1.0.0+build uses release 1.0.0's requires", v.get(("d3", "AZ")) == ["api"], v)
    scan("d3", 3, libz="1.0.0")
    v = vias()
    expect("V6", "after scan dropping api: libz via [libz]", v.get(("d3", "AZ")) == ["libz"], v)
    # via in other ecosystem names (names only)
    rel("hlib", "1.0", eco="heron", day=3); rel("happ", "1.0", ("hlib", None, None), eco="heron", day=3)
    adv("AH", "hlib", None, eco="heron", day=3)
    scan("d10", 3, eco="heron", hlib="1.0", happ="1.0")
    v = vias()
    expect("V6", "heron via names only", v.get(("d10", "AH")) == ["happ"], v)
    # many tops sorted, no repeats
    rel("zz", "1.0.0", ("d", None, None), day=3); rel("aa", "1.0.0", ("b", None, None), day=3)
    scan("d1", 3, d="1.0.0", b="1.0.0", c="1.0.0", app="1.0.0", x="1.0.0", zz="1.0.0", aa="1.0.0")
    v = vias()
    expect("V2", "d via [aa, app, x, zz] sorted no repeats", v.get(("d1", "AD")) == ["aa", "app", "x", "zz"], v)


def spec_example(eco, deps, worker=True):
    """libz/api/worker at 1.0.0 on `deps`; returns nothing."""
    rel("libz", "1.0.0", eco=eco); rel("libz", "1.1.0", eco=eco); rel("libz", "2.0.0", eco=eco)
    rel("api", "1.0.0", ("libz", None, "1.1.0"), eco=eco)
    rel("api", "2.0.0", ("libz", "1.1.0", None), eco=eco)
    rel("worker", "1.0.0", ("libz", None, "1.1.0"), eco=eco)
    rel("worker", "2.0.0", ("libz", "1.1.0", "2.0.0"), eco=eco)
    adv("A1", "libz", "1.1.0", eco=eco, sev=90)
    run = {"libz": "1.0.0", "api": "1.0.0"}
    if worker:
        run["worker"] = "1.0.0"
    for d in deps:
        scan(d, 0, eco=eco, **run)


@probe
def rules_3_4():
    for eco in ("plain", "wren"):
        p.reset(); spec_example(eco, ["d3"])
        js = check("P4", f"{eco} spec example slots 3", plan(0, 3), 201)
        ups = sorted((u["package"], u["version"]) for u in (js or {}).get("plan", {}).get("upgrades", []))
        expect("P4", f"{eco}: libz 1.1.0 + api 2.0.0 + worker 2.0.0", ups == [("api", "2.0.0"), ("libz", "1.1.0"), ("worker", "2.0.0")], ups)
        p.reset(); spec_example(eco, ["d3"])
        js = check("P4", f"{eco} spec example slots 2", plan(0, 2), 201)
        expect("P4", f"{eco}: with 2 slots no set fits -> no upgrade", js and js["plan"]["upgrades"] == [], js)
        p.reset(); spec_example(eco, ["d3"])
        js = check("P4b", f"{eco} slots 10", plan(0, 10), 201)
        ups = sorted((u["package"], u["version"]) for u in (js or {}).get("plan", {}).get("upgrades", []))
        expect("P4b", f"{eco}: never libz 2.0.0 with worker 2.0.0", ups == [("api", "2.0.0"), ("libz", "1.1.0"), ("worker", "2.0.0")], ups)
    # without worker: libz + api, 2 slots
    p.reset(); spec_example("plain", ["d3"], worker=False)
    js = check("P4", "no worker, slots 2", plan(0, 2), 201)
    ups = {u["package"]: u["version"] for u in (js or {}).get("plan", {}).get("upgrades", [])}
    expect("P4", "libz (1.1.0 or 2.0.0) + api 2.0.0", ups.get("api") == "2.0.0" and ups.get("libz") in ("1.1.0", "2.0.0") and len(ups) == 2, ups)
    p.reset(); spec_example("plain", ["d3"], worker=False)
    js = check("P4", "no worker, slots 1", plan(0, 1), 201)
    expect("P4", "slots 1: nothing fits", js and js["plan"]["upgrades"] == [], js)
    # shared slots: wren on d3 and d10, 3 slots: both sets fit in the same 3 slots
    p.reset(); spec_example("wren", ["d3", "d10"])
    js = check("P4c", "wren two deployments slots 3", plan(0, 3), 201)
    ups = (js or {}).get("plan", {}).get("upgrades", [])
    expect("P4c", "<= 3 slots", len({(u["package"], u["version"]) for u in ups}) <= 3, ups)
    expect("P4c", "QUALITY: both deployments' sets share the 3 slots", sorted({u["deployment_id"] for u in ups}) == ["d10", "d3"] and len(ups) == 6, ups)
    p.reset(); spec_example("plain", ["d3", "d10"])
    js = check("P4c", "plain two deployments slots 5", plan(0, 5), 201)
    ups = (js or {}).get("plan", {}).get("upgrades", [])
    expect("P4c", "plain: one set of 3 (5 slots can't hold two)", len(ups) == 3 and len({u["deployment_id"] for u in ups}) == 1, ups)
    p.reset(); spec_example("plain", ["d3", "d10"])
    js = check("P4c", "plain two deployments slots 6", plan(0, 6), 201)
    expect("P4c", "plain slots 6: both sets", js and len(js["plan"]["upgrades"]) == 6, js)
    # P3b: untouched broken requirement does not block
    p.reset()
    rel("foo", "1.0.0", ("bar", "2.0.0", "3.0.0")); rel("bar", "1.0.0")
    rel("libz", "1.0.0"); rel("libz", "1.1.0")
    adv("A1", "libz", "1.1.0")
    scan("d3", 0, foo="1.0.0", bar="1.0.0", libz="1.0.0")
    js = check("P3b", "plan with an untouched broken requirement", plan(0, 1), 201)
    expect("P3b", "libz upgraded anyway (DECISIONS 11)", js and [(u["package"], u["version"]) for u in js["plan"]["upgrades"]] == [("libz", "1.1.0")], js)
    # P3: new release requires a package the deployment does not run
    p.reset()
    rel("libz", "1.0.0"); rel("libz", "1.1.0", ("zlib", None, None)); rel("libz", "1.2.0")
    adv("A1", "libz", "1.1.0")
    scan("d3", 0, libz="1.0.0")
    js = check("P3", "plan where 1.1.0 needs unrun zlib", plan(0, 1), 201)
    expect("P3", "targets 1.2.0 (1.1.0 breaks its own requirement)", js and [u["version"] for u in js["plan"]["upgrades"]] == ["1.2.0"], js)
    # P3: dependant's requirement on upgraded package
    p.reset()
    rel("libz", "1.0.0"); rel("libz", "1.1.0"); rel("libz", "3.0.0")
    rel("api", "1.0.0", ("libz", None, "2.0.0"))
    adv("A1", "libz", "1.1.0")
    scan("d3", 0, libz="1.0.0", api="1.0.0")
    js = check("P3", "dependant limits target", plan(0, 1), 201)
    expect("P3", "libz 1.1.0, never 3.0.0", js and [u["version"] for u in js["plan"]["upgrades"]] == ["1.1.0"], js)
    # rule 4 with set that needs an upgrade of a package with no exposure, plus a slot elsewhere
    p.reset(); spec_example("plain", ["d3"])
    rel("other", "1.0.0", eco="plain"); rel("other", "1.1.0", eco="plain")
    adv("AO", "other", "1.1.0", eco="plain", sev=10)
    scan("d10", 0, eco="plain", other="1.0.0")
    js = check("P4", "slots 4: set of 3 + other", plan(0, 4), 201)
    expect("P4", "uses 4 slots", js and len(js["plan"]["upgrades"]) == 4, js)


@probe
def as_of():
    """Record live reads at the end of each day, then compare as_of reads for every day."""
    p.reset()
    snaps = {}
    views = [("/exposures", {"limit": 500}), ("/exposures", {"ecosystem": "wren"}),
             ("/exposures", {"deployment_id": "d3"}), ("/exposures", {"limit": 2}),
             ("/summary", {})] + [(f"/deployments/{d}", {}) for d in ("d1", "d2", "d3", "d10")]
    team_views = [("/exposures", {}, T1)]

    def snap(day):
        snaps[day] = {(path, json.dumps(params, sort_keys=True), tok): get(path + ("?" + urllib.parse.urlencode(params) if params else ""), tok)
                      for path, params, tok in [(a, b, OPS) for a, b in views] + team_views}

    script = {
        0: lambda: (rel("libz", "1.0.0"), rel("libz", "1.1.0"), rel("api", "1.0.0", ("libz", None, "2.0.0")),
                    rel("old", "1.0.0", eco="plain"), rel("old", "2.0.0", eco="plain"),
                    adv("A1", "libz", "1.1.0", sev=95), adv("AP", "old", "2.0.0", eco="plain", sev=40),
                    scan("d3", 0, libz="1.0.0", api="1.0.0"), scan("d1", 0, eco="plain", old="1.0.0")),
        1: lambda: (scan("d2", 1, libz="1.0.0"), post("/deployments/d3/changes", {"day": 1, "criticality": 5}, OPS)),
        2: lambda: (post("/advisories/A1/exploited", {"day": 2}, FEED),),
        3: lambda: (scan("d2", 3, libz="1.1.0"), scan("d2", 3, libz="1.0.0"),     # two scans same day: second wins
                    post("/deployments/d3/changes", {"day": 3, "windows": [1, 2]}, OPS)),
        4: lambda: (plan(4, 2),),
        5: lambda: (scan("d3", 5, libz="1.0.0"), post("/freezes", {"deployment_id": "d1", "from": 6, "until": 7, "day": 5}, OPS)),
        6: lambda: (post("/tokens", {"team_id": "t1", "token": "t1-new", "day": 6}, OPS),),
        7: lambda: (rel("libz", "1.2.0", day=7), post("/yanks", {"ecosystem": "wren", "package": "libz", "version": "1.1.0", "day": 7}, FEED)),
        8: lambda: (scan("d10", 8, libz="1.0.0"), scan("d3", 8)),
        9: lambda: (post("/deployments/d10/changes", {"day": 9, "criticality": 1, "windows": [2]}, OPS),),
        10: lambda: (rel("libz", "1.3.0", day=10),),
        11: lambda: (rel("libz", "1.4.0", day=11),),
        12: lambda: (rel("libz", "1.5.0", day=12),),
        13: lambda: (scan("d2", 13, libz="1.2.0"),),
    }
    for day in range(14):
        results = script[day]()
        bad = [r for r in results if r[0] >= 300]
        expect("AO4", f"day {day} script requests accepted", not bad, bad)
        if day == 6:
            team_views[0] = ("/exposures", {}, "t1-new")
        snap(day)
    for day in range(14):
        for (path, params_s, tok), (s, live) in snaps[day].items():
            params = json.loads(params_s)
            params["as_of"] = day
            tok_now = "t1-new" if tok in (T1, "t1-new") else tok
            s2, past = get(path + "?" + urllib.parse.urlencode(params), tok_now)
            expect("AO4-7", f"as_of={day} {path} {params_s} {'team' if tok_now != OPS else 'ops'}", (s2, past) == (s, live), f"live {json.dumps(live)[:250]} / as_of {s2} {json.dumps(past)[:250]}")
    hi = 13
    for bad in (-1, hi + 1, "1.5", "abc", "", "01x", "1e1"):
        check("AO2", f"exposures as_of={bad!r}", q("/exposures", as_of=bad), 422, "validation_failed")
        check("AO2", f"summary as_of={bad!r}", q("/summary", as_of=bad), 422, "validation_failed")
        check("AO2", f"deployment as_of={bad!r}", q("/deployments/d1", as_of=bad), 422, "validation_failed")
    check("AO3", "unknown deployment + bad as_of -> 404", q("/deployments/zz", as_of="bad"), 404, "not_found")
    check("AO3", "team other's deployment + bad as_of -> 404", get("/deployments/d2?as_of=bad", "t1-new"), 404, "not_found")
    check("AO3", "exposures unknown deployment_id + bad as_of -> 404", q("/exposures", deployment_id="zz", as_of="x"), 404, "not_found")
    check("AO2", "as_of 0 ok", q("/summary", as_of=0), 200)
    check("AO2", "as_of = highest ok", q("/summary", as_of=hi), 200)
    js = q("/summary", as_of=0)[1]
    expect("AO5", "summary as_of day field", js.get("day") == 0, js)
    check("AO7", "feed cannot read summary as_of", get("/summary?as_of=0", FEED), 403, "forbidden")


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
