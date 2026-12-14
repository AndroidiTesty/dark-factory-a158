"""Stage-2 probes (spec: challenges/exposure/spec/stage-2.md). Stdlib only.

Usage: python stage2_probes.py http://127.0.0.1:8203 [filter]
Row ids refer to notes/stage-2-spec-matrix.md.
"""
import json
import sys

sys.argv += [] if len(sys.argv) > 1 else ["http://127.0.0.1:8203"]
import probe_stage1 as p  # noqa: E402
from stage2_corpus import INVALID, ORDERED, SAME, VALID  # noqa: E402

p.BASE = sys.argv[1]
ONLY = sys.argv[2] if len(sys.argv) > 2 else ""
check, expect, post, req, get, OPS, FEED, SCAN, T1, T2 = (
    p.check, p.expect, p.post, p.req, p.get, p.OPS, p.FEED, p.SCAN, p.T1, p.T2)
ECOS = ("plain", "wren", "heron", "crane")


def rel(eco, pkg, v, day=0):
    body = {"package": pkg, "version": v, "day": day}
    if eco is not None:
        body["ecosystem"] = eco
    return post("/releases", body, FEED)


def adv(aid, eco, pkg, ranges, sev=50, day=0, lik=100):
    body = {"advisory_id": aid, "package": pkg, "ranges": ranges, "severity": sev,
            "likelihood": lik, "day": day}
    if eco is not None:
        body["ecosystem"] = eco
    return post("/advisories", body, FEED)


def scan(dep, day, *entries):
    pk = []
    for e in entries:
        eco, pkg, v = e
        d = {"package": pkg, "version": v}
        if eco is not None:
            d["ecosystem"] = eco
        pk.append(d)
    return post(f"/deployments/{dep}/scans", {"day": day, "packages": pk}, SCAN)


def yank(eco, pkg, v, day=0, token=FEED):
    body = {"package": pkg, "version": v, "day": day}
    if eco is not None:
        body["ecosystem"] = eco
    return post("/yanks", body, token)


def freeze(dep, frm, until, day=0, token=OPS):
    return post("/freezes", {"deployment_id": dep, "from": frm, "until": until, "day": day}, token)


def plan(day, slots):
    return post("/plans", {"day": day, "slots": slots}, OPS)


def exposures(q="", token=OPS):
    return get("/exposures" + q, token)


def slots_taken(upgrades):
    """Slot cost as the stage-2 spec counts it. Groups non-plain upgrades by exact text; the
    probe scenarios release each version once, so text equality is version equality."""
    groups = {(u["ecosystem"], u["package"], u["version"]) for u in upgrades if u["ecosystem"] != "plain"}
    return len(groups) + sum(u["ecosystem"] == "plain" for u in upgrades)


PROBES = []


def probe(fn):
    PROBES.append(fn)
    return fn


@probe
def corpus_validity():
    for eco in ECOS:
        p.reset()
        for i, v in enumerate(VALID[eco]):
            check("VE1", f"{eco} valid release {v!r}", rel(eco, f"v{i}", v), 201)
        for v in INVALID[eco]:
            check("VE1", f"{eco} invalid release {v!r}", rel(eco, "bad", v), 422, "validation_failed")
        rel(eco, "r", VALID[eco][0])
        for v in INVALID[eco][:6]:
            check("VE1", f"{eco} invalid range bound {v!r}", adv("X", eco, "r", [{"introduced": None, "fixed": v}]), 422, "validation_failed")
            check("VE1", f"{eco} invalid scan version {v!r}", scan("d1", 0, (eco, "r", v)), 422, "validation_failed")
            check("VE1", f"{eco} invalid yank version {v!r}", yank(eco, "r", v), 422, "validation_failed")
    p.reset()
    long_ok = "1.0.0+" + "a" * 58
    check("VE2", "wren 64 chars ok", rel("wren", "l", long_ok), 201)
    check("VE2", "wren 65 chars 422", rel("wren", "l", "1.0.1+" + "a" * 59), 422, "validation_failed")
    check("VE2", "crane 65 chars 422", rel("crane", "l", "1." + "a" * 63), 422, "validation_failed")
    check("VE3", "heron-only text in crane range", adv("X1", "crane", "l", [{"introduced": None, "fixed": "1!2.0"}]), 422, "validation_failed")
    check("VE3", "wren-only text in heron range", adv("X2", "heron", "l", [{"introduced": "1.0.0-rc.1", "fixed": None}]), 422, "validation_failed")
    check("VE3", "crane text in plain (no ecosystem) range", adv("X3", None, "l", [{"introduced": "1.0-1", "fixed": None}]), 422, "validation_failed")


@probe
def corpus_order():
    for eco in ECOS:
        p.reset()
        vs = ORDERED[eco]
        pairs = list(zip(vs, vs[1:]))
        lows, highs = [], []
        for i, (a, b) in enumerate(pairs):
            pkg = f"o{i:02d}"
            rel(eco, pkg, a)
            rel(eco, pkg, b)
            s, js = adv(f"O{i:02d}", eco, pkg, [{"introduced": a, "fixed": b}])
            if s != 201:
                expect("VE4", f"{eco} range [{a}, {b}) accepted", False, (s, js))
            check("VE3", f"{eco} reversed range [{b}, {a}) 422", adv(f"R{i:02d}", eco, pkg, [{"introduced": b, "fixed": a}]), 422, "validation_failed")
            lows.append((eco, pkg, a))
            highs.append((eco, pkg, b))
        # at most 30 packages per scan: split
        for chunk in range(0, len(lows), 25):
            check("VE4", f"{eco} scan lows {chunk}", scan("d3" if chunk == 0 else "d10", 0, *lows[chunk:chunk + 25]), 200)
        got = {e["advisory_id"] for e in exposures("?limit=500")[1]["exposures"]}
        for i, (a, b) in enumerate(pairs):
            expect("VE4", f"{eco} {a} < {b}: {a} inside [{a}, {b})", f"O{i:02d}" in got, sorted(got))
        for chunk in range(0, len(highs), 25):
            scan("d3" if chunk == 0 else "d10", 0, *highs[chunk:chunk + 25])
        left = exposures("?limit=500")[1]["exposures"]
        for i, (a, b) in enumerate(pairs):
            expect("VE4", f"{eco} {a} < {b}: {b} outside [{a}, {b})", all(e["advisory_id"] != f"O{i:02d}" for e in left), left[:3])


@probe
def same_versions():
    for eco in ECOS:
        for i, (a, b) in enumerate(SAME[eco]):
            p.reset()
            check("VE5", f"{eco} release {a}", rel(eco, "s", a), 201)
            check("VE5", f"{eco} re-release {b} (same as {a}) -> already_released", rel(eco, "s", b), 409, "already_released")
            check("VE3", f"{eco} range [{a}, {b}) equal bounds -> 422", adv("E", eco, "s", [{"introduced": a, "fixed": b}]), 422, "validation_failed")
            check("VE5", f"{eco} advisory [{b}, null)", adv("A", eco, "s", [{"introduced": b, "fixed": None}]), 201)
            js = check("VE5", f"{eco} scan {b} (released as {a})", scan("d1", 0, (eco, "s", b)), 200)
            pk = (js or {}).get("deployment", {}).get("packages", [])
            expect("VE6", f"{eco} deployment keeps scanned text {b}", [x.get("version") for x in pk] == [b], pk)
            ex = exposures()[1]["exposures"]
            expect("VE5", f"{eco} {b} inside [{b}, null) -> exposed, version text {b}", len(ex) == 1 and ex[0]["version"] == b, ex)
            js = check("Y1", f"{eco} yank via {b}", yank(eco, "s", b), 200)
            expect("Y1", f"{eco} yank answer names release as released ({a})", (js or {}).get("yank", {}).get("version") == a, js)
            check("Y2", f"{eco} yank again via {a} -> already_yanked", yank(eco, "s", a), 409, "already_yanked")
            ga = get("/advisories/A", OPS)[1]
            expect("VE6", f"{eco} advisory keeps range text", ga["advisory"]["ranges"] == [{"introduced": b, "fixed": None}], ga)


@probe
def ecosystems():
    p.reset()
    js = check("EC2", "release without ecosystem", rel(None, "libz", "1.0.0"), 201)
    expect("EC2", "release record ecosystem plain", js == {"release": {"ecosystem": "plain", "package": "libz", "version": "1.0.0", "day": 0}}, js)
    js = check("EC1", "same name in heron", rel("heron", "libz", "1.0.0"), 201)
    expect("EC4", "heron release echo", (js or {}).get("release", {}).get("ecosystem") == "heron", js)
    check("EC1", "crane libz 1.0.0 not released yet -> scan unknown_release", scan("d1", 0, ("crane", "libz", "1.0.0")), 409, "unknown_release")
    for bad in ("pip", "", "Plain", None, 1, "plain "):
        body = {"ecosystem": bad, "package": "libz", "version": "1.0.0", "day": 0}
        check("EC3", f"release ecosystem {bad!r}", post("/releases", body, FEED), 422, "validation_failed")
        check("EC3", f"advisory ecosystem {bad!r}", post("/advisories", {"advisory_id": "Q", "ecosystem": bad, "package": "libz", "ranges": [{"introduced": None, "fixed": None}], "severity": 1, "likelihood": 1, "day": 0}, FEED), 422, "validation_failed")
        check("EC3", f"scan entry ecosystem {bad!r}", post("/deployments/d1/scans", {"day": 0, "packages": [{"ecosystem": bad, "package": "libz", "version": "1.0.0"}]}, SCAN), 422, "validation_failed")
        check("EC3", f"yank ecosystem {bad!r}", post("/yanks", body, FEED), 422, "validation_failed")
    js = check("EC4", "heron advisory", adv("AH", "heron", "libz", [{"introduced": None, "fixed": None}]), 201)
    expect("EC4", "advisory echo ecosystem", (js or {}).get("advisory", {}).get("ecosystem") == "heron", js)
    js = check("EC2", "plain advisory without ecosystem", adv("AP", None, "libz", [{"introduced": None, "fixed": None}], sev=90), 201)
    expect("EC2", "advisory record ecosystem plain", (js or {}).get("advisory", {}).get("ecosystem") == "plain", js)
    js = check("EC4", "exploited answer", post("/advisories/AH/exploited", {"day": 0}, FEED), 200)
    expect("EC4", "exploited answer has ecosystem", (js or {}).get("advisory", {}).get("ecosystem") == "heron", js)
    expect("EC4", "GET advisory has ecosystem", get("/advisories/AH", OPS)[1].get("advisory", {}).get("ecosystem") == "heron")
    # packages order: ecosystem then name
    for eco, pkg in (("wren", "aaa"), ("crane", "zzz"), ("plain", "mmm"), ("crane", "aaa"), ("heron", "bbb")):
        rel(eco, pkg, "1.0.0" if eco in ("wren", "plain") else "1.0")
    js = check("EC5", "scan mixed", scan("d1", 0, ("wren", "aaa", "1.0.0"), ("heron", "libz", "1.0.0"), ("plain", "mmm", "1.0.0"), ("crane", "zzz", "1.0"), (None, "libz", "1.0.0"), ("crane", "aaa", "1.0"), ("heron", "bbb", "1.0")), 200)
    order = [(x["ecosystem"], x["package"]) for x in (js or {}).get("deployment", {}).get("packages", [])]
    want = [("crane", "aaa"), ("crane", "zzz"), ("heron", "bbb"), ("heron", "libz"), ("plain", "libz"), ("plain", "mmm"), ("wren", "aaa")]
    expect("EC5", "packages ordered by ecosystem then name", order == want, order)
    check("EC1", "plain libz and heron libz both run -> no dup error", scan("d2", 0, (None, "libz", "1.0.0"), ("heron", "libz", "1.0.0")), 200)
    check("EC1", "same package listed twice (plain implicit + explicit) -> 422", scan("d3", 0, (None, "libz", "1.0.0"), ("plain", "libz", "1.0.0")), 422, "validation_failed")
    ex = exposures("?limit=500")[1]["exposures"]
    got = sorted((e["deployment_id"], e["advisory_id"], e["ecosystem"]) for e in ex)
    expect("EC1", "exposures per ecosystem", got == [("d1", "AH", "heron"), ("d1", "AP", "plain"), ("d2", "AH", "heron"), ("d2", "AP", "plain")], got)
    js = check("EC6", "filter heron", exposures("?ecosystem=heron"), 200)
    expect("EC6", "heron only", js and {e["ecosystem"] for e in js["exposures"]} == {"heron"} and len(js["exposures"]) == 2, js)
    js = check("EC6", "filter wren (none)", exposures("?ecosystem=wren"), 200)
    expect("EC6", "wren empty", js == {"exposures": [], "has_more": False}, js)
    js = check("EC6", "filter + deployment_id + limit", exposures("?ecosystem=plain&deployment_id=d2&limit=1"), 200)
    expect("EC6", "one row d2/AP, no more", js and [(e["deployment_id"], e["advisory_id"]) for e in js["exposures"]] == [("d2", "AP")] and js["has_more"] is False, js)
    js = check("EC6", "filter + after", exposures("?ecosystem=heron&after=d1/AH"), 200)
    expect("EC6", "after within filter", js and [(e["deployment_id"]) for e in js["exposures"]] == ["d2"], js)
    for bad in ("pip", "", "Heron", "heron,plain"):
        check("EC6", f"filter ecosystem={bad!r}", exposures(f"?ecosystem={bad}"), 422, "validation_failed")
    js = check("EC6", "team t2 filter heron", exposures("?ecosystem=heron", T2), 200)
    expect("EC6", "team sees own only", js and [e["deployment_id"] for e in js["exposures"]] == ["d2"], js)


@probe
def slots():
    p.reset()
    rel("heron", "libz", "1.0"); rel("heron", "libz", "2.0"); rel("heron", "libz", "3.0")
    rel("crane", "libq", "1.0-1"); rel("crane", "libq", "1.0-2")
    rel(None, "libp", "1.0.0"); rel(None, "libp", "1.1.0")
    adv("AZ", "heron", "libz", [{"introduced": None, "fixed": "2.0"}], sev=90)
    adv("AQ", "crane", "libq", [{"introduced": None, "fixed": "1.0-2"}], sev=60)
    adv("AP", None, "libp", [{"introduced": None, "fixed": "1.1.0"}], sev=70)
    for d in ("d1", "d2", "d3"):
        scan(d, 0, ("heron", "libz", "1.0"), (None, "libp", "1.0.0"))
    scan("d10", 0, ("crane", "libq", "1.0-1"), (None, "libp", "1.0.0"))
    # day 0, all four deployments windowed. Closing upgrades: heron libz x3 (shareable), plain libp x4, crane libq x1.
    js = check("PL1", "plan day 0 slots 3", plan(0, 3), 201)
    ups = (js or {}).get("plan", {}).get("upgrades", [])
    expect("PL1", "upgrades carry ecosystem", all("ecosystem" in u for u in ups), ups)
    taken = slots_taken(ups) if all("ecosystem" in u for u in ups) else 99
    expect("PL3", "takes exactly 3 slots (more closing upgrades remain)", taken == 3, ups)
    pairs = [(u["deployment_id"], u["ecosystem"], u["package"]) for u in ups]
    expect("R3", "one per deployment+package", len(pairs) == len(set(pairs)), ups)
    heron = [u for u in ups if u["ecosystem"] == "heron"]
    if heron:
        # rule 4 can't force joining a shared version when slots are full, but a shared heron slot
        # with fewer than 3 heron deployments while slots remain would be visible below.
        pass
    p.reset()
    rel(None, "libp", "1.0.0"); rel(None, "libp", "1.1.0")
    adv("AP", None, "libp", [{"introduced": None, "fixed": "1.1.0"}], sev=70)
    scan("d1", 0, (None, "libp", "1.0.0")); scan("d3", 0, (None, "libp", "1.0.0"))
    js = check("PL2", "plain: slots 1", plan(0, 1), 201)
    expect("PL2", "plain upgrades take a slot each -> 1 upgrade", js and len(js["plan"]["upgrades"]) == 1, js)
    p.reset()
    rel("wren", "w", "1.0.0"); rel("wren", "w", "1.1.0")
    adv("AW", "wren", "w", [{"introduced": None, "fixed": "1.1.0"}], sev=10)
    for d in ("d1", "d2", "d3", "d10"):
        scan(d, 0, ("wren", "w", "1.0.0"))
    js = check("PL3", "wren 4 deps slots 1", plan(0, 1), 201)
    ups = (js or {}).get("plan", {}).get("upgrades", [])
    expect("PL3", "<= 1 slot", slots_taken(ups) <= 1, ups)
    expect("PL1", "QUALITY (not a rule): all 4 deployments share the one slot", len(ups) == 4, ups)
    js = check("PL3", "wren slots 5 day 1 (only d3, d10 windowed)", plan(1, 5), 201)
    ups = (js or {}).get("plan", {}).get("upgrades", [])
    expect("PL3", "d3 and d10 upgraded", sorted(u["deployment_id"] for u in ups) == ["d10", "d3"], ups)
    # same version written differently on two deployments shares the slot
    p.reset()
    rel("heron", "h", "1.0"); rel("heron", "h", "2.0")
    adv("AH", "heron", "h", [{"introduced": None, "fixed": "2"}], sev=50)
    rel(None, "libp", "1.0.0"); rel(None, "libp", "1.1.0")
    adv("AP", None, "libp", [{"introduced": None, "fixed": "1.1.0"}], sev=10)
    for d in ("d1", "d3"):
        scan(d, 0, ("heron", "h", "1.0.0"), (None, "libp", "1.0.0"))
    js = check("PL3", "heron 2 deps + plain 2 deps, slots 2", plan(0, 2), 201)
    ups = (js or {}).get("plan", {}).get("upgrades", [])
    hv = [u for u in ups if u["ecosystem"] == "heron"]
    expect("PL3", "uses exactly 2 slots (rule 4)", slots_taken(ups) == 2, ups)
    expect("VE6", "upgrade names release as released (2.0)", all(u["version"] == "2.0" for u in hv), hv)


@probe
def yanks():
    p.reset()
    rel("wren", "w", "1.0.0"); rel("wren", "w", "1.1.0"); rel("wren", "w", "1.2.0")
    for who in (OPS, SCAN, T1):
        check("Y1", f"yank by {who} -> 403", yank("wren", "w", "1.1.0", token=who), 403, "forbidden")
    check("Y3", "yank missing key", req("POST", "/yanks", {"ecosystem": "wren", "package": "w", "version": "1.1.0", "day": 0}, FEED), 422, "validation_failed")
    check("Y3", "yank extra field", post("/yanks", {"ecosystem": "wren", "package": "w", "version": "1.1.0", "day": 0, "x": 1}, FEED), 422, "validation_failed")
    check("Y3", "yank missing day", post("/yanks", {"ecosystem": "wren", "package": "w", "version": "1.1.0"}, FEED), 422, "validation_failed")
    check("Y2", "yank unreleased version", yank("wren", "w", "9.0.0"), 409, "unknown_release")
    check("Y2", "yank released version in other ecosystem", yank("heron", "w", "1.1.0"), 409, "unknown_release")
    check("Y2", "yank plain (default) w 1.1.0 not released", yank(None, "w", "1.1.0"), 409, "unknown_release")
    first = post("/yanks", {"ecosystem": "wren", "package": "w", "version": "1.1.0", "day": 2}, FEED, key="yk")
    expect("Y1", "yank 200 echo", first == (200, {"yank": {"ecosystem": "wren", "package": "w", "version": "1.1.0", "day": 2}}), first)
    again = post("/yanks", {"ecosystem": "wren", "package": "w", "version": "1.1.0", "day": 2}, FEED, key="yk")
    expect("Y3", "yank replay identical", again == first, again)
    check("Y2", "yank again new key", yank("wren", "w", "1.1.0", 2), 409, "already_yanked")
    check("Y2", "yank again via build metadata spelling", yank("wren", "w", "1.1.0+x", 2), 409, "already_yanked")
    check("Y3", "yank stale", yank("wren", "w", "1.2.0", 1), 409, "stale_time")
    expect("Y3", "day rose to 2", p.summary().get("day") == 2)
    p.reset()
    rel(None, "libp", "1.0.0"); rel(None, "libp", "1.1.0")
    js = check("Y1", "yank without ecosystem = plain", yank(None, "libp", "1.1.0"), 200)
    expect("Y1", "plain yank echo", js and js["yank"]["ecosystem"] == "plain", js)
    check("Y4", "scan may report a yanked release", scan("d1", 0, (None, "libp", "1.1.0")), 200)
    # planner never targets yanked
    p.reset()
    rel("crane", "c", "1.0-1"); rel("crane", "c", "1.0-2"); rel("crane", "c", "1.0-3")
    adv("AC", "crane", "c", [{"introduced": None, "fixed": "1.0-2"}], sev=95)
    scan("d3", 0, ("crane", "c", "1.0-1"))
    yank("crane", "c", "1:1.0-2" if False else "01.0-02")
    js = check("Y4", "plan after yank (spelled 01.0-02)", plan(0, 3), 201)
    ups = (js or {}).get("plan", {}).get("upgrades", [])
    expect("Y4", "targets 1.0-3, never yanked 1.0-2", [u["version"] for u in ups] == ["1.0-3"], ups)
    yank("crane", "c", "1.0-3", 1)
    js = check("Y4", "plan when every closer is yanked", plan(1, 3), 201)
    expect("Y4", "empty plan", js and js["plan"]["upgrades"] == [], js)


@probe
def freezes():
    p.reset()
    js = check("F1", "team t1 freezes own d1", freeze("d1", 1, 3, 0, T1), 201)
    expect("F1", "echo", js == {"freeze": {"deployment_id": "d1", "from": 1, "until": 3, "day": 0}}, js)
    check("F1", "team t1 freezes t2's d2 -> 404", freeze("d2", 1, 3, 0, T1), 404, "not_found")
    check("F1", "unknown deployment -> 404", freeze("zz", 1, 3, 0), 404, "not_found")
    check("F1", "feed -> 403", freeze("d1", 1, 3, 0, FEED), 403, "forbidden")
    check("F1", "scanner -> 403", freeze("d1", 1, 3, 0, SCAN), 403, "forbidden")
    check("F1", "ops freezes d2", freeze("d2", 0, 0, 0), 201)
    check("F2", "from < day -> 422", freeze("d1", 4, 9, 5), 422, "validation_failed")
    check("F2", "until < from -> 422", freeze("d1", 6, 5, 0), 422, "validation_failed")
    check("F2", "from == day, until == from ok", freeze("d1", 0, 0, 0), 201)
    for name, body in {"missing until": {"deployment_id": "d1", "from": 1, "day": 0},
                       "extra field": {"deployment_id": "d1", "from": 1, "until": 2, "day": 0, "x": 1},
                       "from str": {"deployment_id": "d1", "from": "1", "until": 2, "day": 0},
                       "negative": {"deployment_id": "d1", "from": -1, "until": 2, "day": 0}}.items():
        check("F2", f"freeze {name}", post("/freezes", body, OPS), 422, "validation_failed")
    check("F3", "freeze missing key", req("POST", "/freezes", {"deployment_id": "d1", "from": 1, "until": 2, "day": 0}, OPS), 422, "validation_failed")
    a = post("/freezes", {"deployment_id": "d3", "from": 1, "until": 2, "day": 0}, OPS, key="fk")
    b = post("/freezes", {"deployment_id": "d3", "from": 1, "until": 2, "day": 0}, OPS, key="fk")
    expect("F3", "freeze replay identical", a == b and a[0] == 201, (a, b))
    check("F3", "freeze key reuse different body", post("/freezes", {"deployment_id": "d3", "from": 1, "until": 3, "day": 0}, OPS, key="fk"), 409, "idempotency_key_reuse")
    # effect: d3 (all windows) frozen 1..2; d10 (all windows) not frozen
    rel(None, "libp", "1.0.0"); rel(None, "libp", "1.1.0")
    adv("AP", None, "libp", [{"introduced": None, "fixed": "1.1.0"}], sev=70)
    scan("d3", 0, (None, "libp", "1.0.0")); scan("d10", 0, (None, "libp", "1.0.0")); scan("d1", 0, (None, "libp", "1.0.0"))
    js = check("F4", "plan day 0 (d1 frozen 0..0, d2 frozen 0..0)", plan(0, 5), 201)
    expect("F4", "day 0: d3 and d10 only (d1 frozen day 0 despite window 0)", js and sorted(u["deployment_id"] for u in js["plan"]["upgrades"]) == ["d10", "d3"], js)
    js = check("F4", "plan day 1", plan(1, 5), 201)
    expect("F4", "day 1: d10 only (d3 frozen, from inclusive)", js and [u["deployment_id"] for u in js["plan"]["upgrades"]] == ["d10"], js)
    js = check("F4", "plan day 2", plan(2, 5), 201)
    expect("F4", "day 2: d10 only (until inclusive)", js and [u["deployment_id"] for u in js["plan"]["upgrades"]] == ["d10"], js)
    js = check("F4", "plan day 3", plan(3, 5), 201)
    expect("F4", "day 3: d3 back, d10", js and sorted(u["deployment_id"] for u in js["plan"]["upgrades"]) == ["d10", "d3"], js)
    check("F3", "freeze stale", freeze("d1", 5, 6, 2), 409, "stale_time")
    js = check("F1", "team after rotation", post("/tokens", {"team_id": "t1", "token": "t1-x", "day": 3}, OPS), 200)
    check("F1", "new team token freezes own", freeze("d1", 7, 8, 3, "t1-x"), 201)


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
