"""Stage-2 (and stage-1) export -> stage-3 import, with the as_of floor (stage-3 "Upgrades";
DECISIONS 13). Usage: python stage3_import.py <stage-2 url> <stage-3 url> [<stage-1 url>]
"""
import json
import sys

from stage2_import import FLEET, FEED, OPS, SCAN, raw, j

S2 = S3 = S1 = None
RESULTS = []


def expect(row, name, cond, detail=""):
    RESULTS.append(bool(cond))
    print("PASS" if cond else "FAIL", row, name, "" if cond else f"-> {detail}")


def traffic(base, ecosystems=True):
    log = []

    def send(tok, caller, path, body, key):
        st, b = raw(base, "POST", path, body, tok, key)
        log.append((caller, path, body, key, st, b))

    eco = {"ecosystem": "wren"} if ecosystems else {}
    send(FEED, "feed", "/releases", {**eco, "package": "libz", "version": "1.0.0", "day": 0}, "r1")
    send(FEED, "feed", "/releases", {**eco, "package": "libz", "version": "1.1.0", "day": 1}, "r2")
    send(FEED, "feed", "/releases", {**eco, "package": "api", "version": "1.0.0", "day": 1}, "r3")
    send(FEED, "feed", "/advisories", {**eco, "advisory_id": "A1", "package": "libz", "ranges": [{"introduced": None, "fixed": "1.1.0"}], "severity": 95, "likelihood": 100, "day": 2}, "a1")
    send(SCAN, "scanner", "/deployments/d3/scans", {"day": 3, "packages": [{**eco, "package": "api", "version": "1.0.0"}, {**eco, "package": "libz", "version": "1.0.0"}]}, "s1")
    send(OPS, "ops", "/deployments/d3/changes", {"day": 4, "criticality": 4}, "c1")
    send(OPS, "ops", "/plans", {"day": 5, "slots": 1}, "p1")
    send(FEED, "feed", "/releases", {**eco, "package": "libz", "version": "1.0.0", "day": 5}, "dup")
    send(FEED, "feed", "/releases", {**eco, "package": "libz", "version": "1.2.0", "day": 4}, "stale")
    return log


def run(label, src, stage_has_eco):
    s, _ = raw(src, "POST", "/_test/reset", FLEET)
    assert s == 204
    log = traffic(src, stage_has_eco)
    live = {p: raw(src, "GET", p, token=OPS)[1] for p in ("/exposures", "/summary", "/deployments/d3")}
    st, doc = raw(src, "GET", "/_test/export")
    st, b = raw(S3, "POST", "/_test/import", j(doc))
    expect("U1", f"{label}: import -> 204", st == 204, (st, b[:200]))
    for caller, path, body, key, st1, b1 in log:
        st2, b2 = raw(S3, "POST", path, body, {"feed": FEED, "scanner": SCAN, "ops": OPS}[caller], key)
        expect("U1", f"{label}: replay {path} {key} byte-identical", (st2, b2) == (st1, b1), f"{st1} {b1[:150]!r} / {st2} {b2[:150]!r}")
    ex = j(raw(S3, "GET", "/exposures", token=OPS)[1])["exposures"]
    ex_src = j(live["/exposures"])["exposures"]
    expect("U1", f"{label}: exposures kept (+ via)", [{k: e.get(k) for k in x} for e, x in zip(ex, ex_src)] == ex_src and len(ex) == len(ex_src), (ex, ex_src))
    expect("U1", f"{label}: imported releases require nothing -> via [libz]", [e.get("via") for e in ex] == [["libz"]], ex)
    expect("U1", f"{label}: ecosystem kept", [e.get("ecosystem") for e in ex] == (["wren"] if stage_has_eco else ["plain"]), ex)
    for d in range(0, 5):
        st, b = raw(S3, "GET", f"/summary?as_of={d}", token=OPS)
        expect("U2", f"{label}: as_of={d} below floor 5 -> 422", st == 422 and j(b)["error"]["code"] == "validation_failed", (st, b[:150]))
    st, b = raw(S3, "GET", "/exposures?as_of=4", token=OPS)
    expect("U2", f"{label}: exposures as_of 4 -> 422", st == 422, (st, b[:150]))
    st, b = raw(S3, "GET", "/deployments/d3?as_of=4", token=OPS)
    expect("U2", f"{label}: deployment as_of 4 -> 422", st == 422, (st, b[:150]))
    st, b = raw(S3, "GET", "/summary?as_of=5", token=OPS)
    expect("U2", f"{label}: as_of 5 (= floor) -> 200 equal to live summary", st == 200 and j(b) == j(live["/summary"]), (st, b, live["/summary"]))
    st, b = raw(S3, "GET", "/deployments/d3?as_of=5", token=OPS)
    want = j(live["/deployments/d3"])["deployment"]
    got = j(b).get("deployment", {}) if st == 200 else {}
    norm = lambda d: {**d, "packages": [(x.get("ecosystem", "plain"), x["package"], x["version"]) for x in d.get("packages", [])]}
    expect("U2", f"{label}: deployment as_of 5 == live (ecosystem added for stage-1)", {k: norm(got).get(k) for k in want} == norm(want), (got, want))
    st, b = raw(S3, "POST", "/releases", {"ecosystem": "wren", "package": "libz", "version": "2.0.0", "day": 6, "requires": []}, FEED, "new")
    expect("U1", f"{label}: quarter continues (release day 6)", st == 201 and j(b)["release"].get("requires") == [], (st, b))
    st, b = raw(S3, "GET", "/summary?as_of=6", token=OPS)
    expect("U2", f"{label}: as_of 6 works", st == 200 and j(b)["day"] == 6, (st, b))
    st, b = raw(S3, "GET", "/summary?as_of=5", token=OPS)
    expect("U2", f"{label}: as_of 5 still works", st == 200, (st, b))


if __name__ == "__main__":
    S2, S3 = sys.argv[1], sys.argv[2]
    S1 = sys.argv[3] if len(sys.argv) > 3 else None
    run("stage-2", S2, True)
    if S1:
        run("stage-1", S1, False)
    print(f"\n{sum(RESULTS)}/{len(RESULTS)} passed")
