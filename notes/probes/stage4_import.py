"""Stage-3 export -> stage-4 import (stage-4 "Upgrades"): replays, new record fields, scan and
known floors. Usage: python stage4_import.py <stage-3 url> <stage-4 url>
"""
import sys

from stage2_import import FLEET, OPS, SCAN, raw, j
from stage3_import import traffic

S3, S4 = sys.argv[1], sys.argv[2]
RESULTS = []


def expect(row, name, cond, detail=""):
    RESULTS.append(bool(cond))
    print("PASS" if cond else "FAIL", row, name, "" if cond else f"-> {detail}")


s, _ = raw(S3, "POST", "/_test/reset", FLEET)
assert s == 204
log = traffic(S3, True)                   # highest accepted day 5
live = {p: raw(S3, "GET", p, token=OPS)[1] for p in ("/summary", "/exposures?as_of=3", "/deployments/d3?as_of=3")}
st, doc = raw(S3, "GET", "/_test/export")
st, b = raw(S4, "POST", "/_test/import", j(doc))
expect("U1", "stage-3 export imports -> 204", st == 204, (st, b[:200]))
callers = {"feed": "feed-tok", "scanner": SCAN, "ops": OPS}
for caller, path, body, key, st1, b1 in log:
    st2, b2 = raw(S4, "POST", path, body, callers[caller], key)
    expect("U1", f"replay {path} {key} byte-identical", (st2, b2) == (st1, b1), f"{st1} {b1[:150]!r} / {st2} {b2[:150]!r}")
a = j(raw(S4, "GET", "/advisories/A1", token=OPS)[1]).get("advisory", {})
expect("U1", "advisory now carries amended_day/withdrawn_day null", "amended_day" in a and a["amended_day"] is None and "withdrawn_day" in a and a["withdrawn_day"] is None, a)
e = j(raw(S4, "GET", "/exposures", token=OPS)[1])["exposures"]
expect("U1", "exposures carry accepted_until null", e and all("accepted_until" in x and x["accepted_until"] is None for x in e), e)
expect("U1", "summary unchanged", j(raw(S4, "GET", "/summary", token=OPS)[1]) == j(live["/summary"]))
for path in ("/exposures?as_of=3", "/deployments/d3?as_of=3"):
    got = j(raw(S4, "GET", path, token=OPS)[1])
    want = j(live[path])
    if "exposures" in want:
        ok = [{k: x.get(k) for k in w} for x, w in zip(got.get("exposures", []), want["exposures"])] == want["exposures"] and len(got.get("exposures", [])) == len(want["exposures"])
    else:
        ok = {k: got.get("deployment", {}).get(k) for k in want["deployment"]} == want["deployment"]
    expect("U1", f"{path} (stage-3 history kept)", ok, (got, want))
st, b = raw(S4, "POST", "/deployments/d1/scans", {"day": 4, "packages": []}, SCAN, "late4")
expect("U2", "late scan dated 4 < document day 5 -> stale_time", st == 409 and j(b)["error"]["code"] == "stale_time", (st, b))
for asof, known in ((3, 4), (4, 4), (2, 3)):
    st, b = raw(S4, "GET", f"/summary?as_of={asof}&known={known}", token=OPS)
    expect("U2", f"known {known} < floor 5 -> 422", st == 422, (st, b[:150]))
st, b = raw(S4, "GET", "/summary?as_of=3&known=5", token=OPS)
expect("U2", "known 5 (= floor) ok and equals as_of 3", st == 200 and j(b) == j(raw(S4, "GET", "/summary?as_of=3", token=OPS)[1]), (st, b))
st, b = raw(S4, "POST", "/deployments/d1/scans", {"day": 5, "packages": []}, SCAN, "scan5")
expect("U2", "scan dated 5 (= floor) accepted", st == 200, (st, b))
st, b = raw(S4, "POST", "/advisories/A1/amendments", {"day": 6, "severity": 10}, "feed-tok", "am6")
expect("U1", "amend works after import", st == 200 and j(b)["advisory"]["amended_day"] == 6, (st, b))
print(f"\n{sum(RESULTS)}/{len(RESULTS)} passed")
