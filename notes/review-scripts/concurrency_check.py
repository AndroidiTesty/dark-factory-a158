"""50-in-flight check (spec §2: up to 50 concurrent requests, 1 s per-request timeout).

Usage: python concurrency_check.py --base http://127.0.0.1:8102 [--rounds 3]
Assumes the service is already running. Resets with 300 deployments, seeds releases,
advisories and scans at realistic volume, then fires 50 simultaneous requests
(mix of GET /exposures, /summary, /deployments, POST scans/releases/plans) per round.
Every request must answer within 1 s with an expected status. Prints per-round max latency.
"""
import argparse
import sys
import threading
import time
import uuid

from common import FEED, OPS, SCAN, T1, call, reset_body


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", default="http://127.0.0.1:8102")
    ap.add_argument("--rounds", type=int, default=3)
    ap.add_argument("--advisories", type=int, default=200)
    ap.add_argument("--history", type=int, default=0, help="days of churn before the rounds (100 rescans/day)")
    ap.add_argument("--known", action="store_true", help="stage 4: as_of reads of exposures/summary also carry known")
    ap.add_argument("--asof", action="store_true", help="stage 3: half the reads use as_of=0 (the past)")
    ap.add_argument("--eco", default=None, help="stage 2: heron/wren/crane packages instead of plain")
    a = ap.parse_args()
    base = a.base
    V = (lambda m: f"1.{m}") if a.eco in ("heron", "crane") else (lambda m: f"1.{m}.0")

    def E(d):
        if a.eco:
            d = dict(d, ecosystem=a.eco)
        return d
    body = reset_body(300)
    r = call(base, "POST", "/_test/reset", body)
    assert r[0] == 204, r
    deps = [d["deployment_id"] for d in body["deployments"]]
    pk = [f"p{i:02d}" for i in range(30)]
    for p in pk:
        for v in range(5):
            call(base, "POST", "/releases", E({"package": p, "version": V(v), "day": 0}), FEED, str(uuid.uuid4()))
    for i in range(a.advisories):
        call(base, "POST", "/advisories", E({"advisory_id": f"A{i:03d}", "package": pk[i % 30],
             "ranges": [{"introduced": None, "fixed": V(1 + i % 4)}], "severity": i % 101,
             "likelihood": 10, "day": 0}), FEED, str(uuid.uuid4()))
    for d in deps:
        call(base, "POST", f"/deployments/{d}/scans", {"day": 0, "packages": [
            E({"package": p, "version": V(0)}) for p in pk]}, SCAN, str(uuid.uuid4()))
    for h in range(1, a.history + 1):
        for j in range(100):
            d = deps[(h * 37 + j) % len(deps)]
            call(base, "POST", f"/deployments/{d}/scans", {"day": h, "packages": [
                E({"package": p, "version": V((h + j) % 2)}) for p in pk]}, SCAN, str(uuid.uuid4()))
    print("seeded")

    worst_all = 0.0
    bad_all = []
    for rnd in range(a.rounds):
        day = a.history + rnd + 1
        jobs = []
        for i in range(50):
            k = i % 7
            past = (f"as_of={i % day}" if a.asof and i % 2 else "")
            pastk = past + (f"&known={day - 1}" if past and a.known else "")
            if k == 0:
                jobs.append(("GET", "/exposures?limit=500" + ("&" + pastk if past else ""), None, OPS, None, {200}))
            elif k == 1:
                jobs.append(("GET", "/summary" + ("?" + pastk if past else ""), None, OPS, None, {200}))
            elif k == 2:
                jobs.append(("GET", f"/deployments/{deps[i]}" + ("?" + past if past else ""), None, OPS, None, {200}))
            elif k == 3:
                jobs.append(("POST", f"/deployments/{deps[i]}/scans", {"day": day, "packages": [
                    E({"package": p, "version": V(1)}) for p in pk]}, SCAN, str(uuid.uuid4()), {200, 409}))
            elif k == 4:
                jobs.append(("POST", "/releases", E({"package": f"n{rnd}x{i}", "version": V(0), "day": day}), FEED, str(uuid.uuid4()), {201, 409}))
            elif k == 5:
                jobs.append(("POST", "/plans", {"day": day, "slots": 1000}, OPS, str(uuid.uuid4()), {201, 409}))
            else:
                jobs.append(("GET", "/exposures?deployment_id=d001", None, T1, None, {200}))
        res = [None] * 50
        go = threading.Barrier(50)

        def run(j, idx):
            m, path, b, tok, key, ok = jobs[idx]
            go.wait()
            t0 = time.perf_counter()
            try:
                r = call(base, m, path, b, tok, key, timeout=5)
                res[idx] = (time.perf_counter() - t0, r[0], ok, path)
            except Exception as e:
                res[idx] = (time.perf_counter() - t0, repr(e), ok, path)

        ts = [threading.Thread(target=run, args=(None, i)) for i in range(50)]
        for t in ts:
            t.start()
        for t in ts:
            t.join()
        worst = max(x[0] for x in res)
        bad = [x for x in res if x[0] >= 1.0 or x[1] not in x[2]]
        worst_all = max(worst_all, worst)
        bad_all += bad
        print(f"round {rnd + 1}: 50 requests, max latency {worst:.3f}s, failures {len(bad)}")
        for x in bad[:10]:
            print("  FAIL", x)
    print(f"CONCURRENCY: worst {worst_all:.3f}s, failures {len(bad_all)}")
    return 0 if not bad_all else 1


if __name__ == "__main__":
    sys.exit(main())
