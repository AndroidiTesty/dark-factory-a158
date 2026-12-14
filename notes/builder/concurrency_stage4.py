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

import sys; import os; sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'review-scripts'))
from common import FEED, OPS, SCAN, T1, call, reset_body


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", default="http://127.0.0.1:8102")
    ap.add_argument("--rounds", type=int, default=3)
    ap.add_argument("--advisories", type=int, default=200)
    ap.add_argument("--history", type=int, default=10)
    ap.add_argument("--slots", type=int, default=1000)
    a = ap.parse_args()
    global SLOTS; SLOTS = a.slots
    base = a.base
    body = reset_body(300)
    r = call(base, "POST", "/_test/reset", body)
    assert r[0] == 204, r
    deps = [d["deployment_id"] for d in body["deployments"]]
    pk = [f"p{i:02d}" for i in range(30)]
    ECO = ["wren", "wren", "heron", "plain"]
    VER = {"wren": lambda v: f"1.{v}.0", "heron": lambda v: f"1.{v}", "crane": lambda v: f"1.{v}-1", "plain": lambda v: f"1.{v}.0"}
    eco_of = {p: ECO[i % 4] for i, p in enumerate(pk)}
    for p in pk:
        for v in range(5):
            i = pk.index(p)
            reqs = [{"package": pk[i - 1], "range": {"introduced": None, "fixed": VER[eco_of[p]](3) if v < 3 else None}}] if eco_of[p] == eco_of[pk[i - 1]] and i % 2 else []
            call(base, "POST", "/releases", {"ecosystem": eco_of[p], "package": p, "version": VER[eco_of[p]](v), "day": 0, "requires": reqs}, FEED, str(uuid.uuid4()))
    for i in range(a.advisories):
        call(base, "POST", "/advisories", {"advisory_id": f"A{i:03d}", "ecosystem": eco_of[pk[i % 30]], "package": pk[i % 30],
             "ranges": [{"introduced": None, "fixed": VER[eco_of[pk[i % 30]]](1 + i % 4)}], "severity": i % 101,
             "likelihood": 10, "day": 0}, FEED, str(uuid.uuid4()))
    for d in deps:
        call(base, "POST", f"/deployments/{d}/scans", {"day": 0, "packages": [
            {"ecosystem": eco_of[p], "package": p, "version": VER[eco_of[p]](0)} for p in pk]}, SCAN, str(uuid.uuid4()))
    import random
    rnd_ = random.Random(1)
    for hday in range(1, a.history + 1):
        for d in rnd_.sample(deps, 40):
            call(base, "POST", f"/deployments/{d}/scans", {"day": hday, "packages": [
                {"ecosystem": eco_of[p], "package": p, "version": VER[eco_of[p]](rnd_.choice((0, 0, 1)))} for p in pk]}, SCAN, str(uuid.uuid4()))
    print("seeded")

    worst_all = 0.0
    bad_all = []
    for rnd in range(a.rounds):
        day = a.history + rnd + 1
        jobs = []
        for i in range(50):
            k = i % 7
            if k == 0:
                jobs.append(("GET", (f"/exposures?limit=500&as_of={i % (a.history + 1)}&known={a.history + rnd}" if i % 4 == 1 else f"/exposures?limit=500&as_of={i % (a.history + 1)}") if i % 2 else "/exposures?limit=500", None, OPS, None, {200}))
            elif k == 1:
                jobs.append(("GET", (f"/summary?as_of={i % (a.history + 1)}&known={a.history + rnd}" if i % 4 == 1 else f"/summary?as_of={i % (a.history + 1)}") if i % 2 else "/summary", None, OPS, None, {200}))
            elif k == 2:
                jobs.append(("GET", f"/deployments/{deps[i]}?as_of={i % (a.history + 1)}", None, OPS, None, {200}))
            elif k == 3:
                jobs.append(("POST", f"/deployments/{deps[i]}/scans", {"day": day - 3 * (i % 2), "packages": [
                    {"ecosystem": eco_of[p], "package": p, "version": VER[eco_of[p]](1)} for p in pk]}, SCAN, str(uuid.uuid4()), {200, 409}))
            elif k == 4:
                jobs.append(("POST", "/yanks" if i % 2 else "/releases", {"ecosystem": "heron", "package": pk[1] if i % 2 else f"n{rnd}x{i}", "version": f"1.{(i // 2) % 5}" if i % 2 else "1.0", "day": day}, FEED, str(uuid.uuid4()), {200, 201, 409}))
            elif k == 5:
                jobs.append(("POST", "/plans", {"day": day, "slots": SLOTS}, OPS, str(uuid.uuid4()), {201, 409}))
            else:
                jobs.append(("GET", "/exposures?ecosystem=crane&limit=500", None, OPS, None, {200}) if i % 2 else ("POST", "/freezes", {"deployment_id": deps[i], "from": day, "until": day + 1, "day": day}, OPS, str(uuid.uuid4()), {201}))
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
