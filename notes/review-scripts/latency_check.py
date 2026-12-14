"""Sequential write latency (spec §2: 1 s per-request timeout).

Usage: python latency_check.py --base http://127.0.0.1:8102 [--n 600]
Resets, then sends --n sequential state-changing POSTs (releases/advisories/scans) and
reports p50/p99/max latency and how many took >= 0.5 s and >= 1 s.
"""
import argparse
import sys
import time
import uuid

from common import FEED, SCAN, call, reset_body


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", default="http://127.0.0.1:8102")
    ap.add_argument("--n", type=int, default=600)
    a = ap.parse_args()
    t0 = time.perf_counter()
    assert call(a.base, "POST", "/_test/reset", reset_body(30))[0] == 204
    print("reset %.3fs" % (time.perf_counter() - t0))
    lat = []
    for i in range(a.n):
        k = i % 3
        if k == 0:
            req = ("/releases", {"package": "libz", "version": f"1.{i}.0", "day": 0}, FEED)
        elif k == 1:
            req = ("/advisories", {"advisory_id": f"A{i}", "package": "libz",
                   "ranges": [{"introduced": None, "fixed": f"1.{i}.0"}], "severity": 50,
                   "likelihood": 1, "day": 0}, FEED)
        else:
            req = (f"/deployments/d{i % 30:03d}/scans",
                   {"day": 0, "packages": [{"package": "libz", "version": f"1.{i - 2}.0"}]}, SCAN)
        s = time.perf_counter()
        r = call(a.base, "POST", req[0], req[1], req[2], str(uuid.uuid4()), timeout=10)
        lat.append((time.perf_counter() - s, req[0], r[0], round(time.time(), 1)))
    xs = sorted(x[0] for x in lat)
    slow = [x for x in lat if x[0] >= 0.5]
    print("n=%d p50=%.3f p99=%.3f max=%.3f >=0.5s:%d >=1s:%d" % (
        len(xs), xs[len(xs) // 2], xs[int(len(xs) * .99)], xs[-1], len(slow),
        sum(1 for x in lat if x[0] >= 1.0)))
    for x in slow[:10]:
        print("  slow", "%.3f" % x[0], x[1], x[2], "at", x[3])
    return 0 if xs[-1] < 1.0 else 1


if __name__ == "__main__":
    sys.exit(main())
