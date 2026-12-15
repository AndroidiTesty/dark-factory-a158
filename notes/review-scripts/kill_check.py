"""Hard-kill durability check (spec §2 'every response sent stays true', §12 repeat after restart, §3 day).

Usage (from anywhere):
  python kill_check.py --cmd "<start command from RUN.md>" --cwd <service dir> --port 8102 [--kill-after 120]

1. Starts the service with PORT set, waits for /health.
2. Resets, then sends a stream of state-changing requests (releases, advisories, scans,
   changes, exploited flags, plans) from 4 threads with rising days, recording every
   (method, path, body, token, key) -> (status, body) that was fully received.
3. After --kill-after responses, taskkill /F the PID it started while traffic is in flight.
4. Restarts the same command, waits for /health, then verifies:
   a. every recorded request retried with the same key+body returns the identical status+body;
   b. GET /deployments/{id} for each scanned deployment matches its last recorded 200 scan;
   c. GET /advisories/{id} exists for every 201 advisory;
   d. a request at (highest recorded accepted day - 1) is 409 stale_time (if that day > 0);
   e. GET /summary day == highest recorded accepted day.
Stops the service it started at the end. Exit 0 on all pass.
"""
import argparse
import itertools
import sys
import threading
import time
import uuid

from common import FEED, OPS, SCAN, call, hard_kill, pin, reset_body, start_service, wait_healthy


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--cmd", required=True)
    ap.add_argument("--cwd", required=True)
    ap.add_argument("--port", type=int, default=8102)
    ap.add_argument("--kill-after", type=int, default=120)
    ap.add_argument("--log", default="kill_check_service.log")
    ap.add_argument("--affinity", type=int, default=0, help="pin the service to this CPU mask")
    ap.add_argument("--s4", action="store_true", help="stage 4: also amendments, withdrawals, late flags, late scans, acceptances")
    ap.add_argument("--eco", action="store_true", help="stage 2: wren/heron/crane traffic plus yanks and freezes")
    a = ap.parse_args()
    base = f"http://127.0.0.1:{a.port}"

    p = start_service(a.cmd, a.cwd, a.port, a.log)
    if a.affinity:
        print("pinned", pin(p.pid, a.affinity))
    print("started pid", p.pid, "healthy after %.2fs" % wait_healthy(base))
    body = reset_body(30)
    assert call(base, "POST", "/_test/reset", body)[0] == 204
    deps = [d["deployment_id"] for d in body["deployments"]]

    # seed releases synchronously
    sent = []  # (method, path, body, token, key, status, resp)
    lock = threading.Lock()
    day = itertools.count(0)
    day_lock = threading.Lock()
    cur_day = [0]

    def send(method, path, b, tok):
        k = str(uuid.uuid4())
        r = call(base, method, path, b, tok, k, timeout=5)
        with lock:
            sent.append((method, path, b, tok, k, r[0], r[1]))
        return r

    ECOS = [("wren", lambda m, n: f"{m}.{n}.0-rc.1"), ("heron", lambda m, n: f"{m}.{n}rc1"), ("crane", lambda m, n: f"1:{m}.{n}~b-1")]
    if a.eco:
        for eco, V in ECOS:
            for v in range(10):
                send("POST", "/releases", {"ecosystem": eco, "package": "libz", "version": V(1, v), "day": 0}, FEED)
                send("POST", "/releases", {"ecosystem": eco, "package": "zlib", "version": V(2, v), "day": 0}, FEED)
    else:
        for v in range(10):
            send("POST", "/releases", {"package": "libz", "version": f"1.{v}.0", "day": 0}, FEED)
            send("POST", "/releases", {"package": "zlib", "version": f"2.{v}.0", "day": 0}, FEED)

    stop = threading.Event()
    counter = itertools.count()

    def worker(wid):
        n = 0
        while not stop.is_set():
            i = next(counter)
            with day_lock:
                if i % 10 == 0:
                    cur_day[0] += 1
                d = cur_day[0]
            kind = i % 6
            try:
                if a.eco and a.s4 and i % 12 >= 8:
                    eco, V = ECOS[i % 3]
                    k4 = i % 12
                    adv_id = f"A{max(0, (i // 24) * 24 - 24 * (i % 3))}"  # advisories exist at i % 24 == 0
                    if k4 == 8:
                        send("POST", f"/advisories/{adv_id}/amendments", {"day": d, "severity": i % 101}, FEED)
                    elif k4 == 9:
                        send("POST", f"/acceptances", {"deployment_id": deps[i % len(deps)], "advisory_id": adv_id,
                             "until": d + 5, "day": d}, OPS)
                    elif k4 == 10:
                        dep = deps[(i * 3) % len(deps)]
                        send("POST", f"/deployments/{dep}/scans", {"day": max(0, d - 3), "packages": [
                            {"ecosystem": eco, "package": "libz", "version": V(1, i % 10)}]}, SCAN)
                    else:
                        if i % 72 == 11:
                            send("POST", f"/advisories/{adv_id}/withdrawal", {"day": d}, FEED)
                        else:
                            send("POST", f"/advisories/{adv_id}/exploited", {"day": d, "since": max(0, d - 2)}, FEED)
                    continue
                if a.eco:
                    eco, V = ECOS[i % 3]
                    k8 = i % 8
                    if k8 == 0:
                        send("POST", "/advisories", {"advisory_id": f"A{i}", "ecosystem": eco, "package": "libz",
                             "ranges": [{"introduced": None, "fixed": V(1, (i // 8) % 9 + 1)}], "severity": i % 101, "likelihood": 5, "day": d}, FEED)
                    elif k8 in (1, 2, 3):
                        dep = deps[i % len(deps)]
                        send("POST", f"/deployments/{dep}/scans", {"day": d, "packages": [
                            {"ecosystem": e2, "package": "libz", "version": V2(1, (i + j) % 10)} for j, (e2, V2) in enumerate(ECOS)]
                            + [{"ecosystem": eco, "package": "zlib", "version": V(2, i % 10)}]}, SCAN)
                    elif k8 == 4:
                        send("POST", "/yanks", {"ecosystem": eco, "package": "zlib", "version": V(2, (i // 3) % 10), "day": d}, FEED)
                    elif k8 == 5:
                        send("POST", "/freezes", {"deployment_id": deps[i % len(deps)], "from": d, "until": d + i % 3, "day": d}, OPS)
                    elif k8 == 6:
                        send("POST", "/plans", {"day": d, "slots": 5}, OPS)
                    else:
                        send("POST", f"/deployments/{deps[(i * 7) % len(deps)]}/changes", {"day": d, "windows": [i % 7]}, OPS)
                    continue
                if kind == 0:
                    send("POST", "/advisories", {"advisory_id": f"A{i}", "package": "libz" if i % 2 else "zlib",
                         "ranges": [{"introduced": None, "fixed": f"{1 + i % 2}.{(i // 6) % 9 + 1}.0"}],
                         "severity": i % 101, "likelihood": i % 1001, "day": d}, FEED)
                elif kind in (1, 2):
                    dep = deps[i % len(deps)]
                    send("POST", f"/deployments/{dep}/scans", {"day": d, "packages": [
                        {"package": "libz", "version": f"1.{i % 10}.0"}, {"package": "zlib", "version": f"2.{(i // 3) % 10}.0"}]}, SCAN)
                elif kind == 3:
                    dep = deps[(i * 7) % len(deps)]
                    send("POST", f"/deployments/{dep}/changes", {"day": d, "criticality": 1 + i % 5}, OPS)
                elif kind == 4:
                    send("POST", "/plans", {"day": d, "slots": 5}, OPS)
                else:
                    send("POST", f"/advisories/A{max(0, i - 5 - (i - 5) % 6)}/exploited", {"day": d}, FEED)
            except Exception:
                pass  # connection died mid-request: not a "sent" response
            n += 1

    threads = [threading.Thread(target=worker, args=(w,), daemon=True) for w in range(4)]
    for t in threads:
        t.start()
    while len(sent) < 20 + a.kill_after:
        time.sleep(0.01)
    kr = hard_kill(p.pid)
    print("taskkill:", kr.returncode, kr.stdout.strip(), kr.stderr.strip())
    stop.set()
    for t in threads:
        t.join(timeout=10)
    p.wait(timeout=10)
    with lock:
        recorded = list(sent)
    print("responses received before kill:", len(recorded))

    p2 = start_service(a.cmd, a.cwd, a.port, a.log)
    if a.affinity:
        print("pinned", pin(p2.pid, a.affinity))
    print("restarted pid", p2.pid, "healthy after %.2fs" % wait_healthy(base))
    fails = []
    try:
        for (m, path, b, tok, k, st, rb) in recorded:
            r = call(base, m, path, b, tok, k)
            if r != (st, rb):
                fails.append(("replay", path, b, (st, rb), r))
        last_scan = {}
        for (m, path, b, tok, k, st, rb) in recorded:
            if path.endswith("/scans") and st == 200:
                dep = path.split("/")[2]
                if dep not in last_scan or b["day"] >= last_scan[dep][0]["day"]:
                    last_scan[dep] = (b, rb)
        for dep, (b, rb) in last_scan.items():
            g = call(base, "GET", f"/deployments/{dep}", token=OPS)
            if g[0] != 200 or g[1]["deployment"]["packages"] != rb["deployment"]["packages"]:
                fails.append(("scan-read", dep, rb, g))
        for (m, path, b, tok, k, st, rb) in recorded:
            if path == "/advisories" and st == 201:
                g = call(base, "GET", f"/advisories/{b['advisory_id']}", token=OPS)
                if g[0] != 200:
                    fails.append(("advisory-read", b["advisory_id"], g))
        max_day = max([b["day"] for (m, path, b, tok, k, st, rb) in recorded if st in (200, 201)] + [0])
        s = call(base, "GET", "/summary", token=OPS)
        if s[0] != 200 or s[1].get("day") != max_day:
            fails.append(("summary-day", max_day, s))
        if max_day > 0:
            r = call(base, "POST", "/releases", {"package": "late", "version": "1.0.0", "day": max_day - 1}, FEED, str(uuid.uuid4()))
            if r[0] != 409 or (r[1] or {}).get("error", {}).get("code") != "stale_time":
                fails.append(("stale", max_day - 1, r))
        print("highest accepted day before kill:", max_day)
    finally:
        hard_kill(p2.pid)
        p2.wait(timeout=10)
        print("stopped pid", p2.pid)
    for f in fails[:20]:
        print("FAIL", f)
    print(f"KILL CHECK: {len(recorded)} responses re-verified, {len(fails)} failures")
    return 0 if not fails else 1


if __name__ == "__main__":
    sys.exit(main())
