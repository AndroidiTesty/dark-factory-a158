"""Stage-3 `as_of` check against the reviewer's own day-by-day recording of a world_3 quarter.

Usage (any cwd):
  python asof_record.py --base http://127.0.0.1:8302 --seed 1 --profile standard [--days 90]
         [--kill-cmd "python stage-3\\app.py" --kill-cwd <clone> --kill-day 45 --affinity 12]

Plays a world_3 quarter day by day (the kickoff's world_3.World drives the traffic). After each
day d, while nothing of day d+1 has been sent yet, records the service's *live* answers:
GET /exposures (all pages), GET /deployments/{id} for every deployment, and the advisories'
exploited_day. After the quarter, asks `as_of=d` for every day d and compares:
  - exposures as_of d == recorded live exposures at end of d, with `exploited` recomputed as
    exploited_day <= d and `overdue` as d > fix_by (the live list used the highest day, = d);
  - summary as_of d == counts/risk recomputed from the recorded rows, with criticality from the
    recorded deployment of day d (spec §11);
  - deployment as_of d == recorded live deployment at end of d.
With --kill-cmd: the script starts the service itself, hard-kills it (taskkill /F) right after
--kill-day, restarts it, finishes the quarter, then compares every day. It also re-compares the
days before the kill right after the restart.
Finally runs world_3.audit on the played world. Exit 0 when everything matches.
"""
import argparse
import os
import sys
import time

KICKOFF = r"C:\a158\starfield-buildathon-2026"
sys.path[:0] = [KICKOFF, os.path.join(KICKOFF, "challenges", "exposure", "test")]
import world_1  # noqa: E402
import world_3  # noqa: E402
import world_4  # noqa: E402

from common import call, hard_kill, pin, start_service, wait_healthy  # noqa: E402


def pages(base, token, **params):
    out, after = [], None
    while True:
        q = "&".join(f"{k}={v}" for k, v in {**params, "limit": 500, **({"after": after} if after else {})}.items())
        st, body = call(base, "GET", "/exposures?" + q, token=token, timeout=10)
        assert st == 200, (st, body)
        out += body["exposures"]
        if not body["has_more"]:
            return out
        last = body["exposures"][-1]
        after = f"{last['deployment_id']}/{last['advisory_id']}"


def snapshot(base, w):
    ops = w.ops
    exps = pages(base, ops)
    summary = call(base, "GET", "/summary", token=ops, timeout=10)
    deps = {}
    for d in sorted(w.deployments):
        st, body = call(base, "GET", f"/deployments/{d}", token=ops, timeout=10)
        assert st == 200, (d, st, body)
        deps[d] = body["deployment"]
    return {"exposures": exps, "deployments": deps, "summary": summary}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", default="http://127.0.0.1:8302")
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--profile", default="standard")
    ap.add_argument("--days", type=int, default=90)
    ap.add_argument("--kill-cmd")
    ap.add_argument("--kill-cwd")
    ap.add_argument("--kill-day", type=int, default=45)
    ap.add_argument("--affinity", type=int, default=0)
    ap.add_argument("--log", default="asof_service.log")
    ap.add_argument("--stage", type=int, default=3, help="4: world_4 quarter, compare as_of=d&known=d with live reads exactly")
    a = ap.parse_args()
    base = a.base
    proc = None
    if a.kill_cmd:
        proc = start_service(a.kill_cmd, a.kill_cwd, int(base.rsplit(":", 1)[1]), a.log)
        if a.affinity:
            pin(proc.pid, a.affinity)
        wait_healthy(base)
        print("started pid", proc.pid)
    W = world_4 if a.stage == 4 else world_3
    quarter = W.make_quarter(a.seed, profile=a.profile, days=a.days)
    st, _ = call(base, "POST", "/_test/reset", quarter["reset"], timeout=10)
    assert st == 204, st
    http = world_1.Http(base)
    w = W.World(quarter, http, stage=a.stage)
    rec = {}
    t0 = time.time()
    while not w.finished():
        day = w.day
        w.step()
        rec[day] = snapshot(base, w)
        if proc and day == a.kill_day:
            kr = hard_kill(proc.pid)
            proc.wait(timeout=10)
            print(f"day {day}: taskkill ->", kr.returncode, kr.stdout.strip())
            proc = start_service(a.kill_cmd, a.kill_cwd, int(base.rsplit(":", 1)[1]), a.log)
            if a.affinity:
                pin(proc.pid, a.affinity)
            wait_healthy(base)
            http.reconnect() if hasattr(http, "reconnect") else None
            w.service = http = world_1.Http(base)
            print("restarted pid", proc.pid)
            pre = (compare_known if a.stage == 4 else compare)(base, w, rec, range(0, day + 1))
            print(f"after restart, days 0..{day}: {pre} mismatching day(s)")
    print(f"played {w.day} days in {time.time() - t0:.0f}s; slowest call {getattr(http, 'slowest', 0):.3f}s")
    exploited = {}
    for aid in w.advisories:
        st, body = call(base, "GET", f"/advisories/{aid}", token=w.ops)
        exploited[aid] = body["advisory"]["exploited_day"]
    w._rev_exploited = exploited
    if a.stage == 4:
        bad = compare_known(base, w, rec, sorted(rec))
        print(f"AS_OF+KNOWN: {len(rec)} days compared with live end-of-day reads, {bad} mismatching day(s)")
    else:
        bad = compare(base, w, rec, sorted(rec))
        print(f"AS_OF: {len(rec)} days compared, {bad} mismatching day(s)")
    try:
        W.audit(w)
        print(f"{W.__name__}.audit: ok")
    except Exception as e:  # pylint: disable=broad-except
        print("world_3.audit: FAIL", str(e)[:400])
        bad += 1
    if proc:
        hard_kill(proc.pid)
        proc.wait(timeout=10)
        print("stopped pid", proc.pid)
    return 0 if bad == 0 else 1


def compare_known(base, w, rec, days):
    """Stage 4: as_of=d&known=d must equal the live reads recorded at the end of day d."""
    ops = w.ops
    bad_days = 0
    for d in days:
        snap = rec[d]
        problems = []
        live_day = snap["summary"][1].get("day") if snap["summary"][0] == 200 else None
        got = pages(base, ops, as_of=d, known=d)
        if live_day == d and got != snap["exposures"]:
            gk = {(e["deployment_id"], e["advisory_id"]): e for e in got}
            wk = {(e["deployment_id"], e["advisory_id"]): e for e in snap["exposures"]}
            diff = [k for k in set(gk) | set(wk) if gk.get(k) != wk.get(k)][:3]
            problems.append(("exposures", len(got), len(wk), [(k, gk.get(k), wk.get(k)) for k in diff]))
        st, s = call(base, "GET", f"/summary?as_of={d}&known={d}", token=ops)
        if live_day == d and (st, s) != snap["summary"]:
            problems.append(("summary", s, snap["summary"]))
        if live_day != d:
            problems.append(("live day differs, not compared", live_day))
        if problems:
            bad_days += 1
            if bad_days <= 5:
                print(f"  day {d}: {str(problems)[:700]}")
    return bad_days


def compare(base, w, rec, days):
    ops = w.ops
    sev = {aid: adv["severity"] for aid, adv in w.advisories.items()}
    exploited = getattr(w, "_rev_exploited", None)
    if exploited is None:
        exploited = {}
        for aid in w.advisories:
            exploited[aid] = call(base, "GET", f"/advisories/{aid}", token=ops)[1]["advisory"]["exploited_day"]
    bad_days = 0
    for d in days:
        snap = rec[d]
        want = []
        for e in snap["exposures"]:
            ed = exploited.get(e["advisory_id"])
            want.append({**e, "exploited": ed is not None and ed <= d, "overdue": d > e["fix_by"]})
        got = pages(base, ops, as_of=d)
        problems = []
        if got != want:
            gk = {(e["deployment_id"], e["advisory_id"]): e for e in got}
            wk = {(e["deployment_id"], e["advisory_id"]): e for e in want}
            diff = [k for k in set(gk) | set(wk) if gk.get(k) != wk.get(k)][:3]
            problems.append(("exposures", len(got), len(want), [(k, gk.get(k), wk.get(k)) for k in diff]))
        crit = {dep: row["criticality"] for dep, row in snap["deployments"].items()}
        risk = 0
        for e in want:
            weight = crit[e["deployment_id"]] * sev[e["advisory_id"]]
            weight *= 10 if e["exploited"] else 1
            weight *= 5 if e["overdue"] else 1
            risk += weight
        exp_sum = {"day": d, "open_exposures": len(want), "overdue": sum(e["overdue"] for e in want),
                   "exploited_open": sum(e["exploited"] for e in want), "risk": risk}
        st, s = call(base, "GET", f"/summary?as_of={d}", token=ops)
        if (st, s) != (200, exp_sum):
            problems.append(("summary", s, exp_sum))
        for dep, row in snap["deployments"].items():
            st, body = call(base, "GET", f"/deployments/{dep}?as_of={d}", token=ops)
            if st != 200 or body["deployment"] != row:
                problems.append(("deployment", dep, body, row))
                break
        if problems:
            bad_days += 1
            if bad_days <= 5:
                print(f"  day {d}: {str(problems)[:600]}")
    return bad_days


if __name__ == "__main__":
    sys.exit(main())
