"""Play a world_3 quarter; at the end of every day record the service's own live reads
(all exposures pages, summary, every deployment); afterwards read every day back with as_of
and compare byte for byte (parsed JSON). Also runs world_3.audit(days="all").

Usage: python asof_live.py URL [--profile staggered] [--seed 3] [--days 90]
"""
import argparse
import pathlib
import sys

KICKOFF = pathlib.Path(r"C:\a158\starfield-buildathon-2026")
sys.path[:0] = [str(KICKOFF), str(KICKOFF / "challenges" / "exposure" / "test")]
import importlib  # noqa: E402

sim = None


def read_all(world, **params):
    pages, after = [], None
    while True:
        q = {"limit": 500, **params, **({"after": after} if after else {})}
        got = world.service.get("/exposures", world.ops, **q)
        pages.extend(got["exposures"])
        if not got["has_more"]:
            return pages
        last = got["exposures"][-1]
        after = f"{last['deployment_id']}/{last['advisory_id']}"


def snapshot(world, deployments=True, **params):
    snap = {"exposures": read_all(world, **params),
            "summary": world.service.get("/summary", world.ops, **params)}
    if deployments:
        dparams = {k: v for k, v in params.items() if k != "known"}
        snap["deployments"] = {d: world.service.get(f"/deployments/{d}", world.ops, **dparams)
                               for d in sorted(world.deployments)}
    return snap


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("url")
    ap.add_argument("--profile", default="staggered")
    ap.add_argument("--seed", type=int, default=3)
    ap.add_argument("--days", type=int, default=90)
    ap.add_argument("--stage", type=int, default=3)
    a = ap.parse_args()
    global sim
    sim = importlib.import_module(f"world_{a.stage}")
    quarter = sim.make_quarter(a.seed, profile=a.profile, days=a.days)
    service = sim.Http(a.url)
    world = sim.World(quarter, service, a.stage)
    live = {}
    while not world.finished():
        day = world.day
        world.step()
        live[day] = snapshot(world)
    bad = 0
    for day in sorted(live):
        # stage 4: a day "as known then" is as_of=d&known=d; deployments take no `known`, and
        # late scans may legitimately rewrite them, so stage 4 compares exposures + summary only.
        past = snapshot(world, as_of=day) if a.stage == 3 else snapshot(world, False, as_of=day, known=day)
        for part in (("exposures", "summary", "deployments") if a.stage == 3 else ("exposures", "summary")):
            if past[part] != live[day][part]:
                bad += 1
                if bad <= 5:
                    print(f"MISMATCH day {day} {part}: live {str(live[day][part])[:300]} / as_of {str(past[part])[:300]}")
    sim.audit(world, days="all")
    print(f"stage {a.stage} profile {a.profile} seed {a.seed}: {len(live)} days compared (exposures, summary{", deployments" if a.stage == 3 else ""}), {bad} mismatches; "
          f"world_{a.stage}.audit(days='all') ok; slowest {service.slowest:.3f}s over {service.calls} calls")


if __name__ == "__main__":
    main()
