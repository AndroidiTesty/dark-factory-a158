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
import world_3 as sim  # noqa: E402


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


def snapshot(world, **params):
    return {"exposures": read_all(world, **params),
            "summary": world.service.get("/summary", world.ops, **params),
            "deployments": {d: world.service.get(f"/deployments/{d}", world.ops, **params)
                            for d in sorted(world.deployments)}}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("url")
    ap.add_argument("--profile", default="staggered")
    ap.add_argument("--seed", type=int, default=3)
    ap.add_argument("--days", type=int, default=90)
    a = ap.parse_args()
    quarter = sim.make_quarter(a.seed, profile=a.profile, days=a.days)
    service = sim.Http(a.url)
    world = sim.World(quarter, service, 3)
    live = {}
    while not world.finished():
        day = world.day
        world.step()
        live[day] = snapshot(world)
    bad = 0
    for day in sorted(live):
        past = snapshot(world, as_of=day)
        for part in ("exposures", "summary", "deployments"):
            if past[part] != live[day][part]:
                bad += 1
                if bad <= 5:
                    print(f"MISMATCH day {day} {part}: live {str(live[day][part])[:300]} / as_of {str(past[part])[:300]}")
    sim.audit(world, days="all")
    print(f"profile {a.profile} seed {a.seed}: {len(live)} days x 3 parts compared, {bad} mismatches; "
          f"world_3.audit(days='all') ok; slowest {service.slowest:.3f}s over {service.calls} calls")


if __name__ == "__main__":
    main()
