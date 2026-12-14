"""S5 loss comparison: play world_1.make_quarter(seed) against the baseline service and the
candidate service, audit both, report loss and held.quarter_score(candidate, baseline).

Usage (from anywhere):
  C:\\a158\\.venv\\Scripts\\python.exe notes/probes/compare_loss.py \\
      --baseline http://127.0.0.1:8113 --candidate http://127.0.0.1:8103 --seeds 1 2 3 [--largest]
"""
import argparse
import json
import pathlib
import sys
import time

KICKOFF = pathlib.Path(r"C:\a158\starfield-buildathon-2026")
sys.path.insert(0, str(KICKOFF))
sys.path.insert(0, str(KICKOFF / "challenges" / "exposure" / "test"))

import importlib  # noqa: E402

import held  # noqa: E402

sim = None


STAGE = 1


def play(url, quarter):
    service = sim.Http(url)
    started = time.monotonic()
    try:
        world = sim.World(quarter, service, STAGE)
        world.play()
        sim.audit(world)
        return {"loss": world.result.loss, "audit": "clean", "calls": service.calls,
                "slowest_s": round(service.slowest, 3), "wall_s": round(time.monotonic() - started, 1)}
    except Exception as error:  # noqa: BLE001
        return {"loss": None, "audit": f"{type(error).__name__}: {error}"[:400],
                "calls": service.calls, "slowest_s": round(service.slowest, 3)}
    finally:
        service.close()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--baseline", default="http://127.0.0.1:8113")
    ap.add_argument("--candidate", default="http://127.0.0.1:8103")
    ap.add_argument("--seeds", type=int, nargs="+", default=[1, 2, 3])
    ap.add_argument("--stage", type=int, default=1, help="world_<stage> to play")
    ap.add_argument("--profile", default=None, help="world_3 profile: standard, shared, staggered")
    ap.add_argument("--largest", action="store_true", help="use world_1.largest() sizes")
    args = ap.parse_args()
    global sim, STAGE
    STAGE = args.stage
    sim = importlib.import_module(f"world_{args.stage}")
    sizes = (sim.largest(args.profile) if args.profile else sim.largest()) if args.largest else {}
    if args.profile:
        sizes["profile"] = args.profile
    rows = []
    for seed in args.seeds:
        quarter = sim.make_quarter(seed, **sizes)
        base = play(args.baseline, quarter)
        cand = play(args.candidate, quarter)
        score = None
        if base["loss"] and cand["loss"] is not None:
            score = held.quarter_score(cand["loss"], base["loss"])
        row = {"seed": seed, "profile": args.profile, "largest": args.largest, "baseline": base, "candidate": cand,
               "quarter_score": score,
               "lower": cand["loss"] is not None and base["loss"] is not None and cand["loss"] < base["loss"]}
        rows.append(row)
        print(json.dumps(row), flush=True)
    ok = all(r["lower"] and r["baseline"]["audit"] == "clean" and r["candidate"]["audit"] == "clean" for r in rows)
    print("VERDICT:", "candidate lower on every seed, audits clean" if ok else "NOT accepted")


if __name__ == "__main__":
    main()
