# Stage 3 — Reviewer check (task #10)

- **Reviewed:** branch `s3-service` at **444e603**, which replaces 91418b2. `stage-1/` and `stage-2/` are unchanged since `stage-2-safe` (1a3123d).
- **Clean clones:** `reviewer-s3-1` (91418b2) and `reviewer-s3-2` (444e603), cloned fresh from origin.git.
- **How it ran:** as RUN.md says. Stage 3 used `python stage-3\app.py` on 8302, pinned to 2 CPUs (affinity 0xC). Stage 2 used `python stage-2\app.py` on 8202, pinned to affinity 0x3.
- **Dependencies:** Python 3.12 standard library only. Unit tests: 49 OK. There are no dependencies to store.

## Verdict: **PASS**

## Harness (`--stages 1 2 3 --implementation-stage 3 --previous-base-url http://127.0.0.1:8202`)

| Commit | Out folder | Result |
|---|---|---|
| 91418b2 | checks\reviewer-s3-9141-1 | stage 1: pass (8), stage 2: pass (12), stage 3: pass (6), highest contiguous stage: 3 |
| 444e603 | checks\reviewer-s3-444e-1 | stage 1: pass (8 passed in 8.25s), stage 2: pass (12 passed in 15.81s), stage 3: pass (6 passed in 6.54s), highest contiguous stage: 3 |

## Blind sets (spec text only; kept outside the repo)

- **Stage-3 set, 87 checks:**
  - `requires` validation (count, own package, duplicates, names, ranges in the ecosystem, extra and missing fields, null and non-list);
  - `via` (two clients, top-level itself, chain, cycle → [], a running version that requires nothing, a requirement that doesn't hold still counting as an edge, same-version lookup, isolation between ecosystems);
  - plans (the spec's libz/api/worker example with 3, 2 and 10 slots, requirements on and of upgraded packages, sets of one deployment's upgrades, and a required package the deployment doesn't run);
  - `as_of` on exposures, summary and deployments (exploited and overdue as of a day, criticality changes, days with no requests, 18 bad values, team access, via-as-of, reopening);
  - stage-2 export → stage-3 import (replay byte-identical, `as_of` floor 422, plan continues).
  - **Results:** 87/87 ×3 on 444e603, and 87/87 ×3 on 91418b2.
- A real `"requires": null` gets 422 (check Q10b), consistent with the spec judge withdrawing S3-1.
- **Stage-1 and stage-2 sets against stage 3:** 161/166 and 233/235. Every failure is an exact-shape check that now sees fields later stages add (`ecosystem`, `requires`, `via`). The stage-2 and stage-3 specs require those fields, so they are not defects.

## `as_of` against my own day-by-day recording (`notes/review-scripts/asof_record.py`)

- The kickoff's `world_3.World` drives a quarter one day at a time.
- After each day, before anything of the next day is sent, the script records the live `GET /exposures` (all pages) and every `GET /deployments/{id}`.
- At the end it compares `as_of=d` for every day:
  - exposures, with exploited and overdue recomputed for day d;
  - summary, with counts and risk recomputed from the recorded rows and criticalities;
  - every deployment.

| Commit | Quarter | Kill | Result |
|---|---|---|---|
| 91418b2 | shared, seed 2, 90 days | — | 90/90 days match; world_3.audit ok; slowest call 0.250 s |
| 444e603 | standard, seed 1, 90 days | `taskkill /F` after day 45, restart, both pinned | days 0–45 re-compared right after the restart: 0 mismatches. All 90 days at the end: 0 mismatches. world_3.audit ok; slowest call 0.032 s |

## 50 in flight (stage 3 pinned to 2 CPUs)

Setup: 300 deployments × 30 packages, 600 advisories (180k open exposures), then 20 days of churn (100 rescans a day). Half the reads use `as_of`. Each round has 50 simultaneous requests: exposures, summary, deployments, team exposures, 30-package scans, releases, and plans with slots 1000.

| Packages | Run 1 worst | Run 2 | Run 3 | Failures |
|---|---|---|---|---|
| plain | 0.211 s | 0.099 s | 0.108 s | 0 |
| heron | 0.201 s | 0.218 s | 0.112 s | 0 |

## Hard kill mid-traffic, then restart (stage 3, `kill_check.py --eco --affinity 12`)

- Traffic was wren, heron and crane releases, advisories, multi-ecosystem scans, yanks, freezes, changes and plans.
- 386 responses replayed with identical status and body, 0 mismatches. The highest day (33) was kept.

## Dashboard (Chromium)

`DASHBOARD: 42/42 passed` on stage 3 (444e603).

## Dockerfile (read only)

`stage-3/Dockerfile` is identical to stage 2's (python:3.12-slim, stdlib, PORT, /data VOLUME). It was not built or run.

## Weakest remaining points

1. The container has never been run here.
2. The requires-aware default planner is new in 444e603. Its loss advantage comes from the Builder's own numbers; the spec judge's comparison is still pending.
3. The `as_of` recording covered 2 of the 3 profiles (shared and standard), not staggered.

All services I started (8202, 8302) are stopped.

# Final clean check: tag `stage-3-safe` → 7f8bc10

- Fresh `git clone --branch stage-3-safe origin.git reviewer-final3` checks out 7f8bc10. The `stage-1/`, `stage-2/` and `stage-3/` trees are identical to 444e603 (6648e3d, 486691d, e1d1192).
- Started exactly as each RUN.md says: `python stage-2\app.py` on 8202 and `python stage-3\app.py` on 8302, with PORT and DATA_DIR set. Each was pinned to 2 CPUs (0x3 and 0xC).
- **Harness** (checks\reviewer-s3-final-1):
  - `stage 1: pass` — `8 passed in 8.19s`
  - `stage 2: pass` — `12 passed in 20.34s`
  - `stage 3: pass` — `6 passed in 6.75s`
  - `highest contiguous stage: 3`
- **Dashboard (Chromium):** `DASHBOARD: 42/42 passed`.
- **Hard kill and restart** (`kill_check.py --eco --affinity 12`, wren/heron/crane traffic with yanks, freezes, changes and plans): see the result line below.
  375 responses replayed with identical status and body, 0 mismatches. The highest day (32) was kept.

## Verdict: **PASS**

The container path has still never been executed here. All services stopped.
