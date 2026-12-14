# PLAN — Stage 3 (track: exposure)

Owner: Lead. Spec: `C:\a158\starfield-buildathon-2026\challenges\exposure\spec\stage-3.md` (pasted in full in the Lead's stage-3 handoff). Stage-1 and stage-2 specs still apply. Stage-4 files stay closed until `STAGE 3 FINAL`.

## Ports

| Seat | stage-3 | stage-2 (`--previous-base-url`) | baseline planner |
|---|---|---|---|
| Builder | 8301 | 8201 | 8311 |
| Reviewer | 8302 | 8202 | — |
| Spec judge | 8303 | 8203 | 8313 |

Harness (one at a time): `C:\a158\.venv\Scripts\python.exe -m harness run --track exposure --base-url http://127.0.0.1:<s3> --previous-base-url http://127.0.0.1:<s2> --stages 1 2 3 --implementation-stage 3 --out C:\a158\band-work\checks\<seat>-s3-<label>-<n>`

## Tasks (ordered)

| # | Task | Owner | Acceptance |
|---|---|---|---|
| T1 | Copy `stage-2/` → `stage-3/`; add `requires`, `via`, rule 3 (requirements hold after a deployment's upgrades) and new rule 4 (sets of upgrades of one deployment), `as_of` on exposures/summary/deployment, stage-2 export import. Baseline = stage-3 starting policy verbatim. `stage-1/`, `stage-2/` untouched. | Builder | Harness `--stages 1 2 3` green; kill/restart; 50 in flight at max volume incl. `as_of` reads, 2 CPUs, worst < 0.5 s; plans < 1 s with requirement chains. |
| T2 | Stage-3 matrix + probes: requirement validation, `via` (diamonds, cycles, non-top-level), rule 3/4 with sets (the spec's libz/api/worker example and variants), `as_of` on every day incl. criticality/windows changes, exploited/overdue as of the day, stage-2 → stage-3 import + `as_of` floor. | Spec judge | Matrix + probes committed; defects to Builder. |
| T3 | Independent check incl. `as_of` correctness against a recorded day-by-day log, kill/restart, load, dashboard still green. | Reviewer | `notes/stage-3-review.md` PASS/FAIL |
| T4 | Tag `stage-3-safe` on first PASS. | Lead | |
| T5 | Planner loss vs stage-3 baseline with `world_3`, all 3 profiles (`standard`, `shared`, `staggered`), ≥ 1 seed each + largest. | Spec judge | lower on every play, audit clean |
| T6 | Docs, final clean check, `STAGE 3 FINAL`. | Lead / Reviewer | |

## Rules for every seat
- Build to the spec, not the tests. Builder alone edits `stage-N/`; never edit earlier stage folders. Others write under `notes/`.
- Own-name commits; `git pull --no-rebase`; no amend/rebase/squash.
- Defect report: input / expected (spec §) / observed / commit.

## Stage 1 (final)
Tag `stage-1-safe` → 5d459c0.

## Stage 2 (final)
Tag `stage-2-safe` → 1a3123d. Reviewer final clean check PASS (9820ce6).

## Status (stage 3)
T1 done (Builder d35d7e1 → 91418b2 → 444e603, merged 32c33e7). T2 matrix + probes done (S3-1 withdrawn: probe error). T3 PASS on 444e603. T4 tag `stage-3-safe` → 444e603. T5 pending: Spec judge loss comparison + staggered as_of recording. T6 pending.
