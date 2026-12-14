# PLAN — Stage 2 (track: exposure)

Owner: Lead (`@team1/df-lead`). Spec: `C:\a158\starfield-buildathon-2026\challenges\exposure\spec\stage-2.md` (pasted in full in the Lead's stage-2 handoff). Stage-1 spec still applies. Stage 3–4 files stay closed until `STAGE 2 FINAL`.

## Ports

| Seat | stage-2 service | stage-1 service (`--previous-base-url`) | extra |
|---|---|---|---|
| Builder | 8201 | 8101 | 8211 baseline planner |
| Reviewer | 8202 | 8102 | — |
| Spec judge | 8203 | 8103 | 8213 baseline planner |
| Lead | none | | |

Harness (one run at a time on the machine, from `C:\a158\starfield-buildathon-2026`):
`C:\a158\.venv\Scripts\python.exe -m harness run --track exposure --base-url http://127.0.0.1:<s2 port> --previous-base-url http://127.0.0.1:<s1 port> --stages 1 2 --implementation-stage 2 --out C:\a158\band-work\checks\<seat>-s2-<label>-<n>`

## Tasks (ordered)

| # | Task | Owner | Acceptance |
|---|---|---|---|
| T1 | Copy `stage-1/` → `stage-2/` (no `.git`), extend: ecosystems (4 version grammars + orders, "same version" equality), slot sharing, yanks, freezes, stage-1 export import, `ecosystem` filter, dashboard. `stage-1/` untouched. Baseline planner = stage-2 §14 policy verbatim (`PLANNER=baseline`). | Builder | Harness `--stages 1 2` green on 8201 with stage-1 on 8101; hard kill/restart; 50-in-flight at max volume pinned to 2 CPUs worst < 0.5 s; pushed. |
| T2 | Stage-2 spec matrix (`notes/stage-2-spec-matrix.md`) + version-order probe corpus per ecosystem (ordering tables written from the spec text alone) + probes of every uncovered clause, incl. stage-1 export → stage-2 import. | Spec judge | Matrix + probes committed; defects to Builder. |
| T3 | Independent check of Builder's commit: harness, kill/restart, concurrency, clean clone, dashboard in Chromium (states: before open, bad token, filter, refresh, 50-row cap). | Reviewer | `notes/stage-2-review.md` PASS/FAIL. |
| T4 | Safety tag `stage-2-safe` on first Reviewer PASS. | Lead | tag pushed |
| T5 | Planner using slot sharing (one slot covers many deployments for non-plain packages) beating the stage-2 baseline; loss compared with `world_2` ≥ 3 seeds. | Builder; evaluation Spec judge | lower loss every seed, audit clean, Reviewer green |
| T6 | Docs current; final clean check; `STAGE 2 FINAL`. | Lead / Reviewer | Reviewer PASS on tag |

## Rules for every seat
- Build to the spec, not the tests. Builder alone edits `stage-N/`; never edit `stage-1/` now. Others write under `notes/`.
- Own-name commits; `git pull --no-rebase`; no amend/rebase/squash.
- Defect report: input / expected (spec §) / observed / commit.

## Stage 1 (final)
Tag `stage-1-safe` → 5d459c0. Reviewer final clean check PASS (06853a5). See git history of this file for the stage-1 plan.

## Status (stage 2)
T1 done (Builder 0531a5d → 7c20f01, merged e97f8d5). T2 done (Spec judge: matrix, corpus, probes; S2-1 found and fixed). T3 PASS on 7c20f01. T4 tag `stage-2-safe` → 7c20f01. T5 pending: Spec judge loss comparison. T6 pending: final clean check.
