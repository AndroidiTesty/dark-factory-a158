# PLAN — Stage 1 (track: exposure)

Owner of this plan: Lead (`@team1/df-lead`). Stage spec: `C:\a158\starfield-buildathon-2026\challenges\exposure\spec\stage-1.md`
(also pasted in full in the room kickoff message). Later stages' files stay closed until the Lead posts `STAGE 1 FINAL`.

## Ports (one per seat that starts a service)

| Seat | Port |
|---|---|
| Builder | 8101 (dev), 8111 (starting-policy build for loss comparison) |
| Reviewer | 8102 |
| Spec judge | 8103 (service under test), 8113 (starting-policy build) |
| Lead | none |

Harness output: `C:\a158\band-work\checks\<seat>-<short-label>-<n>` — a new folder every run. One harness run at a time on the machine; announce start/finish on your task.

## Tasks (ordered)

| # | Task | Owner | Acceptance |
|---|---|---|---|
| S1 | Build the stage-1 service in `stage-1/`: `Dockerfile`, `RUN.md`, source. Every endpoint, error code and check order of the spec; durable storage committed before each response; idempotent replay incl. after restart; `/_test/reset`, `/_test/export`, `/_test/import`; plans by the §14 starting policy, selectable at start (env `PLANNER=baseline`) so it can be compared later. | Builder | Local harness run `--stages 1 --implementation-stage 1` all green on port 8101; RUN.md command starts it from a clean clone with no manual setup; commit pushed. |
| S2 | Spec matrix: walk the stage-1 spec clause by clause, write `notes/stage-1-spec-matrix.md` (clause → expected behaviour → covered by shipped checks? yes/no). Then probe the Builder's pushed commit on port 8103 for every "no" row with your own scripted requests (outside `stage-1/`), and send each reproducible defect to the Builder. | Spec judge | Matrix committed; every uncovered clause probed; defects reported with input / expected / observed. |
| S3 | Independent check of the Builder's pushed commit: fresh pull, start per RUN.md on 8102, harness run; hard-kill (taskkill /F) mid-traffic and restart, verify every earlier response still holds and an idempotent retry replays; 50 concurrent requests; clean-clone check (no container runtime here). Write the report in `notes/stage-1-review.md`. | Reviewer | Report with commit hash, harness summary lines, kill/restart evidence; verdict PASS or FAIL with defects sent to Builder. |
| S4 | Safety tag `stage-1-safe` on the first commit the Reviewer passes. | Lead | Tag pushed. |
| S5 | Better planner: lower quarter loss than the §14 policy without breaking §1 rules 3–4 (rule 4: never fewer than `slots` upgrades while an allowed upgrade would still close an open exposure). | Builder | Spec judge plays `world_1.make_quarter(seed)` for ≥3 seeds against `PLANNER=baseline` (8113) and the default (8103), `world_1.audit` clean, reports losses and `held.quarter_score`; Reviewer re-runs S3 checks green. Kept only if all checks pass. |
| S6 | `FACTORY.md`, `README.md`, `mandates/` current. | Lead | Files describe seats, flow, costs, failure handling. |
| S7 | Final: Reviewer's clean check on the tagged commit → `STAGE 1 FINAL`. | Lead | Reviewer report on the tagged commit. |

## Rules for every seat
- Build to the spec, never to the shipped tests. Tests are for wiring only.
- Commit under your own name; no amend/rebase/squash. `git pull --no-rebase` before pushing.
- Builder alone edits `stage-1/`. Others write only under `notes/` (and their own scratch outside the repo).
- Every defect report: input, expected (with spec section), observed, commit hash.
- Escalate disagreements to the Lead; decisions go to `DECISIONS.md`.

## Status (stage 1)
- S1 done (Builder, d86102d → 3954b6f). S2 done (Spec judge: matrix + probes, no defects). S3: FAIL d86102d, FAIL cf4646f (latency), PASS 870cbac, PASS 3954b6f (pinned to 2 CPUs). S4: tag `stage-1-safe` → 870cbac, moved to main fb809e8 (= 3954b6f tree) after Reviewer + Spec judge PASS. S5 done (planner, loss −47–56% vs §14). S6 docs current. S7 pending: Reviewer clean check on the tagged commit.
