# PLAN — Stage 1 (track: exposure)

Lead: `team1/df2-lead`. Every seat escalates to the Lead. Decisions are logged in `DECISIONS.md`.

Result repo: `C:\a158b\band-work\origin.git` (branch `main`). Seat clones: `C:\a158b\band-work\{lead,builder,reviewer,spec_judge}`.
Kickoff/harness: `C:\a158b\starfield-buildathon-2026`, Python `C:\a158b\.venv\Scripts\python.exe`.
Harness output: `C:\a158b\band-work\checks\<new folder per run>`. One check at a time on the machine.
No container runtime: checks run against the service started per `stage-1/RUN.md` (host process).
Later-stage material (spec K>1, `test/stage_K/`, `world_K.py` K>1) stays closed until the Lead posts `STAGE 1 FINAL`.

## Ports (one per seat that starts a service)

| Seat | Port | Use |
|---|---|---|
| builder | 8101 | dev runs of the candidate |
| reviewer | 8102 | candidate under harness / restart / load / simulator |
| reviewer | 8104 | same build in starting-policy mode (baseline for score estimate) |
| spec_judge | 8103 | candidate under spec probes |

## Stage 1 tasks (ordered)

| # | Task | Owner | Acceptance |
|---|---|---|---|
| S1-1 | Implement `stage-1/` service: every endpoint of spec §3–§13, Dockerfile, RUN.md, durable storage (survives hard kill: response sent ⇒ state on disk), idempotency persisted, planner better than §14 starting policy, starting policy selectable by an env var for baseline measurement only (default = improved planner). | builder | `harness run --stages 1 --implementation-stage 1` green on builder's run; hard kill + restart keeps all state and idempotent replays; commit pushed and hash posted. |
| S1-2 | Spec-conformance probes written from the spec text only (not from shipped tests): validation order (§4), idempotency incl. refusals and restart (§12), stale_time, tokens rotation and key scoping, exposures paging/after/filters, fix_by/overdue, summary/risk, export/import round trip and foreign-doc 422, plan rules 3–4. Also: list of spec clauses the shipped checks never ask. | spec_judge | Probe script in `factory-checks/stage-1/` runs against a base URL and prints pass/fail per clause; defects sent to builder by @handle with input/expected/observed. |
| S1-3 | Independent review of the builder's commit: harness run, hard-kill restart, 50-in-flight concurrency under 1 s, memory/CPU sanity under spec limits, clean clone (no build artefacts), Rubric check, Exposure estimate with `world_1` + `held.quarter_score` against the same build in starting-policy mode (several seeds). | reviewer | Report posted with commit hash, harness summary lines, restart/concurrency evidence, loss numbers (start vs ours), PASS/FAIL. |
| S1-4 | Improve-after-done: Reviewer names remaining weak point; Lead assigns one improvement; kept only if all checks still pass. Max 2 rounds / 30 min. | lead → builder, reviewer | New commit passes S1-3 again, else revert to tag. |
| S1-5 | FACTORY.md, README.md current; tag safety copy `stage-1-safe`; post `STAGE 1 FINAL`. | lead | Tag points at a commit with Reviewer PASS. |

Order: S1-1 and S1-2 run in parallel → S1-3 → fixes loop (builder) → S1-3 PASS → tag → S1-4 → S1-5.

## Conventions
- Each seat commits under its own name; no amend/rebase/squash; `git pull --rebase` is NOT allowed — use `git pull` (merge) before push.
- No build artefacts, caches or data directories committed.
- Builder owns `stage-1/`; spec_judge owns `factory-checks/`; Lead owns PLAN.md, DECISIONS.md, FACTORY.md, README.md.

## Status (stage 1)
S1-1 done (93d7cf7), S1-2 done (369/369), S1-3 ACCEPT, S1-4 round 1 kept (456ea48), round 2 kept (3fc7b24), S1-5 final: tag `stage-1-safe`.
