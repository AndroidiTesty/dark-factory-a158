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

# PLAN — Stage 2 (track: exposure)

`stage-1/` is frozen at tag `stage-1-safe`. Stage 2 lives in `stage-2/`, a copy of `stage-1/` extended to the stage-2 spec.
Later-stage material (spec 3-4, `test/stage_3..4`, `world_3..4.py`) stays closed until `STAGE 2 FINAL`.
Check: `python -m harness run --track exposure --base-url http://127.0.0.1:<stage-2 port> --previous-base-url http://127.0.0.1:<stage-1 port> --stages 1 2 --implementation-stage 2 --out C:\a158b\band-work\checks\<new>`

## Ports

| Seat | Stage-2 service | Stage-1 service (previous) | Other |
|---|---|---|---|
| builder | 8201 | 8101 | |
| reviewer | 8202 | 8102 | 8204 stage-2 in starting-policy mode |
| spec_judge | 8203 | 8103 | |

## Stage 2 tasks

| # | Task | Owner | Acceptance |
|---|---|---|---|
| S2-1 | Copy `stage-1/` to `stage-2/` (no `.git`), then extend: ecosystems, four version grammars and orders, slot sharing, yanks, freezes, import of a stage-1 export, starting policy for stage 2 behind the env var, improved planner as default. | builder | Own harness run (stages 1 2) green; hard-kill restart; stage-1 export imports; hash posted. |
| S2-2 | Dashboard `GET /dashboard` in `stage-2/`: every listed `data-testid`, coherent, responsive, clear in its error, empty and loaded states, no external host. | builder (after S2-1 API is pushed) | Browser probe by spec_judge passes; reviewer's rubric check. |
| S2-3 | Spec-only probes `factory-checks/stage-2/`: version grammar and order in each ecosystem (incl. same-version-written-differently), slots, yanks, freezes, stage-1 import, ecosystem filter, dashboard states (Playwright, Chromium from the venv); list of clauses the shipped checks never ask. Also rerun stage-1 probes against `stage-2/`. | spec_judge | Probes committed; results on latest builder hash posted; defects to builder. |
| S2-4 | Independent review: harness with `--previous-base-url`, hard kill, 50 in flight, `world_2` estimate against starting-policy mode (>=3 seeds), clean clone, Rubric incl. App (dashboard). | reviewer | ACCEPT/REJECT with evidence. |
| S2-5 | Tag `stage-2-safe`; improve-after-done (max 2 rounds / 30 min); FACTORY.md/README; `STAGE 2 FINAL`. | lead | Tag on a Reviewer-ACCEPTed commit. |
| S2-M | Each seat commits its own mandate as `mandates/<seat>.md` (starts with `Harness:` and `Model:`; generic: no track vocabulary). | each seat | File present, `harness check` mandate lines pass. |

## Status (stage 2)
S2-1/S2-2 done (67efffb), S2-3 probes pass, S2-4 ACCEPT, S2-5 round 1 kept (c938718), round 2 not run (DECISIONS.md #9). Tag `stage-2-safe`.

# PLAN — Stage 3 (track: exposure)

`stage-1/` and `stage-2/` are frozen at their tags. Stage 3 lives in `stage-3/`, a copy of `stage-2/` extended to the stage-3 spec.
Stage 4 material stays closed until `STAGE 3 FINAL`.
Check: `python -m harness run --track exposure --base-url http://127.0.0.1:<s3> --previous-base-url http://127.0.0.1:<s2> --stages 1 2 3 --implementation-stage 3 --out C:\a158b\band-work\checks\<new>`

## Ports

| Seat | Stage-3 | Stage-2 (previous) | Other |
|---|---|---|---|
| builder | 8301 | 8201 | |
| reviewer | 8302 | 8202 | 8304 stage-3 in starting-policy mode |
| spec_judge | 8303 | 8203 | |

## Stage 3 tasks

| # | Task | Owner | Acceptance |
|---|---|---|---|
| S3-1 | Copy `stage-2/` to `stage-3/`; requires on releases; `via`; rule 3 (requirements hold after a deployment's upgrades together) and the new rule 4 (sets of upgrades); `as_of` on exposures, summary and deployment; stage-2 export import; the stage-3 starting policy behind the env var; improved planner (the structural change carried over from decision 9) as the default. | builder | Own harness run (stages 1 2 3) green; hard-kill restart keeps history for `as_of`; `as_of` and plans stay under 1 s at the §2 volume; hash posted. |
| S3-2 | Spec-only probes `factory-checks/stage-3/`: requires validation, `via` (diamonds, cycles, empty), rules 3 and 4 with sets (the spec's example and variants), `as_of` (every field, 422 order after limit/after, the import floor), stage-2 import; rerun of the stage-1 and stage-2 probes against stage 3; list of clauses the shipped checks never ask. | spec_judge | Probes committed; results on latest builder hash; defects to builder. |
| S3-3 | Independent review: harness with `--previous-base-url`, hard kill, 50 in flight including `as_of` reads, `world_3` estimate over every profile in `world_3.PROFILES` (>=2 seeds each) against starting-policy mode, clean clone, Rubric. | reviewer | ACCEPT/REJECT with evidence. |
| S3-4 | Tag `stage-3-safe`; improve-after-done; docs; `STAGE 3 FINAL`. | lead | Tag on a Reviewer-ACCEPTed commit. |

## Status (stage 3)
S3-1 done (bad3918), S3-2 probes pass, S3-3 correctness ACCEPT + planner RETURN, round 1 kept (74a22c6), no round 2 (DECISIONS.md #12). Tag `stage-3-safe`.

# PLAN — Stage 4 (track: exposure)

`stage-1/`..`stage-3/` are frozen at their tags. Stage 4 lives in `stage-4/`, a copy of `stage-3/` extended to the stage-4 spec.
Check: `python -m harness run --track exposure --base-url http://127.0.0.1:<s4> --previous-base-url http://127.0.0.1:<s3> --stages 1 2 3 4 --implementation-stage 4 --out C:\a158b\band-work\checks\<new>`

## Ports

| Seat | Stage-4 | Stage-3 (previous) | Other |
|---|---|---|---|
| builder | 8401 | 8301 | |
| reviewer | 8402 | 8302 | 8404 stage-4 in starting-policy mode |
| spec_judge | 8403 | 8303 | |

## Stage 4 tasks

| # | Task | Owner | Acceptance |
|---|---|---|---|
| S4-1 | Copy `stage-3/` to `stage-4/`; amendments, withdrawals, late exploit `since`, exposures over time (moment order, fix_by from severity on the day read), late scans (14 days), `known` with `as_of`, acceptances, failed upgrades, stage-3 import; stage-4 starting policy behind the env var; improved planner (skips accepted, values fix_by moves). | builder | Own harness (stages 1-4) green; hard kill keeps the full history; reads under 1 s; hash posted. |
| S4-2 | Spec-only probes `factory-checks/stage-4/` for every stage-4 clause, plus reruns of the stage 1-3 probes against stage 4; list of clauses the shipped checks never ask. | spec_judge | Probes committed; results on latest hash; defects to builder. |
| S4-3 | Independent review: harness with `--previous-base-url`, hard kill, 50 in flight with `as_of`/`known` reads, `world_4` over every profile against starting-policy mode, clean clone, Rubric. | reviewer | ACCEPT/REJECT with evidence. |
| S4-4 | Tag `stage-4-safe`; improve-after-done; docs; `STAGE 4 FINAL`. | lead | Tag on a Reviewer-ACCEPTed commit. |

## Status (stage 4)
S4-1 done (8c36e56; defect fixed in 640d585), S4-2 probes pass, S4-3 ACCEPT 640d585, round 1 kept (ed71369), no round 2 (DECISIONS.md #18). Tag `stage-4-safe`.
