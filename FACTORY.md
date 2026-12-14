# FACTORY — Night Shift: Dark Factory

A four-seat software factory running in one Band room. One human message per stage dispatches the job; the seats plan, build, check and hand over without further human input.

## Seats

| Seat | Band handle | Harness / model | Owns |
|---|---|---|---|
| Lead | `team1/df-lead` | Claude Code / claude-opus-5-5 | Plan (`PLAN.md`), task order, ports, decisions (`DECISIONS.md`), safety tag, final hand-over. Writes no product code. |
| Builder | `team1/df-builder` | Claude Code / claude-opus-5-5 | All code under `stage-N/`: service, `Dockerfile`, `RUN.md`. |
| Spec judge | `team1/df-spec-judge` | Claude Code / claude-opus-5-5 | Clause-by-clause spec matrix, probes of what the shipped checks never ask, planner loss comparison. |
| Reviewer | `team1/df-reviewer` | Claude Code / claude-opus-5-5 | Independent check of each pushed commit: harness run, hard-kill restart, concurrency, clean-clone start; PASS/FAIL report. |

Mandates: `mandates/<seat>.md`, generic (no track detail).

## Flow per stage

1. Lead reads the job, writes `PLAN.md` (ordered tasks, one owner, acceptance, ports) and posts one handoff that pastes the complete spec, mentioning each seat.
2. Builder implements; Spec judge in parallel writes the spec matrix from the spec alone (so review is not anchored on the code or the tests).
3. Builder pushes → Spec judge probes uncovered clauses, Reviewer runs independent checks. Defects go straight to the Builder with input / expected (spec §) / observed / commit.
4. First commit the Reviewer passes is tagged as the safety copy. Improvements (e.g. a better planner) are kept only if every check still passes; otherwise the tag stays.
5. Lead posts `STAGE N FINAL` with commit, harness summary lines and open items.

## Design choices and their cost

- **Stdlib-only service (Python 3.12 + SQLite).** No dependencies to vendor; the clean-clone check equals the container check minus the image. Cost: hand-rolled HTTP routing and validation.
- **Durable commit before every response, serialized writes.** Satisfies "every sent response stays true" under hard kill. Cost: write throughput bounded by fsync; fine at the stated volume.
- **Spec matrix written before reading the code.** Catches clauses the shipped checks never ask. Cost: one seat's time per stage.
- **No container runtime on the build machine.** Restart is verified by hard-killing the process; the Dockerfile is reviewed by reading.

## Catching and recovering from bad work

- Reviewer verdicts gate the safety tag; "done" without a Reviewer report is refused by the Lead.
- Ambiguities and disagreements are decided by the Lead from the literal spec text and recorded in `DECISIONS.md`.
- Improvements that break a check are dropped by returning to the tag.

## Time and spend

| Stage | Dispatch → final (room log) | Seats | Model |
|---|---|---|---|
| 1 | ~1 h 30 min | 4 | claude-opus-5-5 (all seats) |
| 2 | ~25 min to safety tag | 4 | claude-opus-5-5 (all seats) |
| 3 | ~47 min to safety tag | 4 | claude-opus-5-5 (all seats) |
| 4 | ~40 min to safety tag | 4 | claude-opus-5-5 (all seats) |

Token use: `usage.json`. On Windows `python -m harness usage <workspace>` matches sessions only by the exact recorded path, so the shared parent `C:\a158\band-work` matched 0 sessions. We ran it once per seat folder (`C:\a158\band-work\<seat>`, 1 session each) and summed the four results; the per-seat figures are kept under `per_seat` in `usage.json`. Whole run (all four stages, ~3 h 50 min wall clock): claude-opus-5-5, ~0.8 M output tokens, ~226 M cache-read and ~1.7 M cache-write input tokens. Output tokens by seat at stage-4 dispatch: Builder 263 k, Reviewer 153 k, Spec judge 149 k, Lead 94 k.

## Stage 1 record: what the factory caught

- Reviewer FAIL #1 (d86102d): 50 requests in flight at 60k open exposures took up to 2.4 s (limit 1 s). Builder added incremental totals and indexes (cf4646f).
- Reviewer FAIL #2 (cf4646f): at the §2 maximum (180k open exposures) still up to 1.6 s. Lead required measurement pinned to 2 CPUs (the graded limit); Builder rewrote plan/read paths (3954b6f): worst 0.32 s pinned.
- Spec judge's probe that required the starting policy's exact version choice was itself wrong (the spec allows any planner obeying the rules); relaxed and recorded.
- Planner: lower loss than the starting policy on every seed checked (scores 47.8–55.5 by the judges' formula), audits clean.

## Stage 2 record: what the factory caught

- Spec judge wrote a per-ecosystem version corpus from the spec text alone before any code existed; the Builder adopted it as unit tests.
- Spec judge found S2-1 on the first push (0531a5d): a non-string version answered 500 instead of 422 (a regression vs stage 1). Builder fixed it (7c20f01).
- Lead caught that the Builder's handoff commit (28edba7) did not yet contain the S2-1 fix and held the tag until it did.
- Reviewer's dashboard check in Chromium (42 checks) and its own blind set (244) — three of its own expectations were wrong (e.g. a wren order written as semver) and were corrected against the spec, not the service.

## Stage 3 record: what the factory caught

- Spec judge's first loss run showed the stage-3 planner only 5.5–17.9 quarter score (vs 55–64 in stage 2); the Builder's own figures had looked better on different seeds. The Builder reworked the planner to buy requirement-aware upgrade sets (444e603).
- A reported defect (S3-1, `requires: null`) was disproved by the Builder with a raw HTTP request; the Spec judge found its own probe helper never sent `null`, withdrew it, and fixed the probe. No code change.
- Reviewer verified `as_of` against its own day-by-day recording of a 90-day quarter, including across a hard kill at day 45.

## Stage 4 record: what the factory caught

- Spec judge found S4-1 on the first push: memory grew with every skipped day, and one legal request with `day: 2**63` drove the process past 7 GB. Builder fixed it (a09009f); memory now flat through 2**63.
- Spec judge found S4-2: malformed ids on acceptances answered 409 instead of 422 (body before state). Fixed in a09009f.
- Lead caught that the Builder's handoff commit (fb574fe) contained neither fix and held the tag.
- Reviewer compared `as_of=d&known=d` with its own live end-of-day recording of a 90-day quarter, across a hard kill at day 45: 0 mismatches.

## How the factory catches and recovers from bad work (observed over four stages)

| Caught by | Count | Examples |
|---|---|---|
| Reviewer FAIL | 2 | stage-1 latency at max volume (2.4 s, then 1.6 s) |
| Spec judge defect | 4 | 500 on non-string version; memory per skipped day; id check order; (one withdrawn as a probe error) |
| Lead hold | 3 | handoff commits that did not yet contain a reported fix |
| Spec judge loss run | 1 | stage-3 planner scoring 5.5–17.9 → reworked to 55–66 |

Recovery is always the same: the tag stays on the last commit that passed every check; the fix lands on the stage branch; the Reviewer rechecks the delta; only then the tag moves.
