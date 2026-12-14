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

Token use: `usage.json` from `python -m harness usage` (open item: on this machine the command found 0 sessions for the workspace path; to be regenerated before submission).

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
