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

Measured per stage from the room log; token use in `usage.json` (`python -m harness usage`). Filled in at hand-over.
