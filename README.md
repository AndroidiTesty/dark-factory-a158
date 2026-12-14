# Night Shift: Dark Factory — result repository

Track: **exposure**. Team: team1 (Night Shift).

How to read this repository:

- `stage-1/` — the stage-1 service: `Dockerfile`, `RUN.md`, source. Start it as its `RUN.md` says.
- `stage-2/` — the stage-2 service (ecosystems, yanks, freezes, shared slots, stage-1 import, `/dashboard`).
- `stage-3/` — the stage-3 service (release requirements, `via`, upgrade sets, `as_of` history, stage-2 import).
- `stage-4/` — the stage-4 service (amendments, withdrawals, late exploits, late scans, `known` reads, acceptances, stage-3 import).
- `usage.json` — token use per model (and per seat), see FACTORY.md for how it was produced.
- `FACTORY.md` — the factory: seats, flow, design choices, failure handling, time and spend.
- `mandates/` — one mandate per seat (harness and model on the first lines).
- `PLAN.md` — the current stage's ordered plan with owners, acceptance criteria and ports.
- `DECISIONS.md` — ambiguities and disagreements resolved by the Lead, with reasons.
- `notes/` — spec matrix, probe scripts and review reports from the Spec judge and Reviewer.

Status: stage 1 complete (tag `stage-1-safe`); stage 2 complete (tag `stage-2-safe`); stage 3 complete (tag `stage-3-safe`); stage 4 complete (tag `stage-4-safe`).
