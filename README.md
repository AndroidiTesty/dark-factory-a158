# Night Shift: Dark Factory — result repository

Track: **exposure**. Team: Night Shift (team1).

This repository holds a service built by a four-seat agent factory in Band Desktop, plus the
factory's own records. There is one folder per completed stage.

| Path | What it is |
|---|---|
| `stage-1/` | Stage 1 service (Python 3.12 stdlib). `stage-1/RUN.md` gives the Docker and host commands. |
| `stage-2/` | Stage 2 service: `stage-1/` carried forward with ecosystems, version orders, shared slots, yanks, freezes, stage-1 import and the operations dashboard (`GET /dashboard`). `stage-2/RUN.md` gives the commands. |
| `stage-3/` | Stage 3 service: `stage-2/` carried forward with release requirements, `via`, requirement-aware plans, `as_of` reads and stage-2 import. |
| `stage-4/` | Stage 4 service: `stage-3/` carried forward with amendments and withdrawals, late exploits, exposures by moment, late scans, `known` reads, accepted risk and stage-3 import. |
| `factory-checks/stage-1/` | Spec-conformance probes the spec_judge seat wrote from the spec text only. |
| `factory-checks/stage-2/` | Stage-2 probes: the API, the dashboard in Chromium (Playwright), and a rerun of the stage-1 probes. |
| `factory-checks/stage-3/` | Stage-3 probes, including the restart of the `as_of` history. |
| `factory-checks/stage-4/` | Stage-4 probes, including the restart of the full history. |
| `mandates/` | One mandate per seat (lead, builder, spec_judge, reviewer), each naming its harness and model. |
| `PLAN.md` | The Lead's current plan: tasks, owners, acceptance criteria and ports. |
| `DECISIONS.md` | Ambiguities and disputes the Lead settled, each with its reason. |
| `FACTORY.md` | How the factory works: seats, design choices, costs and failure handling. |

The tags `stage-1-safe` to `stage-4-safe` mark the final commit of each stage, each on code the Reviewer accepted.

How to read the history: each seat commits under its own name (Lead, builder, reviewer,
spec_judge). The commit history is never rewritten. Every commit traces to a task on the room's
board (#1, #2 and so on).
