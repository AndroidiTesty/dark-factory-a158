# Night Shift: Dark Factory — result repository

Track: **exposure**. Team: Night Shift (team1).

This repository holds a service built by a four-seat agent factory in Band Desktop, plus the
factory's own records. There is one folder per completed stage.

| Path | What it is |
|---|---|
| `stage-1/` | Stage 1 service (Python 3.12 stdlib). `stage-1/RUN.md` gives the Docker and host commands. |
| `factory-checks/stage-1/` | Spec-conformance probes the spec_judge seat wrote from the spec text only. |
| `PLAN.md` | The Lead's current plan: tasks, owners, acceptance criteria and ports. |
| `DECISIONS.md` | Ambiguities and disputes the Lead settled, each with its reason. |
| `FACTORY.md` | How the factory works: seats, design choices, costs and failure handling. |

The tag `stage-1-safe` marks the last stage-1 commit that passed the Reviewer's full check.

How to read the history: each seat commits under its own name (Lead, builder, reviewer,
spec_judge). The commit history is never rewritten. Every commit traces to a task on the room's
board (#1, #2 and so on).
