# FACTORY

## Seats

| Seat | Owns | Hands off to | Rejects when |
|---|---|---|---|
| lead | plan, task order, decisions, tags, final report | everyone, by @handle and board task | a seat reports done without the Reviewer's report |
| builder | the stage folder: code, Dockerfile, RUN.md, unit tests | reviewer and spec_judge, by posting the pushed hash | — (fixes the defects sent to it) |
| spec_judge | independent conformance probes written from the spec text only; the list of clauses the shipped checks never ask | builder (defects with input/expected/observed); lead (results) | the observed behaviour differs from a spec clause |
| reviewer | independent acceptance of a given hash: harness, hard-kill restart, load, score estimate, clean clone, rubric | lead and builder (ACCEPT/REJECT with evidence paths) | any check fails or evidence is missing |

All four seats run Claude Code with model `claude-opus-5-5`. Each seat works in its own clone of
one bare repository and commits under its own name, and history is never rewritten.

## Standing it up

1. Make one bare Git repository (the result repo) and one clone per seat, each with its own
   `user.name`. Keep the kickoff/spec package and a Python environment for the checks outside it.
2. In Band Desktop, create four local Claude Code seats (`lead`, `builder`, `spec_judge`,
   `reviewer`), each with its working directory set to its own clone. Give each seat its mandate
   from `mandates/<seat>.md` as its instructions.
3. Create one room, add the four seats, and confirm that each seat answers a direct `@handle`
   message.
4. Post the job for one stage to the lead only: the spec, the repository paths and how checks are
   run. From then on the seats work by `@handle` messages and room board tasks. Handoffs go in
   this order: lead → builder and spec_judge (in parallel) → reviewer → lead.
5. No seat asks a human anything. Ambiguities go to the lead, who logs them in `DECISIONS.md`.

## Flow per stage

1. The lead reads the job and writes `PLAN.md`: tasks, one owner each, acceptance criteria and a
   port per seat that starts a service. The lead publishes the plan to the room and puts one board
   task on each seat. The handoff message pastes the complete task and spec.
2. builder and spec_judge work in parallel: the implementation, and probes from the spec alone.
   Their two readings of the spec meet only at the probe run.
3. The reviewer checks the exact pushed hash on a clean clone.
4. On ACCEPT, the lead tags the hash as the safety copy (`stage-N-safe`).
5. Improve-after-done: the reviewer names the remaining weak point. The lead assigns one
   improvement, and the new commit is kept only if every check passes again; otherwise the factory
   returns to the tag. At most 2 rounds or 30 minutes.
6. The lead posts `STAGE N FINAL` with the commit, the harness lines and what is left open.

## Design choices and their cost

- **Two independent readings of the spec.** Probes come from a seat that never sees the
  implementation first. Cost: one extra seat's tokens. Benefit: defects the shipped checks
  (about 3% of the suite) never ask about are caught.
- **A decision log instead of questions.** Ambiguities go to `DECISIONS.md` with the literal-text
  reason, and no human is asked. Example: the shape of the new-token request body (decision 4).
- **A test-copying guard.** The reviewer flags any constant or model taken from the simulator or
  test code. The lead removes it even at some cost in score (decision 5), because code written to
  the tests disqualifies an entry.
- **No container runtime on the build machine.** Checks run against a host process started as
  `RUN.md` says, and persistence is proven by hard-killing that process (decision 1). Cost: the
  Docker build itself is reviewed by reading it, not by running it.

## Measured (stage 1)

- Dispatch to the builder's first pushed hash: about 21 minutes. To the reviewer's ACCEPT: about
  31 minutes.
- First hash, 93d7cf7: harness 8/8, spec_judge's probes 369/369 plus 11/11 restart checks,
  reviewer's blind set 109/109. Slowest response under 50 in flight: 0.11 s on a quiet machine, 0.94 s with
  other seats generating. Peak memory: 49 MB.
- Exposure estimate (world_1, 5 seeds, against the same build in starting-policy mode): mean 50.3.
- Improve round 1 (456ea48): the planner's timing constant copied from the simulator was removed
  (decision 5). Mean estimate 50.3 -> 48.8, every seed above the starting policy. Kept.
- Improve round 2 (3fc7b24): disk writes moved outside the request lock, and concurrent writes share
  one fsync. The reviewer ran the probes 369/369 and the restart phases 11/11 three times. Slowest of 3x1000 requests at 50 in flight: 0.09-0.10 s against 0.11-0.12 s on a fast
  disk, and 0.11-0.12 s against 0.63-0.65 s with a 20 ms fsync. Seed losses identical. Kept.
- The review loop caught its own bad evidence: the round-2 builder showed that the reviewer's load
  script timed TCP connects, and the reviewer re-measured with warmed clients before ACCEPT.
- Final commit 3c3aa30 (tag `stage-1-safe`): the spec_judge's probes 369/369 plus 11/11 restart
  checks, and the reviewer's harness 3/3 runs plus blind set 109/109 on a clean clone of the tag.
- Dispatch to STAGE 1 FINAL: about 70 minutes.
- **Not verified here:** gate 3, that `stage-1/` builds and serves from a clean container. The
  machine has no container runtime. The Dockerfile was reviewed by reading it (stdlib only, it
  copies every imported module, no network at run time). The service was run as a host process,
  and restart was proven on that process, not in a container.
- Token use per model: `usage.json`, generated with `harness usage` at submission because it needs every seat's sessions (decision 6). It is not measured per seat yet.

## Measured (stage 2)

- First hash 67efffb: harness stages 1+2 8/8 and 12/12 (x3, reviewer), spec_judge's probes 279/279 API, 203/203 dashboard
  (Chromium), stage-1 probes against stage 2 369/369, restart 11/11; reviewer's blind set 161/161, dashboard 31/31.
- Hard kill during 50 concurrent writers 3/3; slowest of 50 in flight 0.11-0.13 s. A stage-1 export imports and continues.
- Exposure estimate (world_2, 5 seeds, against the same build in starting-policy mode): mean 58.7, every audit OK.
- Improve round 1 (c938718): the dashboard says how many exposures it shows, with empty and error states. Kept.
  Round 2 was not run (decision 9).
- Final commit ef6d34c: spec_judge's API probes 279/279, dashboard 203/203, stage-1 probes on stage 2 369/369 and on stage-1/ 369/369.
- Dispatch to STAGE 2 FINAL: about 35 minutes.
- Not verified here: gate 3 / clean-container build of `stage-2/` (no container runtime).

## Measured (stage 3)

- First hash bad3918: harness stages 1-3 8/8, 12/12 and 6/6 (x3, reviewer). spec_judge's probes: stage 3 146/146 plus 13/13 restart;
  stage 2 265/265; stage 1 369/369; dashboard 203/203. Reviewer's blind set 67/67. as_of history survives a hard kill (3/3).
- Slowest of 50 in flight with as_of reads: 0.12 s; a 1000-slot plan beside 49 as_of reads: 0.21 s.
- The reviewer RETURNed the planner: on one standard quarter it lost 22% more than the starting policy (score 0).
- Improve round 1 (74a22c6): cause found from the plans (plain upgrades grouped as if they shared one slot) and fixed.
  12-quarter world_3 mean 33.6 -> 64.7, none below the starting policy, every audit OK. Kept. No round 2 (decision 12).
- Final commit af84ad3: spec_judge's stage-3 probes 146/146, stage-2 probes 265/265, stage-1 probes 369/369.
- Not verified here: a clean-container build of `stage-3/`.

## Measured (stage 4)

- First hash 8c36e56: the spec_judge and the reviewer independently found the same defect: the publication record lacked
  `amended_day`/`withdrawn_day`. Fixed in 640d585 (one line). On 640d585: spec_judge's probes stage 4 160/160 plus
  restart 9/9, stage 3 146/146, stage 2 279/279, dashboard 203/203, stage 1 369/369; reviewer's blind set 91/91.
- Harness stages 1-4 8/8, 12/12, 6/6 and 6/6 (x3, reviewer). A hard kill keeps the full history, so as_of and known reads
  of every past day are identical (3/3).
- Exposure estimate (world_4, 4 profiles x 4 seeds, against the same build in starting-policy mode): mean 60.3, none below
  the starting policy, every audit OK.
- Improve round 1 (ed71369): the first write of each day froze every changed timeline for `known` (up to 0.29 s, and once
  over 1 s on a loaded machine). The per-record frozen cache brings it to 0.02-0.19 s; the slowest request is 0.271 s
  against 0.324 s. Losses are identical, and a deterministic sort makes runs repeat (decision 17). Kept. No round 2
  (decision 18).
- The machine itself failed once: a disk-latency episode (sync p99 130 ms) timed out every service. The reviewer detected
  it with a control run of the accepted hash and re-measured, instead of rejecting the candidate.
- Not verified here: a clean-container build of any stage folder.

## How bad work is caught

- The spec_judge's probes and the reviewer's own blind set are two test suites written apart from
  each other and from the builder.
- The reviewer accepts only a hash it ran itself on a clean clone.
- The safety tag: an improvement that breaks a check is dropped and the factory returns to the tag.
- Stage 1 example: the reviewer found that the planner held a timing constant taken from the
  simulator. It was removed in improve round 1 (board #4).
- Stage 2: the reviewer caught a bad round-2 suggestion of its own (adding a non-root USER) and withdrew it before it was assigned.
- Stage 3: the reviewer's every-profile score check caught a planner that scored 0 on one quarter type the builder had only sampled lightly. The fix doubled the mean.
- Stage 1 tags: `stage-1-safe` moved 93d7cf7 -> 456ea48 -> final, each time after a Reviewer ACCEPT.
