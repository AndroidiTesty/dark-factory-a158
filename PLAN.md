# PLAN — Stage 4 (track: exposure)

Owner: Lead. Spec: `C:\a158\starfield-buildathon-2026\challenges\exposure\spec\stage-4.md` (pasted in full in the Lead's stage-4 handoff). Stages 1–3 specs still apply.

## Ports

| Seat | stage-4 | stage-3 (`--previous-base-url`) | baseline planner |
|---|---|---|---|
| Builder | 8401 | 8301 | 8411 |
| Reviewer | 8402 | 8302 | — |
| Spec judge | 8403 | 8303 | 8413 |

Harness (one at a time): `C:\a158\.venv\Scripts\python.exe -m harness run --track exposure --base-url http://127.0.0.1:<s4> --previous-base-url http://127.0.0.1:<s3> --stages 1 2 3 4 --implementation-stage 4 --out C:\a158\band-work\checks\<seat>-s4-<label>-<n>`

## Tasks (ordered)

| # | Task | Owner | Acceptance |
|---|---|---|---|
| T1 | Copy `stage-3/` → `stage-4/`; amendments, withdrawals, late exploits (`since`), exposures by moment (late scans up to 14 days back, `opened_day`/`fix_by` by severity on the day read), `known` reads, acceptances (`accepted_until`, weight 0, not overdue, off rule 4), failed upgrades, stage-3 export import. Baseline = stage-4 starting policy verbatim. Earlier stage folders untouched. | Builder | Harness `--stages 1 2 3 4` green; kill/restart; 50 in flight at max volume incl. `as_of`+`known` reads, 2 CPUs, worst < 0.5 s; plans < 1 s. |
| T2 | Stage-4 matrix + probes: amend/withdraw/flag on withdrawn, `since` bounds and `before_publication`, late scan rewriting earlier days (`as_of` answers change, `known` answers don't), 14-day limit, `opened_day` moving earlier, `fix_by` following amended severity, acceptance rules, stage-3 → stage-4 import + floors. Then `world_4` loss comparison on every profile. | Spec judge | Matrix + probes; defects to Builder; losses lower, audits clean. |
| T3 | Independent check incl. `known` vs own recording (what was answered at the end of each day must equal `as_of=d&known=d` later), kill/restart, load, dashboard. | Reviewer | `notes/stage-4-review.md` PASS/FAIL |
| T4 | Tag `stage-4-safe` on first PASS. | Lead | |
| T5 | Docs, `usage.json`, final clean check, `STAGE 4 FINAL`. | Lead / Reviewer | |

## Rules for every seat
- Build to the spec, not the tests. Builder alone edits `stage-N/`; never edit earlier stage folders. Others write under `notes/`.
- Own-name commits; `git pull --no-rebase`; no amend/rebase/squash.

## Final stages
Stage 1 `stage-1-safe` → 5d459c0. Stage 2 `stage-2-safe` → 1a3123d. Stage 3 `stage-3-safe` → 7f8bc10.

## Status (stage 4)
T1 done (Builder 048339e → fb574fe → a09009f, merged 1731cd3). T2 done (S4-1 memory per skipped day, S4-2 id check order — both fixed in a09009f; loss 46.6–57.8 quarter score on all four profiles). T3 PASS on a09009f. T4 tag `stage-4-safe`. T5: docs + usage.json committed; final clean check pending.
