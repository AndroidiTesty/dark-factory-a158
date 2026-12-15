# Stage 4 — Reviewer check (task #13)

- **Reviewed:** branch `s4-service` at **a09009f**, the S4-1/S4-2 fixes on top of fb574fe. `stage-1/`, `stage-2/` and `stage-3/` are unchanged since `stage-3-safe` (7f8bc10).
- **Clean clones:** `reviewer-s4-1` (fb574fe) and `reviewer-s4-2` (a09009f), cloned fresh from origin.git.
- **How it ran:** as RUN.md says. Stage 4 used `python stage-4\app.py` on 8402, pinned to 2 CPUs (0xC). Stage 3 used `python stage-3\app.py` on 8302, pinned to 0x3.
- **Dependencies:** Python 3.12 standard library only. Unit tests: 58 OK. The Dockerfile is identical to stage 3's.

## Verdict: **PASS**

## Harness (`--stages 1 2 3 4 --implementation-stage 4 --previous-base-url http://127.0.0.1:8302`)

| Commit | Out folder | Result |
|---|---|---|
| fb574fe | checks\reviewer-s4-fb57-1 | stages 1–4 pass (8/12/6/6), highest contiguous stage: 4 |
| a09009f | checks\reviewer-s4-a090-1 | stage 1: pass (8 passed in 12.91s), stage 2: pass (12 passed in 26.37s), stage 3: pass (6 passed in 11.15s), stage 4: pass (6 passed in 12.01s), highest contiguous stage: 4 |

## Blind set (stage-4 spec text only; kept outside the repo)

- 91 checks covering:
  - amendments and withdrawals (record fields; exposure from the amendment day; fix_by following severity on the day read, both live and as_of; `409 withdrawn` for amend, withdraw and flag, including on an exploited advisory);
  - `since` (bounds, `before_publication`, as_of exploited);
  - late scans (14 days back ok, 15 → stale; opened_day moving earlier; effect only until a later scan; last_scan_day = max; deployment as_of);
  - `known` (validation; requests cut at the first request with a later day; late scans invisible before they were accepted);
  - acceptances (shape, 404/409/422, idempotent replay, accepted_until = highest until, overdue false and weight 0, expiry, rule 4 closing the unaccepted exposure, team visibility);
  - stage-3 export → stage-4 import (replay identical, amended_day/withdrawn_day null, scan floor 409, known floor 422).
- **First run on fb574fe:** 7 failures and a crash. All were errors in my test, not in the service: an advisory sent with a stale day (so the 404s followed correctly), and an `as_of` read before that day existed (a correct 422).
- **After fixing those tests:** 91/91 ×3 on fb574fe and 91/91 ×3 on a09009f.
- My stage-1 set is not run against stage 4, because it contains a day-10^30 probe (the S4-1 class).

## S4-1 / S4-2 delta (a09009f; memory guard 500 MB)

- **S4-1:** working set 26,424 KB at start, after day 100000, and after day 2**63 (201). `/summary?as_of=2**63-5` and `as_of=2**63-5&known=2**63` give 200. **Fixed.**
- **S4-2:** acceptance `advisory_id` of `"a/b"`, `""`, 65 characters, `7` or `null`, and `deployment_id` `"a/b"`, all give 422. **Fixed.**

## `as_of=d&known=d` against my live end-of-day recording (`asof_record.py --stage 4`)

- The kickoff's `world_4.World` plays the standard seed-1 quarter, 90 days, with amendments, withdrawals, late flags, late scans, acceptances and failed upgrades.
- After each day the script records the live `GET /exposures` (all pages) and `GET /summary`.
- The service was hard-killed (`taskkill /F`) after day 45 and restarted, pinned both times. Days 0–45 were re-compared right after the restart: **0 mismatches**.
- At the end, all 90 days: `as_of=d&known=d` equals the live reads exactly, **0 mismatching days**.
- `world_4.audit`: ok. Slowest call 0.281 s.

## 50 in flight (stage 4 pinned to 2 CPUs)

Setup: 300 deployments × 30 packages, 600 advisories (180k open exposures), then 20 days of churn. Half the reads use `as_of`, and exposures/summary also carry `known`. Plans use slots 1000.

| Commit / packages | Run 1 worst | Run 2 | Run 3 | Failures |
|---|---|---|---|---|
| fb574fe plain | 0.200 s | 0.136 s | 0.156 s | 0 |
| fb574fe heron | 0.185 s | 0.150 s | 0.186 s | 0 |
| a09009f plain | 0.134 s | 0.220 s | 0.227 s | 0 |

## Hard kill mid-traffic (a09009f, `kill_check.py --eco --affinity 12`)

- Traffic was wren, heron and crane releases, advisories, scans, yanks, freezes, changes and plans.
- 369 responses replayed with identical status and body, 0 mismatches. The highest day (32) was kept.

## Dashboard (Chromium)

`DASHBOARD: 42/42 passed` on fb574fe and on a09009f.

## Weakest remaining points

1. The container has never been run here.
2. The kill traffic does not include amendments, withdrawals or acceptances. Those are covered for durability only through the world_4 recorder's kill (0 mismatches) and the blind set's idempotent replay.
3. The `known` recording covered one profile (standard), not shared, staggered or interrupted.

All services I started (8302, 8402) are stopped.

# Final clean check: tag `stage-4-safe` → f6e98b4

- Fresh `git clone --branch stage-4-safe origin.git reviewer-final4` checks out f6e98b4. All four stage trees are identical to a09009f.
- Started exactly as each RUN.md says: `python stage-3\app.py` on 8302 and `python stage-4\app.py` on 8402, with PORT and DATA_DIR set. Each was pinned to 2 CPUs (0x3 and 0xC).
- **Harness** (checks\reviewer-s4-final-1):
  - `stage 1: pass` — `8 passed in 8.72s`
  - `stage 2: pass` — `12 passed in 19.85s`
  - `stage 3: pass` — `6 passed in 8.47s`
  - `stage 4: pass` — `6 passed in 12.83s`
  - `highest contiguous stage: 4`
- **Dashboard (Chromium):** `DASHBOARD: 42/42 passed`.
- **Hard kill and restart including stage-4 writes** (`kill_check.py --eco --s4 --affinity 12`; this closes the earlier gap):
  - Traffic was wren, heron and crane releases, advisories, scans, late scans 3 days back, yanks, freezes, changes and plans, plus amendments, acceptances, late flags with `since`, and withdrawals.
  - Successful requests before the kill (service log): 29 amendments (200), 11 acceptances (201), 11 late flags (200), 8 withdrawals (200), 180 scans, 41 advisories, 60 releases, 36 plans, 37 freezes, 40 changes and 10 yanks. 131 refusals were also recorded and replayed.
  - **605 responses replayed with identical status and body, 0 mismatches.** The highest day (55) was kept.
  - The first attempt (521 replays, 0 mismatches) had sent amendment ranges in the wrong ecosystem's version format, so all its amendments were refused with 422. The script was fixed and rerun; only the rerun counts for the gap.

## Verdict: **PASS**

The container path has still never been executed here. All services stopped.
