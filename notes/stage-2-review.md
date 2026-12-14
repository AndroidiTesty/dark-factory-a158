# Stage 2 — Reviewer check (task #7)

- **Reviewed:** branch `s2-service` at **7c20f01**, the S2-1 fix on top of 28edba7.
  - `git diff 28edba7 7c20f01 -- stage-1 stage-2` touches only `stage-2/exposure_service/versions.py` and a test.
  - `git diff 5d459c0 7c20f01 -- stage-1` is empty, so stage 1 is untouched.
- **Clean clones:** `reviewer-s2-1` (28edba7) and `reviewer-s2-2` (7c20f01), cloned fresh from origin.git.
- **How it ran:** started as RUN.md says, with `python stage-2\app.py` on 8202 and `python stage-1\app.py` on 8102. Each process was pinned to 2 CPUs: stage 1 on affinity 0x3, stage 2 on 0xC. The kill-check runs were not pinned.
- **Dependencies:** Python 3.12 standard library only (adds functools and heapq). Unit tests: 41 OK (`python -s -E -m unittest discover -s stage-2/tests`). There are no dependencies to store.

## Verdict: **PASS**

## Harness (`--stages 1 2 --implementation-stage 2 --previous-base-url http://127.0.0.1:8102`)

| Commit | Out folder | Result |
|---|---|---|
| 28edba7 | checks\reviewer-s2-28ed-1 | stage 1: pass (8 passed), stage 2: pass (12 passed), highest contiguous stage: 2 |
| 7c20f01 | checks\reviewer-s2-7c20-1 | stage 1: pass (8 passed in 11.15s), stage 2: pass (12 passed in 15.86s), highest contiguous stage: 2 |

## Blind set (stage-2 spec text only; kept outside the repo, not shown to the Builder)

- 244 checks covering:
  - ecosystem field, defaults and the filter;
  - valid and invalid grammar for all four ecosystems, and the 64-character limit;
  - 39 ordered pairs, tested through exposure membership;
  - same-version pairs for release, scan and yank;
  - records keeping the version as written;
  - yanks and the plan skipping yanked releases;
  - freezes, including inclusive bounds;
  - slot sharing and rule 4 by slots;
  - stage-1 export → stage-2 import, with byte-identical replays and the quarter continuing.
- **First run on 7c20f01: 241/244.** All three failures were errors in my test, not in the service:
  - E07d sent `"1"`, which is not a wren version, so 422 is correct.
  - One wren pair assumed semver order. The spec says a numeric identifier is *newer* than an alphanumeric one, so `1.0.0-alpha.beta < 1.0.0-alpha.1`, and the service follows the spec.
  - D1 parsed the HTML page as JSON.
- **After fixing those tests:** 244/244, 244/244, 244/244.

## Dashboard in headless Chromium (`notes/review-scripts/dashboard_check.py`), 3 runs

- **Results:** 42/42, 42/42, 42/42 on 7c20f01. On 28edba7 it was 41/42, but that one failure was my test: it required the `exposures` container to exist before Open, which the spec does not ask for. The fixed check confirms the container is present after Open.
- **What it covers:**
  - Nothing from `summary-*` or `exposure-*` is visible before Open, and the error is hidden.
  - An unknown token, the feed token and a team token each show `dashboard-error` with a message and no fleet.
  - The five summary fields equal `GET /summary`.
  - The rows are the first 50 of `GET /exposures` in API order. The data had 110 open exposures, so the 50-row cap was exercised. Each row's package, version, due and state match, with exploited, overdue and open all covered.
  - Each filter shows its ecosystem: '' (all), plain, wren, heron and crane.
  - Refresh keeps the token and the heron filter, and shows the new data (day 12, rows changed).
  - A wrong token after a successful Open hides the fleet again.
  - No request goes to any host other than 127.0.0.1:8202.

## 50 in flight at maximum volume (stage 2 pinned to 2 CPUs; 300 deployments × 30 packages, 600 advisories, 180k open exposures)

| Packages | Run 1 worst | Run 2 | Run 3 | Failures |
|---|---|---|---|---|
| plain | 0.094 s | 0.106 s | 0.104 s | 0 |
| heron (shared slots, `1.N` versions) | 0.111 s | 0.135 s | 0.106 s | 0 |

## Hard kill (`taskkill /F /T`) mid-traffic, then restart (stage 2)

| Run | Responses before kill | Highest day | Mismatches |
|---|---|---|---|
| 1 | 248 | 23 | 0 |
| 2 | 330 | 32 | 0 |
| 3 | 435 | 42 | 0 |

The kill traffic uses plain packages only. Replay of yanks and freezes is covered by the blind set (Y8, idempotent refusal replay), not by a kill.

## Extra probes

- S2-1 is fixed. A list, object, number, null, boolean or float where a version or ecosystem is expected gives 422 for releases, yanks, ranges and scans. No 500s.
- Over-long versions (65 and 71 characters) give 422.
- A repeated `ecosystem` query parameter, or `HERON`, gives 422.

## Dockerfile (read only; no runtime here)

The same pattern as stage 1:
- base image `python:3.12-slim`, pinned by tag;
- stdlib only, so nothing needs network at run time;
- `PORT` read from the environment, binding 0.0.0.0;
- `DATA_DIR=/data` with `VOLUME ["/data"]`.

It was **not built or run.**

## Weakest remaining points

1. The container path has never been executed. This also affects stage 1.
2. Every write waits on fsync, and this host's disk alone once stalled for 3.1 s.
3. Kill-and-restart was exercised with plain-ecosystem traffic only.

All services I started (8102, 8202) are stopped.

# Final clean check: tag `stage-2-safe` → 1a3123d

- Fresh `git clone --branch stage-2-safe origin.git reviewer-final2` checks out 1a3123d. Its `stage-1/` and `stage-2/` trees are identical to 7c20f01.
- Started exactly as each RUN.md says: `python stage-1\app.py` on 8102 and `python stage-2\app.py` on 8202, with PORT and DATA_DIR set. Each was pinned to 2 CPUs (affinity 0x3 and 0xC).
- **Harness** (checks\reviewer-s2-final-1):
  - `stage 1: pass` — `8 passed in 7.79s`
  - `stage 2: pass` — `12 passed in 18.64s`
  - `highest contiguous stage: 2`
- **Dashboard in Chromium:** `DASHBOARD: 42/42 passed`.
- **Hard kill and restart with non-plain traffic** (`kill_check.py --eco --affinity 12`, stage 2 pinned both times). The traffic was wren, heron and crane releases, advisories and multi-ecosystem scans, plus yanks, freezes, changes and plans. The service log before the kill held 60 releases, 34 advisories, 103 scans, 15 yanks, 32 freezes, 32 changes, 29 plans and 59 recorded refusals. 363 responses replayed with identical status and body, 0 mismatches. The highest day (31) was kept.

## Verdict: **PASS**

The weakest point is unchanged: the container path has never been executed here.

All services stopped.
