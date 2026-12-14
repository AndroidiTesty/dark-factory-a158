# Stage 1 — Reviewer check (task #3)

- Reviewed commit: **d86102d** (merge of service commit f97dfaa). The clean clone was at origin/main d6e6d77, and `git diff --stat d86102d HEAD -- stage-1` is empty there, so the service code is identical.
- Port: 8102. There is no container runtime on this machine, so every run used the local command from `stage-1/RUN.md`: `PORT=8102 DATA_DIR=<dir> python stage-1\app.py`, with system Python 3.12.10.
- I stopped every service I started (PIDs 14872, 8064, 14692, 18980, 19216, 15736 and the kill-check restarts).

## Verdict: **FAIL**

One defect fails the check. Under 50 concurrent requests at a data volume the spec allows, requests take more than 1 s (§2, "Per-request timeout 1 s" and "up to 50 in flight"). Everything else passes.

## 1. Harness (`--stages 1 --implementation-stage 1`), 4 runs

| Run | Out folder | Result |
|---|---|---|
| 1 | checks\reviewer-s1-1 | **stage 1: fail**, 7 passed / 1 failed. `test_a_plan_closes_it_after_the_next_scan`: `httpx.ReadTimeout` on the day-0 `POST /deployments/d1/scans` in the `libz` setup. The service log shows `ConnectionAbortedError` when it later tried to write the answer. |
| 2 | checks\reviewer-s1-2 | stage 1: pass, 8 passed in 29.9 s |
| 3 | checks\reviewer-s1-3 | stage 1: pass, 8 passed in 29.2 s |
| 4 (clean clone) | checks\reviewer-s1-clean-4 | stage 1: pass, 8 passed in 33.1 s, highest contiguous stage: 1 |

Sequential write latency (`notes/review-scripts/latency_check.py`, 600 POSTs per run, 3 runs):
- Run 1: p50 0.016 s, max **1.802 s**. One `POST /advisories` took more than 1 s.
- Run 2: max 0.076 s.
- Run 3: max 0.074 s.

A later set of 3 runs, with a parallel SQLite fsync probe running, had max 0.067 / 0.070 / 0.046 s. These rare stalls of more than 1 s on a tiny dataset match the run-1 harness timeout. I could not tell whether they come from disk fsync on this host (WAL with `synchronous=FULL`, one fsync per batch) or from the service. Every request, including GETs and `/health`, waits on `_wait_durable`, so one slow fsync delays every request in flight.

## 2. Hard kill during traffic, then restart (`notes/review-scripts/kill_check.py`), 3 runs

The script runs 4 writer threads (releases, advisories, scans, changes, exploited flags, plans) with the day rising. It runs `taskkill /F /T /PID <pid I started>` while requests are in flight, then restarts with the same command. After the restart it checks that:
- every received response, retried with the same key and body, returns the identical status and body;
- each deployment's last scan reads back the same;
- every advisory that got a 201 exists;
- `/summary` day equals the highest accepted day;
- a request at that day − 1 gets `409 stale_time`.

| Run | Responses before kill | Highest day | Failures |
|---|---|---|---|
| 1 | 192 | 18 | 0 |
| 2 | 257 | 24 | 0 |
| 3 | 353 | 34 | 0 |

PASS. Restart to healthy took 0.5–0.8 s.

## 3. 50 concurrent requests (`notes/review-scripts/concurrency_check.py`), 3 runs per volume

Setup: 300 deployments, each running 30 packages at 1.0.0, with 5 releases per package. Each round sends 50 simultaneous mixed requests: `GET /exposures?limit=500`, `/summary`, `/deployments/{id}`, team `GET /exposures?deployment_id=`, 30-package scans, releases, and `POST /plans` with slots 1000.

| Advisories (open exposures) | Run 1 worst / requests ≥ 1 s | Run 2 | Run 3 |
|---|---|---|---|
| 200 (60,000) | **1.722 s / 27** | **2.375 s / 86** | **2.303 s / 54** |
| 20 (6,000) | 0.657 s / 0 | 0.561 s / 0 | 0.611 s / 0 |

The first, separate attempt at 200 advisories: worst 1.628 s, 54 requests ≥ 1 s.

Single-request timings at 60,000 open exposures, no concurrency:
- `GET /summary`: about 0.10 s
- `POST /plans` with slots 1000: 0.23–0.30 s
- `GET /exposures?limit=500`: 0.01–0.08 s
- 30-package scan: 0.005–0.03 s

All requests are serialized under `Service.lock`, so 50 of them in flight add up to more than 1 s.

This volume is inside §2's stated limits: 300 deployments, 30 packages per deployment, and 200 of the allowed 600 advisories. The spec does not cap open exposures. → **FAIL (§2)**

## 4. Clean clone

`git clone C:\a158\band-work\origin.git reviewer-clean-1`, then `python -s -E stage-1\app.py` with PORT=8102 and DATA_DIR=stage-1\data. Nothing else was installed.
- All imports are stdlib: http.server, urllib.parse, sqlite3, json, hashlib, hmac, bisect, re, threading, os, sys. **Confirmed: there are no dependencies to store.**
- Healthy after 0.84 s.
- Unit tests: `python -s -E -m unittest discover -s stage-1/tests` gives 21 tests, OK.
- Harness run 4 (above) passed.

## 5. Blind set (written from the spec only, kept outside the repo)

- 166 checks, run 3 times: **166/166, 166/166, 166/166**.
- Shipped sample suite (harness): 8/8 in 3 runs, 7/8 in 1 run.

## 6. Extra probes (inputs the Builder did not list)

These all behave correctly:
- `day` 10^30 is accepted and stored exactly, and day 5 afterwards gets `409 stale_time`.
- `severity: true` and `50.0` → 422.
- `limit=+5` → 422.
- Repeated `limit` → 422.
- `after=/A1` → 422.
- `NaN`, 100k-deep nesting, and a 5 MB body → 422.
- Empty Idempotency-Key → 422.
- `1.0.000000001` → 422.
- A truncated request followed by a closed socket leaves the server healthy.

Spec-silent behaviour, noted but not counted as defects:
- A duplicate JSON key (`{"slots":1,"slots":2}`) is accepted, and the last value wins.
- `limit=05` is accepted.
- Unknown query parameters are ignored.
- `DELETE /plans` → `405 method_not_allowed`.

## 7. Dockerfile (read only; not built, no runtime here)

- Base image `python:3.12-slim`, pinned by tag but not by digest.
- No packages are installed at build time, and nothing needs network at run time (stdlib only).
- `ENV PORT=8080`. `server.main` reads `PORT` and binds `HOST` (default `0.0.0.0`), so `-e PORT=<port>` is honoured.
- `DATA_DIR=/data`, with `VOLUME ["/data"]`, so data survives a container restart.
- `CMD ["python", "app.py"]`, with `.dockerignore` present.

No defects found by reading. The image was **not built or run**.

## Defects sent to the Builder

1. **Latency over 1 s with 50 in flight at volume inside the spec.**
   - Input: `concurrency_check.py --advisories 200`.
   - Expected: every request answered in under 1 s (§2).
   - Observed: 27, 86 and 54 requests took 1 s or more; worst 2.375 s.
2. **(Unattributed, seen once in each kind of run)** a single request over 1 s on a tiny dataset.
   - In harness run 1, the day-0 scan hit ReadTimeout.
   - In latency run 1, one POST took 1.802 s.
   - Possibly host fsync. Every request waits for the durable batch, including reads, so a single slow fsync stalls all of them.

---

# Recheck 1: main cf4646f (latency fix)

Clean clone `reviewer-clean-2` at cf4646f, started with `python -s -E stage-1\app.py` (stdlib only). Unit tests: 22 OK.

## Verdict: **FAIL**

Under 50 requests in flight at the spec's maximum advisory volume, some requests take more than 1 s (§2).

- **Concurrency at 600 advisories** (300 deployments × 30 packages, 180,000 open exposures, all inside the §2 limits):
  - Quiet machine, 3 runs: worst 1.018 s (3 failures), 0.665 s (0 failures), 1.513 s (29 failures).
  - 7 earlier runs: worst 1.06 / 0.77 / 1.63 / 1.20 / 1.09 / 0.56 / 1.20 s. Some of these overlapped the spec judge's quarter runs, so they are not counted on their own.
- **Concurrency at 200 advisories:** 3 runs, worst 0.48 / 0.13 / 0.35 s, 0 failures. Fixed.
- **Harness:** checks\reviewer-s1-cf46-1, 8 passed.
- **Kill and restart:** 3 runs. 186, 283 and 381 responses replayed with 0 mismatches; highest day kept.
- **Blind set:** 166/166, three times.
- **Sequential latency** (7 runs of 1,800 POSTs): 6 runs had a worst of 0.87 s or less. One run had a single 6.73 s scan.
  - An independent SQLite FULL-commit probe, with no service involved, saw a 3.14 s commit on this host.
  - So I attribute that stall to the host disk, not the service.

# Check: branch s5-planner 870cbac (planner, includes cf4646f)

Clean clone `reviewer-clean-s5` at 870cbac, started the same way. Unit tests: 25 OK. Imports are stdlib only.

## Verdict: **PASS, with margin flags**

- **Harness, 5 runs** (checks\reviewer-s5-870c-1 to -5):
  - Run 1 **failed** with 2 ReadTimeouts: `test_a_change_gives_a_deployment_new_criticality`, and `test_a_small_quarter_adds_up` ("POST /plans: no response within 1 s").
  - Runs 2–5 passed 8/8.
  - Run 1 ran right after the spec judge reported that their quarter runs overlapped my load. I could not reproduce it.
  - Alone at 180,000 exposures, `POST /plans` with slots 1000 takes 0.26–0.29 s.
- **Concurrency at 600 advisories, quiet machine, 5 runs:** worst 0.440 / 0.415 / 0.194 / 0.294 / **0.810** s, 0 failures.
- **Concurrency at 200 advisories, 3 runs:** worst **0.870** / 0.214 / 0.579 s, 0 failures.
  - Flag: 2 of 8 runs were at 0.7 s or more. There is little headroom against 1 s, and the graded limit is 2 vCPU while this host has 12 cores.
- **Kill and restart:** 3 runs. 206, 388 and 402 responses replayed with 0 mismatches; highest day kept.
- **Blind set:** 166/166, three times.
- **Dockerfile:** unchanged from d86102d.

All services I started on 8102 are stopped.

# Recheck 2: s5-planner 3954b6f (= main fb809e8)

`git rev-parse fb809e8:stage-1` and `3954b6f:stage-1` both give 6648e3d, so the `stage-1/` trees are identical. Clean clone `reviewer-clean-s5b` at 3954b6f, started with `python -s -E stage-1\app.py`. Imports are stdlib only (adds gc and time). Unit tests: 25 OK.

The server process was pinned to 2 CPUs (ProcessorAffinity = 3) for the harness, concurrency and blind-set runs. The kill-check runs were not pinned.

## Verdict: **PASS**

- **Harness:** checks\reviewer-s5-3954-1, 8 passed.
- **Concurrency at 600 advisories** (180k open exposures, 2 CPUs, 5 runs of 3 rounds): worst 0.138 / 0.217 / 0.265 / 0.322 / 0.211 s, 0 failures. All are under the Lead's 0.5 s target.
- **Concurrency at 200 advisories** (3 runs): worst 0.133 / 0.158 / 0.213 s, 0 failures.
- **Kill and restart** (3 runs): 285, 381 and 485 responses replayed with 0 mismatches; highest day kept.
- **Blind set:** 166/166, three times.
- **Dockerfile:** unchanged.

All services I started on 8102 are stopped.

# Final clean check: tag `stage-1-safe` → 5d459c0

- Fresh `git clone --branch stage-1-safe origin.git reviewer-final` checks out 5d459c0. The tag is annotated, tag object bebd674. `HEAD:stage-1` is 6648e3d, the same tree as 3954b6f.
- Started exactly as `stage-1/RUN.md` says: `$env:PORT=8102; $env:DATA_DIR="$PWD\stage-1\data"; python stage-1\app.py`. The process was pinned to 2 CPUs (affinity 3) and was healthy after 0.88 s.
- **Harness** (checks\reviewer-final-1): `stage 1: pass`, `highest contiguous stage: 1`, `8 passed in 9.72s`.
- **Hard kill and restart:** `taskkill /F` during 4-thread write traffic, then the same RUN.md command again. 342 responses replayed with identical status and body, 0 mismatches. The highest accepted day (33) was kept and day 32 got `409 stale_time`. Restart to healthy: 0.50 s. This restart was not pinned.
- **Dockerfile** (read only; no runtime here):
  - base `python:3.12-slim`, pinned by tag, not by digest;
  - stdlib only, so nothing needs network at build or run time;
  - `PORT` is read from the environment, bound on 0.0.0.0;
  - `DATA_DIR=/data` with `VOLUME ["/data"]`;
  - `CMD ["python","app.py"]`.

## Verdict: **PASS**

**Weakest remaining point:** the container path has never been executed. Nothing here built the image or ran it with `-e PORT`, and nothing tested state surviving a restart of the container itself. All durability evidence comes from killing the local process. Second weakest: every response waits for an fsync, and this host's disk alone has stalled for 3.1 s. On a slow disk in grading, a single request could exceed 1 s.

The service on 8102 is stopped.
