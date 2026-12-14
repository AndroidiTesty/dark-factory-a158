# Stage 1 spec matrix (track: exposure)

Owner: Spec judge. Source: `challenges/exposure/spec/stage-1.md` only.
"Shipped" = covered by `challenges/exposure/test/stage_1/test_sample.py` (incl. the 14-day
`world_1` quarter + `audit` it plays). `partial` = touched by the happy path only; treated as
`no` for probing. Probe column: filled in after probing the Builder's commit on port 8103
(scripts in `notes/probes/`).

| # | § | Clause | Expected behaviour | Shipped | Probe |
|---|---|---|---|---|---|
| R1 | §1.1 | Running = latest scan | GET deployment packages == last scan's list; nothing else (plans, releases) changes it | partial (quarter) | PASS @ d86102d |
| R2 | §1.2 | Exposure iff running version inside a range | open exactly while rule holds; multiple ranges; null introduced/fixed | partial | PASS @ d86102d |
| R3 | §1.3 | Plan rule 3 | only windowed deployments, only running packages, only released newer version, ≤ slots, ≤1 per (dep,pkg) | partial (quarter, slots=1) | PASS @ d86102d |
| R4 | §1.4 | Plan rule 4 | fewer than `slots` only if no further allowed upgrade closes an open exposure; incl. a 2nd advisory on another package of same dep, slots>1, exposure whose only closer is not the "oldest" | partial (slots=1) | PASS @ d86102d |
| R5 | §1.5 | fix_by never changes | criticality/window change, exploit flag, re-scan with same still-inside version keep fix_by | no | PASS @ d86102d |
| R6 | §2 | Dockerfile + RUN.md, start w/o manual setup, `PORT` env | builds; listens on `$PORT` | no (Reviewer S3) | not probed (no container/kill: Reviewer S3) |
| R7 | §2 | Durability across kill -9 | every sent response true after restart | no (Reviewer S3) | not probed (no container/kill: Reviewer S3) |
| R8 | §2 | 1 s per request, 50 concurrent | at data volume limits | no (Reviewer S3) | not probed (no container/kill: Reviewer S3) |
| D1 | §3 | `day` required int ≥0 on every state change | missing/negative/float/string/bool → 422 | no | PASS @ d86102d |
| D2 | §3 | stale_time | day < highest accepted → 409 stale_time, nothing changed; equal day OK | no | PASS @ d86102d |
| D3 | §3 | highest day rises only on 200/201 | a refused (409/422/404) request with higher day doesn't raise it | no | PASS @ d86102d |
| D4 | §3 | windows = d mod 7 | plan on day 7,14 uses window 0 | partial | PASS @ d86102d |
| V1 | §3 | Version grammar | `01.2.3`, `1.2`, `1.2.3.4`, ` 1.2.3`, `1.2.3 `, `1.2.3-rc`, `+1.2.3`, `1.2.3\n`, 10-digit component, non-ASCII digits, non-string → 422; `0.0.0`, `999999999.0.0` OK | no | PASS @ d86102d |
| V2 | §3 | Numeric compare | `1.10.0` > `1.9.0` (ranges & plan targets) | no | PASS @ d86102d |
| V3 | §3 | Range semantics | introduced inclusive, fixed exclusive; null either side; both null = all | partial | PASS @ d86102d |
| V4 | §3 | introduced < fixed when both set | equal or reversed → 422 | no | PASS @ d86102d |
| N1 | §3 | Package name regex | uppercase, leading `-`, 65 chars, `_` → 422; 64 OK | no | PASS @ d86102d |
| N2 | §3 | Id regex | 65 chars, `/`, space, empty → 422 (body); path ids | no | PASS @ d86102d |
| N3 | §3 | String ordering | `d10` < `d2`; `A` < `a` (codepoint) in exposure order | no | PASS @ d86102d |
| C1 | §4 | `/health` 200 | | yes | PASS |
| C2 | §4 | Error shape | `{"error":{"code","message"}}` on every error | no | PASS @ d86102d |
| C3 | §4 | Malformed JSON / non-object body / wrong type / missing field / out of range → 422 | | no | PASS @ d86102d |
| C4 | §4 | Unknown field (top level and nested: range, package entry, team/deployment in reset) → 422 | | no | PASS @ d86102d |
| C5 | §4 | Unknown path id → 404 | scan/changes/exploited/GET on unknown ids | no | PASS @ d86102d |
| C6 | §4 | Check order: token → permission → path ids → body → repeated key → stale_time → state | e.g. bad token + bad body → 401; feed on /plans with bad body → 403; ops unknown dep + bad body → 404; bad body + stale day → 422; replay of a stale request → original; stale + already_released → 409 stale_time | no | PASS @ d86102d |
| T1 | §4 | reset 204, replaces all, day → 0 | | partial | PASS @ d86102d |
| T2 | §4 | reset invalid → 422, nothing changed | dup ids/tokens, empty token, crit 0/6, windows empty/dup/7, unknown team, extra field | no | PASS @ d86102d |
| T3 | §4 | reset clears idempotency keys? | (spec: replaces all state) old key reusable after reset | no | PASS @ d86102d |
| A1 | §5 | Missing/unknown token → 401; `Bearer` scheme | no header, `Basic`, wrong token | no | PASS @ d86102d |
| A2 | §5 | Permission matrix → 403 | each caller on each endpoint not theirs (team POST /plans, feed GET /summary, scanner /releases, team GET /advisories/x, team GET /summary …) | no | PASS @ d86102d |
| A3 | §5 | Team: own deployment 200, other team's 404 | GET deployment, /exposures?deployment_id | yes (GET) / no (exposures) | PASS @ d86102d |
| K1 | §5 | POST /tokens body: exactly one of role(feed\|scanner) / team_id; token, day | both, neither, role=ops/team → 422 | no | PASS @ d86102d |
| K2 | §5 | Unknown team → 404 | | no | PASS @ d86102d |
| K3 | §5 | Token held or once held by anyone → 409 token_taken | current ops/feed/team token, a retired token, a token given earlier | no | PASS @ d86102d |
| K4 | §5 | Old token becomes unknown (401), new acts as caller; response has no token | team rotation too | partial (feed) | PASS @ d86102d |
| P1 | §6 | Release 201 echo | | yes | PASS @ d86102d |
| P2 | §6 | Duplicate (pkg,version) → 409 already_released | | no | PASS @ d86102d |
| P3 | §6 | Release with higher day than others works; version validation | | no | PASS @ d86102d |
| AD1 | §7 | Advisory validation | ranges 0 or 11 → 422; severity 101/-1; likelihood 1001; non-int | no | PASS @ d86102d |
| AD2 | §7 | Package need not have release | 201 | partial | PASS @ d86102d |
| AD3 | §7 | Duplicate advisory_id → 409 already_exists | | no | PASS @ d86102d |
| AD4 | §7 | Exploited 200, sets exploited_day; again → 409 already_exploited; unknown → 404 | | partial | PASS @ d86102d |
| AD5 | §7 | GET advisory (ops only), published_day = day | | partial (audit) | PASS @ d86102d |
| S1 | §8 | Scan replaces list; empty list runs nothing | exposures close on empty scan | no | PASS @ d86102d |
| S2 | §8 | Duplicate package in scan → 422 | | no | PASS @ d86102d |
| S3 | §8 | Unreleased pkg/version → 409 unknown_release | | no | PASS @ d86102d |
| S4 | §8 | GET deployment: packages in package order, last_scan_day null before scan | | partial | PASS @ d86102d |
| CH1 | §8 | Changes: needs ≥1 of criticality/windows; validation; 200 | empty change → 422 | no | PASS @ d86102d |
| CH2 | §8 | Change applies from its day: record, weights, later plans | | partial | PASS @ d86102d |
| CH3 | §8 | Change doesn't move fix_by | | no | PASS @ d86102d |
| E1 | §9 | Open via scan and via publication; close on scan out of range; reopen = new exposure (new opened_day/fix_by) | | partial | PASS @ d86102d |
| E2 | §9 | fix_by table 90/70/40 boundaries (+7/+30/+90/+180) | sev 100,90,89,70,69,40,39,0 | no | PASS @ d86102d |
| E3 | §9 | exploited flag on exposure | | partial | PASS @ d86102d |
| E4 | §9 | overdue = highest day > fix_by (strict) | | no | PASS @ d86102d |
| E5 | §9 | Order deployment_id then advisory_id; has_more | | partial | PASS @ d86102d |
| E6 | §9 | `limit` 1..500 default 100; outside → 422 | 0, 501, `abc` | no | PASS @ d86102d |
| E7 | §9 | `after` = `<dep>/<adv>` continues strictly after; malformed → 422; non-existent pair still works | | partial | PASS @ d86102d |
| E8 | §9 | `deployment_id` filter; unknown / other team's → 404 | | no | PASS @ d86102d |
| E9 | §9 | Upgrade-to version still inside another range of same advisory → stays open | | no | PASS @ d86102d |
| PL1 | §10 | slots 0..1000; 0 → empty plan | | no | PASS @ d86102d |
| PL2 | §10 | One plan per day → 409 already_planned | | no | PASS @ d86102d |
| PL3 | §10 | Plan doesn't change running | | yes | PASS @ d86102d |
| PL4 | §10 | "closes" = version outside all ranges | | partial | PASS @ d86102d |
| SU1 | §11 | Summary fields at highest accepted day | | partial | PASS @ d86102d |
| SU2 | §11 | Weight multipliers ×10 exploited (exploited_day ≤ d), ×5 overdue (d > fix_by) | | partial (×10) | PASS @ d86102d |
| SU3 | §11 | Criticality from change applies | | no | PASS @ d86102d |
| I1 | §12 | Idempotency-Key required on 7 POSTs; missing/empty/201 chars → 422 | | no | PASS @ d86102d |
| I2 | §12 | Replay returns same status+body, no second effect | | partial (quarter replay_last?) | PASS @ d86102d |
| I3 | §12 | Refusal replayed (e.g. 409 already_released → same even after state change) | | no | PASS @ d86102d |
| I4 | §12 | Same key different body / different path → 409 idempotency_key_reuse | | no | PASS @ d86102d |
| I5 | §12 | Key scoped to caller across token rotation; different caller same key = independent | | no | PASS @ d86102d |
| I6 | §12 | Replay before stale_time | | no | PASS @ d86102d |
| I7 | §12 | Replay after restart | | no (Reviewer S3) | not probed here (Reviewer S3 kill/restart) |
| X1 | §13 | export → import round trip, behaves identically (incl. keys, day, tokens) | | no | PASS @ d86102d |
| X2 | §13 | Foreign document → 422 and unchanged | `{}`, `[]`, tampered export | no | PASS @ d86102d |
| PO1 | §14 | Baseline planner selectable | | n/a (DECISIONS 4) | n/a |

## Probe run 1 — commit d86102d (service f97dfaa), port 8103, local `python stage-1/app.py`

- `notes/probes/probe_stage1.py`: **294/294 PASS**.
- `notes/probes/probe_stage1_edges.py` (days 2**63 / 10**30 exact, float/str/NaN/1e0 day, non-UTF-8 body,
  9-digit numeric compare, tampered/garbage import unchanged, key independence per caller): **23/23 PASS**.
- No defects found. Docs check: RUN.md claims (stdlib only, PORT/DATA_DIR/PLANNER env, commit before
  response) match the code layout; Dockerfile has no runtime network need. No duplicate modules in stage-1/.

Interpretations observed (spec silent, consistent with §4 order + §12 "includes a refusal"; recorded, not defects):
- A 404 for an unknown path id is stored under the key: after the advisory is published, the same key+body
  on `/advisories/X/exploited` replays the 404.
- Same key with the same JSON in a different key order is treated as the same body (201 replayed).
- Duplicate JSON object keys: last value wins (no 422).

## Probe run 2 — main cf4646f (caches), port 8103

- `probe_stage1.py` 294/294 PASS; `probe_stage1_edges.py` 23/23 PASS (default planner).
- Baseline vs baseline (`compare_loss.py`, d86102d on 8113 vs cf4646f on 8103, both `PLANNER=baseline`),
  world_1 audit clean, losses identical: seed 1 71,929,400 = 71,929,400; seed 2 71,666,129 = 71,666,129;
  seed 3 79,355,806 = 79,355,806. No stale-cache drift.
- Latency note: while the Reviewer's concurrency/kill checks ran on 8102 at the same time, three quarter plays
  hit one >1 s request each (d86102d seed 2 scan; cf4646f seed 2 POST /releases twice, once at call 42).
  Not reproduced in isolation: `notes/probes/latency_after_reset.py` (reset on a full quarter, then 300
  releases) x3 worst 0.109 s. Recorded as machine contention, not a defect; the Reviewer's isolated
  concurrency check is the evidence for §2.

## S5 loss comparison — s5-planner 870cbac (tag `stage-1-safe`)

`compare_loss.py`: baseline = 870cbac `PLANNER=baseline` on 8113, candidate = 870cbac default on 8103; world_1 audit
(incl. rules 3–4 per day) clean on every play. Baseline losses equal main's (§14 unchanged).

| Seed | Profile | Baseline loss | Default loss | quarter_score | Slowest call (cand.) |
|---|---|---|---|---|---|
| 1 | default | 71,929,400 | 37,536,392 | 47.8 | 0.437 s |
| 2 | default | 71,666,129 | 32,760,235 | 54.3 | 0.125 s |
| 3 | default | 79,355,806 | 35,350,251 | 55.5 | 0.109 s |
| 8 | largest | 223,017,303 | 99,854,665 | 55.2 | 0.078 s |

Probes on 870cbac default: 294/294 + 23/23 (one V2 probe had asserted the §14 oldest-version pick, which the
spec does not require; relaxed to "any numerically newer closing version").

## Recheck — s5-planner 3954b6f (= main fb809e8 stage-1/ tree)

- Probes: `probe_stage1.py` 294/294, `probe_stage1_edges.py` 23/23; `latency_after_reset.py` worst 0.078 s.
- `compare_loss.py` (3954b6f baseline on 8113 vs default on 8103), audits clean, every loss identical to 870cbac:
  seed 1 71,929,400 → 37,536,392 (47.8); seed 2 71,666,129 → 32,760,235 (54.3); seed 3 79,355,806 → 35,350,251 (55.5);
  seed 8 largest 223,017,303 → 99,854,665 (55.2). Slowest call: default ≤ 0.094 s; baseline 0.547 s once (largest profile).
