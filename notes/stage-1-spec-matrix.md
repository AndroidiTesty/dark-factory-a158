# Stage 1 spec matrix (track: exposure)

Owner: Spec judge. Source: `challenges/exposure/spec/stage-1.md` only.
"Shipped" = covered by `challenges/exposure/test/stage_1/test_sample.py` (incl. the 14-day
`world_1` quarter + `audit` it plays). `partial` = touched by the happy path only; treated as
`no` for probing. Probe column: filled in after probing the Builder's commit on port 8103
(scripts in `notes/probes/`).

| # | § | Clause | Expected behaviour | Shipped | Probe |
|---|---|---|---|---|---|
| R1 | §1.1 | Running = latest scan | GET deployment packages == last scan's list; nothing else (plans, releases) changes it | partial (quarter) | |
| R2 | §1.2 | Exposure iff running version inside a range | open exactly while rule holds; multiple ranges; null introduced/fixed | partial | |
| R3 | §1.3 | Plan rule 3 | only windowed deployments, only running packages, only released newer version, ≤ slots, ≤1 per (dep,pkg) | partial (quarter, slots=1) | |
| R4 | §1.4 | Plan rule 4 | fewer than `slots` only if no further allowed upgrade closes an open exposure; incl. a 2nd advisory on another package of same dep, slots>1, exposure whose only closer is not the "oldest" | partial (slots=1) | |
| R5 | §1.5 | fix_by never changes | criticality/window change, exploit flag, re-scan with same still-inside version keep fix_by | no | |
| R6 | §2 | Dockerfile + RUN.md, start w/o manual setup, `PORT` env | builds; listens on `$PORT` | no (Reviewer S3) | |
| R7 | §2 | Durability across kill -9 | every sent response true after restart | no (Reviewer S3) | |
| R8 | §2 | 1 s per request, 50 concurrent | at data volume limits | no (Reviewer S3) | |
| D1 | §3 | `day` required int ≥0 on every state change | missing/negative/float/string/bool → 422 | no | |
| D2 | §3 | stale_time | day < highest accepted → 409 stale_time, nothing changed; equal day OK | no | |
| D3 | §3 | highest day rises only on 200/201 | a refused (409/422/404) request with higher day doesn't raise it | no | |
| D4 | §3 | windows = d mod 7 | plan on day 7,14 uses window 0 | partial | |
| V1 | §3 | Version grammar | `01.2.3`, `1.2`, `1.2.3.4`, ` 1.2.3`, `1.2.3 `, `1.2.3-rc`, `+1.2.3`, `1.2.3\n`, 10-digit component, non-ASCII digits, non-string → 422; `0.0.0`, `999999999.0.0` OK | no | |
| V2 | §3 | Numeric compare | `1.10.0` > `1.9.0` (ranges & plan targets) | no | |
| V3 | §3 | Range semantics | introduced inclusive, fixed exclusive; null either side; both null = all | partial | |
| V4 | §3 | introduced < fixed when both set | equal or reversed → 422 | no | |
| N1 | §3 | Package name regex | uppercase, leading `-`, 65 chars, `_` → 422; 64 OK | no | |
| N2 | §3 | Id regex | 65 chars, `/`, space, empty → 422 (body); path ids | no | |
| N3 | §3 | String ordering | `d10` < `d2`; `A` < `a` (codepoint) in exposure order | no | |
| C1 | §4 | `/health` 200 | | yes | |
| C2 | §4 | Error shape | `{"error":{"code","message"}}` on every error | no | |
| C3 | §4 | Malformed JSON / non-object body / wrong type / missing field / out of range → 422 | | no | |
| C4 | §4 | Unknown field (top level and nested: range, package entry, team/deployment in reset) → 422 | | no | |
| C5 | §4 | Unknown path id → 404 | scan/changes/exploited/GET on unknown ids | no | |
| C6 | §4 | Check order: token → permission → path ids → body → repeated key → stale_time → state | e.g. bad token + bad body → 401; feed on /plans with bad body → 403; ops unknown dep + bad body → 404; bad body + stale day → 422; replay of a stale request → original; stale + already_released → 409 stale_time | no | |
| T1 | §4 | reset 204, replaces all, day → 0 | | partial | |
| T2 | §4 | reset invalid → 422, nothing changed | dup ids/tokens, empty token, crit 0/6, windows empty/dup/7, unknown team, extra field | no | |
| T3 | §4 | reset clears idempotency keys? | (spec: replaces all state) old key reusable after reset | no | |
| A1 | §5 | Missing/unknown token → 401; `Bearer` scheme | no header, `Basic`, wrong token | no | |
| A2 | §5 | Permission matrix → 403 | each caller on each endpoint not theirs (team POST /plans, feed GET /summary, scanner /releases, team GET /advisories/x, team GET /summary …) | no | |
| A3 | §5 | Team: own deployment 200, other team's 404 | GET deployment, /exposures?deployment_id | yes (GET) / no (exposures) | |
| K1 | §5 | POST /tokens body: exactly one of role(feed\|scanner) / team_id; token, day | both, neither, role=ops/team → 422 | no | |
| K2 | §5 | Unknown team → 404 | | no | |
| K3 | §5 | Token held or once held by anyone → 409 token_taken | current ops/feed/team token, a retired token, a token given earlier | no | |
| K4 | §5 | Old token becomes unknown (401), new acts as caller; response has no token | team rotation too | partial (feed) | |
| P1 | §6 | Release 201 echo | | yes | |
| P2 | §6 | Duplicate (pkg,version) → 409 already_released | | no | |
| P3 | §6 | Release with higher day than others works; version validation | | no | |
| AD1 | §7 | Advisory validation | ranges 0 or 11 → 422; severity 101/-1; likelihood 1001; non-int | no | |
| AD2 | §7 | Package need not have release | 201 | partial | |
| AD3 | §7 | Duplicate advisory_id → 409 already_exists | | no | |
| AD4 | §7 | Exploited 200, sets exploited_day; again → 409 already_exploited; unknown → 404 | | partial | |
| AD5 | §7 | GET advisory (ops only), published_day = day | | partial (audit) | |
| S1 | §8 | Scan replaces list; empty list runs nothing | exposures close on empty scan | no | |
| S2 | §8 | Duplicate package in scan → 422 | | no | |
| S3 | §8 | Unreleased pkg/version → 409 unknown_release | | no | |
| S4 | §8 | GET deployment: packages in package order, last_scan_day null before scan | | partial | |
| CH1 | §8 | Changes: needs ≥1 of criticality/windows; validation; 200 | empty change → 422 | no | |
| CH2 | §8 | Change applies from its day: record, weights, later plans | | partial | |
| CH3 | §8 | Change doesn't move fix_by | | no | |
| E1 | §9 | Open via scan and via publication; close on scan out of range; reopen = new exposure (new opened_day/fix_by) | | partial | |
| E2 | §9 | fix_by table 90/70/40 boundaries (+7/+30/+90/+180) | sev 100,90,89,70,69,40,39,0 | no | |
| E3 | §9 | exploited flag on exposure | | partial | |
| E4 | §9 | overdue = highest day > fix_by (strict) | | no | |
| E5 | §9 | Order deployment_id then advisory_id; has_more | | partial | |
| E6 | §9 | `limit` 1..500 default 100; outside → 422 | 0, 501, `abc` | no | |
| E7 | §9 | `after` = `<dep>/<adv>` continues strictly after; malformed → 422; non-existent pair still works | | partial | |
| E8 | §9 | `deployment_id` filter; unknown / other team's → 404 | | no | |
| E9 | §9 | Upgrade-to version still inside another range of same advisory → stays open | | no | |
| PL1 | §10 | slots 0..1000; 0 → empty plan | | no | |
| PL2 | §10 | One plan per day → 409 already_planned | | no | |
| PL3 | §10 | Plan doesn't change running | | yes | |
| PL4 | §10 | "closes" = version outside all ranges | | partial | |
| SU1 | §11 | Summary fields at highest accepted day | | partial | |
| SU2 | §11 | Weight multipliers ×10 exploited (exploited_day ≤ d), ×5 overdue (d > fix_by) | | partial (×10) | |
| SU3 | §11 | Criticality from change applies | | no | |
| I1 | §12 | Idempotency-Key required on 7 POSTs; missing/empty/201 chars → 422 | | no | |
| I2 | §12 | Replay returns same status+body, no second effect | | partial (quarter replay_last?) | |
| I3 | §12 | Refusal replayed (e.g. 409 already_released → same even after state change) | | no | |
| I4 | §12 | Same key different body / different path → 409 idempotency_key_reuse | | no | |
| I5 | §12 | Key scoped to caller across token rotation; different caller same key = independent | | no | |
| I6 | §12 | Replay before stale_time | | no | |
| I7 | §12 | Replay after restart | | no (Reviewer S3) | |
| X1 | §13 | export → import round trip, behaves identically (incl. keys, day, tokens) | | no | |
| X2 | §13 | Foreign document → 422 and unchanged | `{}`, `[]`, tampered export | no | |
| PO1 | §14 | Baseline planner selectable | | n/a (DECISIONS 4) | |
