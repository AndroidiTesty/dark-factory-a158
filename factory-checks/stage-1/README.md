# Stage-1 spec probes

`probes.py` checks a running stage-1 service against the stage-1 spec, clause by clause.
It was written from the spec text, not from the shipped tests. Standard library only.

```sh
python factory-checks/stage-1/probes.py http://127.0.0.1:8103          # all probes
python factory-checks/stage-1/probes.py http://127.0.0.1:8103 -q       # failures + totals only
python factory-checks/stage-1/probes.py http://127.0.0.1:8103 -k §12   # one clause
# persistence across a hard kill:
python factory-checks/stage-1/probes.py URL --restart-phase before --state st.json
#   ... hard-kill the service process, start it again ...
python factory-checks/stage-1/probes.py URL --restart-phase after --state st.json
```

Every probe calls `POST /_test/reset` first, so run it only against a service started for probing.
Exit code is 0 only when every check passed.

## Spec clauses the shipped sample checks never ask

The shipped `test/stage_1/test_sample.py` covers: health, one scan opening one exposure, one
plan closing it after a rescan, summary risk with one exploited flag, another team's
deployment as 404, one criticality change, a feed token rotation, and one small simulated
quarter. Everything below is untested there and covered by `probes.py` unless marked.

- §2 state survives a hard kill (restart phases; container restart itself not probed here)
- §3 `stale_time`, and that refusals and 422s do not raise the highest day
- §3 version grammar (leading zeros, 10 digits, suffixes, whitespace), numeric ordering
- §3 range rules (`introduced` older than `fixed`, null bounds, inclusive/exclusive ends)
- §3 package name and id grammar
- §4 error envelope, unknown fields at top level and in nested objects, wrong types
- §4 check order: token, permission, path ids, body, repeated key, stale_time, state
- §4 reset validation and "changes nothing"
- §5 401 vs 403 vs 404 matrix for every caller and endpoint
- §5 `/tokens`: team/scanner rotation, `token_taken` for held and previously held tokens,
  unknown team 404, exactly one of `role`/`team_id`, answer not echoing the token
- §6 `already_released`; §7 advisory validation, `already_exists`, `already_exploited`, GET
- §8 scan with duplicate package, `unknown_release`, empty scan, package order,
  `last_scan_day` null; change validation, windows-only change
- §9 fix_by bands at every boundary, opening by publication, closing, re-opening as a new
  exposure, fix_by not moved by a change, `overdue`, string ordering, team filtering,
  `deployment_id`/`limit`/`after` paging and their 422/404s, default limit 100
- §10 `slots` range, `already_planned`, rule 3 (windows, packages run, newer released,
  one per pair, at most slots), rule 4 (no under-filling, closing upgrade preferred over
  a useless one), plans use changed windows, plan changes nothing a deployment runs
- §11 summary fields, overdue ×5, exploited ×10, criticality from the change day
- §12 key required on every write, 1–200 chars, replay of success and refusal, no second
  effect, different body/path `idempotency_key_reuse`, scoped to caller across rotation,
  replay before `stale_time`, concurrent same-key requests, replay after restart
- §13 export/import round trip incl. tokens, highest day and stored responses; foreign
  documents 422 and change nothing
- Not probed: §2 Docker build/no-network run, resource limits under load (reviewer's S1-3),
  planner quality vs §14 (reviewer's S1-3).
