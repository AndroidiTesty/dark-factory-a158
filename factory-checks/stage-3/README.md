# Stage-3 spec probes

Written from the stage-3 spec text only; reuses the helpers of the stage-1 and stage-2 probes.

```sh
PY=C:/a158b/.venv/Scripts/python.exe
$PY factory-checks/stage-3/probes.py http://127.0.0.1:8303 --stage2-url http://127.0.0.1:8203 -q
$PY factory-checks/stage-2/probes.py http://127.0.0.1:8303 --stage3 -q      # stage-2 clauses on stage 3
$PY factory-checks/stage-2/dashboard.py http://127.0.0.1:8303 -q
$PY factory-checks/stage-1/probes.py http://127.0.0.1:8303 --stage3 -q      # stage-1 clauses on stage 3
# as_of history across a hard kill:
$PY factory-checks/stage-3/probes.py URL --restart-phase before --state st3.json   # kill, restart, then:
$PY factory-checks/stage-3/probes.py URL --restart-phase after --state st3.json
```

`--stage2-url` must be a stage-2 service started from `stage-2/`. The stage-2 probes' import
check (stage-1 export) is skipped there unless `--stage1-url` is also given.

## Stage-3 clauses the shipped sample checks never ask

The shipped `test/stage_3/test_sample.py` asks: one release showing its requirements, one
`via`, one upgrade keeping a requirer working, one `as_of` read of exposures and one of a
deployment, and one small quarter. Untested there, covered here:

- `requires`: `[]` when absent, up to 10, own package, duplicates, wrong-ecosystem text,
  introduced not older than fixed (incl. the same version written two ways), unknown fields,
  missing range, bad names, ranges kept as written.
- `via`: two top-level clients through a shared middle, a diamond without repeats, a
  requirement that does not hold still linking, a top-level vulnerable package naming itself,
  a cycle giving `[]`, requirements to packages not run ignored, other ecosystems not linked,
  release found by "same version", `via` changing after rescans, `via` with filters and `as_of`.
- Rule 3 both ways: a release requiring a package not run is never planned, a requirer pins the
  upgrade below a range end, an unrelated broken requirement does not block, a requirement
  met by another upgrade of the same plan.
- Rule 4 with sets: the spec's example with 2, 3 and 10 slots, in plain and in wren with two
  deployments sharing slots, windows, sets against singles.
- `as_of` on exposures, summary and deployments: every field at past days (open, closed,
  re-opened with a new `fix_by`, `exploited` and `overdue` as of the day, criticality and
  windows after changes, `last_scan_day`, `via` then), several requests on one day, team scope,
  404s, `limit`/`after`/`deployment_id`/`ecosystem` combined, 422 for out-of-range and
  non-integers, plans and refused requests leaving history unchanged, export/import and hard
  kill keeping history.
- Import of a stage-2 export: ecosystems kept, releases require nothing, stage-2 responses
  repeated exactly, the `as_of` floor, highest day, yanks and freezes carried over.
- Not distinguishable by status alone: `as_of` checked after `limit` and `after` (all are 422).
- Not probed: the stage-3 starting policy and planner quality (reviewer's world_3 estimate).
