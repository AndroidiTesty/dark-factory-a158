# Stage-4 spec probes

Written from the stage-4 spec text only; reuses the helpers of the stage-1..3 probes.

```sh
PY=C:/a158b/.venv/Scripts/python.exe
$PY factory-checks/stage-4/probes.py http://127.0.0.1:8403 --stage3-url http://127.0.0.1:8303 -q
$PY factory-checks/stage-3/probes.py http://127.0.0.1:8403 --stage4 --stage2-url http://127.0.0.1:8203 -q
$PY factory-checks/stage-2/probes.py http://127.0.0.1:8403 --stage4 -q
$PY factory-checks/stage-2/dashboard.py http://127.0.0.1:8403 -q
$PY factory-checks/stage-1/probes.py http://127.0.0.1:8403 --stage4 -q
# full history across a hard kill:
$PY factory-checks/stage-4/probes.py URL --restart-phase before --state st4.json   # kill, restart, then:
$PY factory-checks/stage-4/probes.py URL --restart-phase after --state st4.json
```

`--stage4` on the older probes ignores the null `amended_day`, `withdrawn_day` and
`accepted_until` stage 4 adds. It also swaps the two stage-1 checks of a scan 1 day stale,
which stage 4 accepts as a late scan.

## Stage-4 clauses the shipped sample checks never ask

The shipped `test/stage_4/test_sample.py` asks: one amendment, one withdrawal, one late scan,
one accepted exposure's weight, one `since`, and one small quarter. Untested there, covered here:

- Amendments: `amended_day`/`withdrawn_day` null on publication and on GET; severity-only and
  ranges-only amendments; every 422 (day only, ranges/severity out of range, bad versions,
  unknown fields incl. `likelihood`); 404, 403, stale, idempotent replay.
- Withdrawal: day only, 422s, replay of the withdrawal not answered `409 withdrawn`;
  `409 withdrawn` for amending, withdrawing and flagging.
- Effects by moment: fix_by moving with a new severity now but not in `as_of` before it;
  weights using the severity on the day read; a widened range opening an exposure on the
  amendment day; a narrowed range closing one; re-covering giving a new exposure; withdrawal
  closing all with `as_of` keeping them.
- Order within one day: two scans of one day, the later accepted wins; an amendment later
  the same day closes what a scan opened.
- `since`: since > day, negative, string, fraction; `409 before_publication`; since equal to
  published_day and to day; without since; `as_of` and `known` reading the late flag.
- Late scans: 14 back accepted, 15 back `stale_time`; other requests keep §3; the highest
  day does not move; a late scan between two scans; a late scan as the latest; a late scan
  moving `opened_day` and `fix_by` earlier; `last_scan_day` as the highest scan day; `as_of`
  of deployments and exposures showing the rewritten past; replay of a late scan after it
  became stale.
- `known`: what was known against now, the cut at the first request with a greater `day`,
  summary with `known`, every 422 (without `as_of`, below `as_of`, above the highest day,
  non-integers, empty), filters with `known`.
- Acceptances: shape, team and ops, 404, 403, `409 not_exposed` for unknown, unexposed and
  closed exposures, 422s, stale, idempotency and key reuse, `accepted_until` as the highest
  covering `until` now and `as_of`, expiry, overdue false and weight 0 in exposures and
  summary, rule 4 still planning an unaccepted exposure.
- Import of a stage-3 export: no amendments or acceptances, `via` kept, replays repeated
  exactly, the scan floor (`409 stale_time` before the document's day), `as_of` history kept,
  the `known` floor.
- History through export/import and a hard kill (exposures, summary, `as_of`, `known`,
  deployments, advisory records).
- Not probed: failed upgrades. Nothing in the API changes for them, and stage 1 already
  checks that a plan changes nothing a deployment runs. The stage-4 starting policy and
  planner quality are the reviewer's world_4 estimate.
