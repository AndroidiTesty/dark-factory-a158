# Stage-2 spec probes

Written from the stage-2 spec text only. `probes.py` reuses the HTTP helpers of `../stage-1/probes.py`.

```sh
PY=C:/a158b/.venv/Scripts/python.exe
$PY factory-checks/stage-2/probes.py http://127.0.0.1:8203 --stage1-url http://127.0.0.1:8103 -q
$PY factory-checks/stage-2/dashboard.py http://127.0.0.1:8203 -q            # Playwright + Chromium
$PY factory-checks/stage-1/probes.py http://127.0.0.1:8203 --stage2 -q      # stage-1 clauses on stage 2
```

Every probe resets the services it talks to. `--stage1-url` must be a stage-1 service started
from `stage-1/` (it builds the stage-1 export for the import probe).

## Stage-2 clauses the shipped sample checks never ask

The shipped `test/stage_2/test_sample.py` asks: a package is its ecosystem and name, a handful
of version pairs per ecosystem, one version written two ways, an unknown ecosystem 422, one
shared slot, a yanked release not planned, a freeze's answer, the dashboard summary, and one
small quarter. Untested there, covered here:

- Grammar per ecosystem, valid and invalid: wren pre-release numeric identifiers without
  leading zeros, empty identifiers, `+` in build; heron epochs, 5-number release limit, one
  suffix only, suffix spelling; crane upstream starting with a digit, allowed characters,
  9-digit runs with leading zeros, one revision; the 64-character limit; version grammar in
  ranges and scan entries, by the advisory's or entry's ecosystem.
- Order: wren rules 2–4 incl. "numeric identifier newer than alphanumeric" (the reverse of
  the familiar convention), pre-release length, string order of identifiers; heron
  `.dev < a < b < rc < none < .post`, epochs, zero-padded releases; crane `~` before end of
  run before letters before `.` before `+`, digit runs as numbers, revision default 0, epochs.
- "Same version" in releases (`already_released`), scans (released check), ranges
  (membership, introduced-vs-fixed), yanks (`already_yanked`) and plans (not newer).
- Records keep the written text: ranges as published, scan versions, exposure versions,
  yank answer as released.
- Ecosystem on every record; `packages` order by ecosystem then name; same name in several
  ecosystems; ecosystem 422 on releases, advisories and scan entries.
- `GET /exposures?ecosystem=` with team scope, `deployment_id`, `limit`/`has_more`, `after`, 422.
- Slots: plain one slot per upgrade; rule 4 counted in slots (no under-filling); the spec's
  three-slot example.
- Yanks: answer shape, `unknown_release` (incl. other ecosystem), `already_yanked`, 422/403/401,
  stale, idempotent replay, scans of yanked releases, plans skip yanked releases.
- Freezes: shape, team/ops/others' permissions, 404 to another team, `from >= day`,
  `until >= from`, idempotency, plans skip on `from`..`until` inclusive, several freezes,
  the frozen deployment's slot goes elsewhere.
- Import of a stage-1 export: packages in plain, exposures keep `opened_day`/`fix_by`,
  tokens, highest day, and stage-1 responses repeated exactly.
- Dashboard: every testid, the select's five values, hidden before open, error for unknown,
  team and feed tokens with no fleet shown, every summary field, first 50 rows in order per
  filter, package/version/due/state text, refresh keeps token and filter, empty fleet,
  375 px without horizontal overflow, nothing loaded from another host.
- Not probed: the stage-2 starting policy and planner quality (reviewer's world_2 estimate).
