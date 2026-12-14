# Stage 3 spec matrix (track: exposure)

Owner: Spec judge. Source: `challenges/exposure/spec/stage-3.md` (+ stage-1, stage-2 still in force; DECISIONS 11–14).
"Shipped" = `test/stage_3/test_sample.py` (incl. its 14-day `world_3` quarter + audit with `as_of` on days 0, 7, 12).
`partial` = happy path only; probed as `no`. Probes: `notes/probes/stage3_probes.py`, `stage3_import.py`.

| # | Part | Clause | Expected behaviour | Shipped | Probe |
|---|---|---|---|---|---|
| RQ1 | Requirements | `requires` optional, ≤ 10 entries, each `{package, range}` | 11 entries → 422; extra/missing field in entry or range → 422; non-list / null → 422 | no | |
| RQ2 | Requirements | names another package of the same ecosystem, at most once | own package → 422; same package twice → 422; bad name → 422 | no | |
| RQ3 | Requirements | range as §3 in the ecosystem's order | bound not a version of the ecosystem → 422; introduced ≥ fixed (ecosystem order, incl. same-version spellings) → 422; null bounds ok | no | |
| RQ4 | Requirements | required package need not have a release | 201 | no | |
| RQ5 | Requirements | record shows `requires`, `[]` when none; kept as written | release echo and (via export) | partial | |
| RQ6 | Requirements | requires of the release *the deployment runs* (same version, any spelling) | scan `1.0.0+b` of release `1.0.0` uses its requires | partial | |
| V1 | via | top-level = no other running package requires it | | partial | |
| V2 | via | via = top-level packages reaching the exposure's package; includes itself when top-level; package-name order; no repeats | diamonds (a→b→d, a→c→d), deep chain, two tops | partial | |
| V3 | via | requirement on a package not run is ignored for reachability | | no | |
| V4 | via | requirement that does not *hold* still counts as an edge ("lists it") | api requires libz [2,3) but runs libz 1.0 → libz not top-level | no | |
| V5 | via | cycle with no top-level entry → `[]` (DECISIONS 12); cycle reached from a top → that top | | no | |
| V6 | via | via shows names only (no ecosystem); updates when a scan changes what runs or which release (requires) | | no | |
| P3 | Plans | rule 3: after a deployment's upgrades together, every requirement of an upgraded package and on an upgraded package holds | single upgrade that breaks a dependant → not planned; requirement of new release whose target isn't run → not allowed | partial | |
| P3b | Plans | untouched broken requirements don't block (DECISIONS 11) | | no | |
| P4 | Plans | new rule 4 with sets of one deployment's upgrades | spec libz/api/worker: 3 slots → set closes; 2 slots plain → no set fits; shared slots (non-plain) count | no | |
| P4b | Plans | libz 2.0.0 breaks worker → never chosen | | no | |
| P4c | Plans | set across deployments share non-plain slots | | no | |
| AO1 | as_of | `GET /exposures?as_of`, `/summary?as_of`, `/deployments/{id}?as_of` | | partial | |
| AO2 | as_of | integer 0..highest accepted day; else 422 | -1, day+1, `1.5`, `abc`, empty | partial (day+1) | |
| AO3 | as_of | checked after `limit`, `after` (and path id) | `limit=0&as_of=x` → 422 either way; `deployment unknown&as_of=bad` → 404 | no | |
| AO4 | as_of | exposures open at end of that day, `version`/`via` then, exploited if exploited_day ≤ as_of, overdue if as_of > fix_by | every day of a scripted quarter | partial | |
| AO5 | as_of | summary day = as_of, counts + risk with weights on that day (criticality then) | | partial | |
| AO6 | as_of | deployment: criticality/windows then, latest scan ≤ as_of, its day as last_scan_day / null | | partial | |
| AO7 | as_of | other params (deployment_id, ecosystem, limit, after; team scoping) apply | | no | |
| AO8 | as_of | requests with same `day` as as_of all count ("end of that day") | two scans on day 5 → second wins at as_of=5 | no | |
| U1 | Upgrades | import stage-2 export: releases require nothing (`requires: []`), ecosystems kept, quarter continues, replays exact | | no | |
| U2 | Upgrades | `as_of` < highest day in imported document → 422 | | no | |
| U3 | Upgrades | stage-1 export still imports (DECISIONS 13), floor applies | | no | |
| BP | Starting policy | baseline = stage-3 policy | | partial | compare_loss |
| S12 | Earlier stages | stage-1/2 probes still pass | | no | |

## Probe run 1 — s3-service d35d7e1 (port 8303; stage-2 tag on 8203, stage-1 tag on 8103)

- `stage3_probes.py`: 254/255 after fixing two probe-script bugs (stale days in `via`). Rules 3–4 incl. the spec's
  libz/api/worker example (3 slots → the 3-upgrade set; 2 slots → empty), shared slots, DECISIONS 11; `via` diamonds,
  cycles, broken edges, spelling; `as_of` = live end-of-day reads on every one of 14 days (exposures incl. filters,
  limit/has_more, team view after rotation; summary; 4 deployments); validation and check order — all PASS.
- `stage3_import.py` (stage-2 tag and stage-1 tag → stage 3): 50/50 — byte-identical replays, `requires: []`, ecosystems kept,
  `as_of` floor (below → 422, at/after → 200).
- Earlier-stage probes on stage 3: stage-1 294/294, edges 23/23, stage-2 681/682 (EC2 is the probe's exact-dict match now
  that releases carry `requires`), wrong-type sweep 0 × 500.
- ~~S3-1~~ WITHDRAWN: probe bug — `rel(raw_requires=None)` omitted the field instead of sending `null`. With a real `null`, 444e603 answers 422 (31/31 requires probes pass after the probe fix).
- world_3 loss, d35d7e1 (baseline 8313 vs default 8303), audits clean:

| Seed | Profile | Baseline | Default | quarter_score |
|---|---|---|---|---|
| 1 | standard | 226,395,759 | 200,403,332 | 11.5 |
| 1 | shared | 323,625,810 | 301,239,658 | 6.9 |
| 1 | staggered | 316,092,810 | 298,724,507 | 5.5 |
| 8 | standard, largest | 641,331,978 | 526,322,939 | 17.9 |

  Slowest call 0.375 s (largest). To repeat on the latest planner commit once the Reviewer's load window ends.

## Run 2 — 444e603 (tag `stage-3-safe`)

- `stage3_probes.py` 255/255 (after the S3-1 probe fix).
- `asof_live.py` (new): world_3 **staggered** seed 3, 90 days. At the end of every day the service's own live reads were
  recorded (every exposures page, summary, all 200 deployments); afterwards each day was read back with `as_of`:
  **0 mismatches** over 90 days × 3 parts; `world_3.audit(days="all")` ok; slowest call 0.562 s of 62,852 (this run
  overlapped my own comparison run for a while).
- world_3 loss, 444e603 (baseline 8313 vs default 8303), audits clean (incl. as_of on sampled days):

| Seed | Profile | Baseline | Default | quarter_score | Slowest (cand.) |
|---|---|---|---|---|---|
| 1 | standard | 226,395,759 | 101,967,597 | 55.0 | 0.266 s |
| 1 | shared | 323,625,810 | 122,656,470 | 62.1 | 0.141 s |
| 1 | staggered | 316,092,810 | 107,723,002 | 65.9 | 0.297 s |
| 8 | standard, largest | 641,331,978 | 243,848,966 | 62.0 | 0.188 s |

  Baseline losses equal d35d7e1's (§14-stage-3 policy unchanged). One earlier largest attempt timed out (>1 s scan on the
  baseline, reset timeout on the default) because I had started it in parallel with `asof_live.py` on the same machine;
  rerun alone it is clean (above). Baseline service slowest 0.453 s on the largest quarter.
