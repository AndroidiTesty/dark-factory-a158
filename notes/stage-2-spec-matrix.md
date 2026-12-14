# Stage 2 spec matrix (track: exposure)

Owner: Spec judge. Source: `challenges/exposure/spec/stage-2.md` (+ stage-1 spec, still in force).
"Shipped" = covered by `test/stage_2/test_sample.py` (incl. its 14-day `world_2` quarter + audit).
`partial` = happy path only; probed as `no`. Probe scripts: `notes/probes/stage2_*.py`; version corpus:
`notes/probes/stage2_corpus.py` (written from the spec text alone).

| # | Part | Clause | Expected behaviour | Shipped | Probe |
|---|---|---|---|---|---|
| EC1 | Ecosystems | 4 ecosystems; package = (ecosystem, name) | same name in two ecosystems = two packages: separate releases, advisories, exposures | partial | |
| EC2 | Ecosystems | `ecosystem` optional on release, advisory, scan entry; absent = `plain` | records show `"ecosystem":"plain"` | partial | |
| EC3 | Ecosystems | Unknown ecosystem → 422 | `pip`, `""`, `Plain`, null, 1 on release / advisory / scan entry / yank | partial (release) | |
| EC4 | Ecosystems | Records carry ecosystem | release, advisory (POST + GET + exploited), deployment packages, exposure, plan upgrade, yank | partial | |
| EC5 | Ecosystems | Deployment `packages` order | by ecosystem name, then package name (string compare) | partial | |
| EC6 | Ecosystems | `GET /exposures?ecosystem=` | filters; other value → 422; combines with deployment_id, limit, after | no | |
| VE1 | Versions | Grammar per ecosystem | corpus valid → 201, invalid → 422 for release, range bound, scan, yank | partial | |
| VE2 | Versions | > 64 chars → 422 | e.g. valid-looking wren with long build metadata (65 chars) | no | |
| VE3 | Versions | Range bounds in advisory's ecosystem | heron-only text in a crane advisory → 422; introduced < fixed in that order, `same` bounds → 422 | no | |
| VE4 | Versions | Order per ecosystem | corpus ordered lists: each adjacent pair (a < b) gives exposed / not exposed correctly | partial (1 pair each) | |
| VE5 | Versions | Same version, different text | re-release → 409 already_released; scan/yank/range use order; records keep request text | partial (heron 2.0/2.0.0) | |
| VE6 | Versions | Records keep text | release as released, ranges as published, packages + exposure version as scanned, upgrade as planned | partial | |
| W1 | wren | pre-release numeric ids must be numbers (no leading 0); build ids may have leading zeros | `1.0.0-01` 422, `1.0.0+01` 201 | no | |
| W2 | wren | numeric id newer than alphanumeric (spec, not semver) | `1.0.0-a` < `1.0.0-1`; `alpha.beta` < `alpha.1` | no | |
| W3 | wren | build metadata ignored | `1.0.0+a` same as `1.0.0` | no | |
| H1 | heron | epoch, 1–5 release numbers, ≤1 suffix | `1.2.3.4.5` ok, `1.2.3.4.5.6` 422, `2.0rc1.post1` 422 | no | |
| H2 | heron | shorter release padded with zeros | `1` = `1.0` = `1.0.0` = `0!1` | partial | |
| H3 | heron | suffix order dev < a < b < rc < none < post | | no | |
| C1 | crane | chars, digits runs ≤ 9 (leading zeros ok), upstream starts with digit, no `-` in parts | | no | |
| C2 | crane | missing revision = `0` | `1.0` = `1.0-0` | no | |
| C3 | crane | run compare: `~` < end < letters < `.` < `+`; letters as strings | `1.0~~`<`1.0~`<`1.0~a`<`1.0`<`1.0a`<`1.0.1`<`1.0+1` | partial (`~`) | |
| PL1 | Plans | non-plain upgrades of one package to the same version share a slot (also when written differently) | 3 deployments → 1 slot | partial | |
| PL2 | Plans | plain upgrades one slot each | slots=1, two plain deps → 1 upgrade | no | |
| PL3 | Plans | Rule 4 counts slots | fewer slots used only when no allowed upgrade would close an open exposure | partial | |
| Y1 | Yanks | feed only; 200 echo with release as released; ecosystem optional | 403 others; answer version = release text | partial | |
| Y2 | Yanks | unreleased → 409 unknown_release; already yanked (any spelling) → 409 already_yanked | | no | |
| Y3 | Yanks | Idempotency-Key, stale_time, day rises | | no | |
| Y4 | Yanks | never planned after yank, any spelling; scan may still report yanked | | partial | |
| F1 | Freezes | team (own) or ops; 201 echo; unknown / other team's → 404; feed/scanner → 403 | | partial | |
| F2 | Freezes | from ≥ day, until ≥ from else 422 (DECISIONS 8) | | no | |
| F3 | Freezes | Idempotency-Key, stale_time | | no | |
| F4 | Freezes | frozen from..until inclusive → no upgrade, whatever windows | | no | |
| U1 | Upgrades | import stage-1 export → 204, every package plain | | no | |
| U2 | Upgrades | quarter continues: day, tokens, exposures, plans, keys | | no | |
| U3 | Upgrades | completed responses replayed exactly (byte-identical, DECISIONS 10) | | no | |
| U4 | Upgrades | own stage-2 export round trip; foreign → 422 unchanged | | no | |
| D1 | Dashboard | testids, hidden before open, error on bad token, filter, ≤50 rows, no other hosts | | partial | Reviewer (#7) |
| BP | Starting policy | baseline = stage-2 policy (yanks, freezes, slot sharing, pass over) | | partial | via compare_loss |
| S1 | Stage 1 | every stage-1 clause still holds | rerun stage-1 probes against stage-2 | no | |

## Probe run 1 — s2-service 0531a5d, port 8203 (stage-1 tag 5d459c0 on 8103)

- `stage2_probes.py`: 682/682 PASS (corpus validity/order/same via releases, ranges, scans, yanks; ecosystems; slots; yanks; freezes).
- `stage2_import.py` (stage-1 export → stage-2 import): 35/35 PASS — every replay byte-identical, quarter continues as `plain`,
  own round trip, foreign → 422 unchanged.
- `probe_stage1.py` against stage 2: 292/294. PL3 failure is the probe (exact package list now carries `ecosystem`), not a defect.
- **DEFECT S2-1** (§4: wrong type → 422): a JSON array or object where a version is expected answers
  `500 {"error":{"code":"internal","message":"unhashable type: 'list'"}}`. Fields: `/releases` version, `/yanks` version,
  `/advisories` ranges[].introduced / fixed, `/deployments/{id}/scans` packages[].version (10 cases, `stage2_types.py`).
  Stage-1 tag answers 422 for the same input, so this is a stage-2 regression.

## Recheck — s2-service 7c20f01 (S2-1 fix)

- `git diff 28edba7 7c20f01 -- stage-1 stage-2`: only `stage-2/exposure_service/versions.py` (+ a unit test); stage-1/ unchanged.
- `stage2_types.py`: 500s: 0 (the one "ODD" line is valid input `windows: [1, 2]` → 200). S2-1 **fixed**.
- Targeted reruns on 7c20f01: stage-1 `versions` 40/40, stage-2 `ecosystems` 55/55. The rest of the service is byte-identical
  to 28edba7/0531a5d's code paths probed in run 1 (682/682, import 35/35).

## Stage-2 loss comparison — 7c20f01 (tag `stage-2-safe`), world_2

`compare_loss.py --stage 2`: baseline = 7c20f01 `PLANNER=baseline` on 8213, candidate = 7c20f01 default on 8203;
world_2 audit (rules 3–4 with slot counting, yanks, freezes) clean on every play.

| Seed | Profile | Baseline loss | Default loss | quarter_score | Slowest call (cand.) |
|---|---|---|---|---|---|
| 1 | default | 86,292,676 | 39,022,288 | 54.8 | 0.032 s |
| 2 | default | 33,545,621 | 15,007,326 | 55.3 | 0.031 s |
| 3 | default | 54,541,659 | 19,864,568 | 63.6 | 0.016 s |
| 8 | largest | 131,475,893 | 47,799,579 | 63.6 | 0.109 s |

Seeds 1–3 equal the Builder's own figures (86.29M→39.02M, 33.55M→15.01M, 54.54M→19.86M).
