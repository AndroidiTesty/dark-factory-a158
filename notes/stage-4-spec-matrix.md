# Stage 4 spec matrix (track: exposure)

Owner: Spec judge. Source: `challenges/exposure/spec/stage-4.md` (+ stages 1–3; DECISIONS 15–18).
"Shipped" = `test/stage_4/test_sample.py` (6 checks + a `world_4` quarter). `partial` = happy path only; probed as `no`.
Probes: `notes/probes/stage4_probes.py`, `stage4_import.py`, `asof_live.py --stage 4` (as_of=known=d vs live).

| # | Part | Clause | Expected behaviour | Shipped | Probe |
|---|---|---|---|---|---|
| AM1 | Amend | feed only; `day` + ≥1 of `ranges`/`severity` (as §7); 200 `{"advisory"}` | neither → 422; bad ranges/severity → 422; extra field → 422; other callers 403; unknown → 404 | partial | |
| AM2 | Amend | new values from then on; record shows current ranges/severity + `amended_day` | exposures open/close on the amendment day; `as_of` before shows old coverage | partial | |
| AM3 | Amend | Idempotency-Key §12; stale_time | | no | |
| W1 | Withdraw | `{"day"}` only; exposes nothing from then on; `withdrawn_day` | exposures close; `as_of` before still shows them | partial | |
| W2 | Withdraw | amend / withdraw / flag a withdrawn advisory → 409 withdrawn (wins over already_exploited, DECISIONS 15) | | partial (flag) | |
| W3 | Records | every advisory record carries `amended_day`, `withdrawn_day` (null) | POST/GET/flag answers | partial | |
| X1 | Since | `since` int 0..day else 422; < published_day → 409 before_publication; `exploited_day = since` | order per DECISIONS 18 | partial | |
| X2 | Since | `as_of` between `since` and the flag's day shows `exploited: true` (known now); with `known` before the flag → false | | no | |
| LS1 | Late scan | scan `day` ≥ highest − 14 accepted (200), lower → stale_time; other requests keep §3 | boundary 14 / 15 | partial | |
| LS2 | Late scan | does not raise the highest day (DECISIONS 16) | | no | |
| LS3 | Late scan | effect only until the deployment's next later scan; current reads unchanged when a later scan exists | | no | |
| LS4 | Late scan | `last_scan_day` = highest scan day | | no | |
| LS5 | Late scan | `opened_day` moves earlier when the late scan extends the exposure back; `fix_by` follows | | partial | |
| LS6 | Late scan | late scan of a safe version splits an exposure: current one opens at the later scan | | no | |
| LS7 | Late scan | `as_of` answers rewritten; `known` answers for earlier days not | | no | |
| FB1 | fix_by | `opened_day` + §9 days for severity **on the day read** (highest day or `as_of`) | amended severity moves fix_by now; `as_of` before the amendment shows the old one | no | |
| K1 | Known | `known` only with `as_of`; `as_of ≤ known ≤ highest`; else 422, checked after `as_of` | | no | |
| K2 | Known | state as of end of day `known`, accepted-request order (DECISIONS 17) | `as_of=d&known=d` == live end-of-day read | no | |
| AC1 | Accept | team own / ops; 201 echo with `from` = day; `until ≥ day` else 422; 404 unknown/other team; 403 feed/scanner | | partial | |
| AC2 | Accept | no open exposure (incl. unknown advisory) → 409 not_exposed | | no | |
| AC3 | Accept | idempotent; stale_time | | no | |
| AC4 | Accept | `accepted_until` on every exposure record (highest covering `until`, else null); not overdue; weight 0 | after `until` → null, overdue/weight back | partial | |
| AC5 | Accept | rule 4 ignores accepted exposures | slots>0 with only accepted exposures → empty plan accepted by audit | no | |
| F1 | Fail | failed upgrades: nothing to call; world only | | n/a | |
| U1 | Import | stage-3 export → 204; advisories `amended_day`/`withdrawn_day` null; no acceptances; replays exact | | no | |
| U2 | Import | scan dated before the document's highest day → stale_time (even within 14); `known` below it → 422 | | no | |
| BP | Policy | baseline = stage-3 policy minus accepted exposures | | partial | compare_loss |
| S123 | Earlier | earlier-stage probes still pass | | no | |

## Probe run 1 — s4-service 048339e (port 8403; stage-3 tag on 8303)

- `stage4_probes.py` 115/116; `stage4_import.py` 22/22 (replays byte-identical, new fields null, scan floor, known floor).
- Earlier stages on stage 4: stage-1 293/294 (C6 "stale + unknown_release" is now a legal late scan — probe artefact),
  stage-2 681/682 (EC2 exact-dict artefact), stage-3 255/255, wrong-type sweep 0 × 500.
- **DEFECT S4-1 (§3 days are any integer ≥ 0; §2 memory 3 GiB):** memory grows linearly with the jump in the highest
  accepted day: day 0 → 100,000 takes the process from 24 MB to 49 MB (~0.25 KB per skipped day); a release with
  `"day": 9223372036854775808` (2**63, the stage-1 edge probe) never answers and the process grew past 7 GB before I killed it.
  Stage-3 tag (e1d1192) and stage-2 tag: flat at 24 MB for the same jumps — stage-4 regression.
- **DEFECT S4-2 (§3 ids, §4 body before state):** `POST /acceptances` with an invalid `advisory_id` (`"a/b"`, 65 chars,
  `""`) answers `409 not_exposed` instead of `422 validation_failed`.
- Process note: `probe_stage1_edges.py` now runs the huge-day case only with `--huge` (it exhausted the machine twice).

## Recheck — a09009f (S4-1, S4-2 fix)

- S4-1 **fixed**: fresh service 25,608 K → 25,632 K after `day: 100000` and after `day: 2**63` (both 201), watched by a
  500 MB kill guard; `/summary?as_of=2**63-5` answers 200 with `day` exact. (fb574fe still had it: 25 → 52 MB for 100,000.)
- S4-2 **fixed**: `/acceptances` with `advisory_id` `"a/b"`, `""`, 65 chars, `7` → 422 ×4.

## Run 2 — a09009f (tag `stage-4-safe`), port 8403 (baseline 8413, stage-3 tag 8303)

- Probes on a09009f: stage-4 116/116, import 22/22, stage-3 255/255, stage-1 293/294 and stage-2 681/682 (both the known
  probe artefacts: C6 late scan now legal, EC2 exact dict), edges (non-huge) 17/17, wrong-type sweep 0 × 500.
- `asof_live.py --stage 4 --profile interrupted --seed 4` (90 days): every day read back with `as_of=d&known=d` equals the
  live end-of-day exposures (all pages) and summary: **0 mismatches**; `world_4.audit(days="all")` ok; slowest call
  0.532 s of 46,771 (machine otherwise idle; under the 1 s limit, above the team's 0.5 s target).
- world_4 loss (baseline vs default, same commit), audits clean:

| Seed | Profile | Baseline | Default | quarter_score | Slowest (cand.) |
|---|---|---|---|---|---|
| 1 | standard | 266,019,955 | 140,406,866 | 47.2 | 0.156 s |
| 1 | shared | 359,249,288 | 167,131,532 | 53.5 | 0.094 s |
| 1 | staggered | 342,080,249 | 146,865,848 | 57.1 | 0.094 s |
| 1 | interrupted | 379,239,963 | 202,472,346 | 46.6 | 0.078 s |
| 8 | standard, largest | 755,871,978 | 319,059,981 | 57.8 | 0.219 s |

  Standard seed 1 matches the Builder's −47.2 %. Baseline service slowest 0.735 s once (shared).
