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
