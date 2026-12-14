# DECISIONS

Each entry: decision, reason (from the spec text, read literally).

1. **Implementation: Python 3.12 standard library only (threaded HTTP server + SQLite).** Reason: no runtime network in the judges' container and no container runtime here; zero third-party dependencies means the clean-clone check and the Dockerfile build need nothing vendored, and the machine already has Python 3.12.
2. **Durability: every state change and its idempotent response is committed to SQLite (synchronous=FULL) before the response is sent; requests that change state are serialized.** Reason: §2 "every response the service has sent stays true after it", including a kill without shutdown; §12 repeats recognised after restart.
3. **`POST /tokens` body: `token`, `day`, and exactly one of `role` (value `feed` or `scanner`) or `team_id`.** Reason: §5 "names exactly one of `role`, `feed` or `scanner`, and `team_id`" read as: exactly one of `role` (feed|scanner) and `team_id`; any other `role` value (e.g. `ops`) is `422`. Ops itself is not listed as receivable ("Ops gives the feed, the scanner or a team").
4. **Plan selection is switchable (`PLANNER=baseline` = §14 policy verbatim; default = best planner that passes all checks).** Reason: §14 / scoring measures loss against the starting policy; we need our own baseline build to compare.
5. **Latency is measured with the service pinned to 2 CPUs at the §2 maximum volume.** Reason: §2 grades on 2 vCPU with up to 50 requests in flight; a 12-core pass (0.81 s worst) is not evidence for 2 vCPU.
6. **Safety tag may be moved with a forced tag push; branches are never rewritten.** Reason: mandate "move the tag forward"; commits themselves stay append-only.
7. **No post-final improvement round for stage 1.** Reason: the Reviewer's two remaining weak points (container image never built; host fsync stalls) cannot be exercised on this machine (no container runtime, disk outside our control), so no change could be shown to pass all checks; the tag stays on 5d459c0.

## Stage 2
8. **`POST /freezes` returns `201`, yank `200`, as the examples show; a freeze's `from` < `day` is `422`.** Reason: stage-2 "Freezes"/"Yanked releases" text and examples.
9. **"Same version" governs identity everywhere: releasing a version equal in order to an existing release (e.g. heron `2.0` vs `2.0.0`) is `409 already_released`; a scan or yank naming `2.0.0` matches release `2.0`; records keep the text the request wrote.** Reason: "every rule about a released version means the same version, not the same text".
10. **Stage-1 → stage-2 import: the stage-2 service accepts the stage-1 service's own export format (ours) and maps all packages to `plain`; replayed responses are byte-identical to stage 1's (no `ecosystem` field added).** Reason: "A response completed before the export is repeated exactly as it was."

## Stage 3
11. **Rule 3 (requirements): an upgrade set for a deployment is allowed only if, after applying all its upgrades together, every requirement of each upgraded package's new release holds (the required package is run, at a version inside the range) and every requirement by any other package the deployment runs on an upgraded package holds. Requirements between untouched packages that are already broken do not block.** Reason: rule 3's added sentence names only requirements "of an upgraded package" and "on an upgraded package".
12. **`via` with requirement cycles: packages reachable only inside a cycle with no top-level entry get `via: []`.** Reason: "the list is empty when no top-level package reaches it".
13. **Stage-3 import accepts our stage-2 export (required) and still accepts our stage-1 export (chain kept); the `as_of` floor applies after either.** Reason: stage-2 import text plus stage-3 "Upgrades"; refusing stage-1 documents would remove behaviour stage 2 promised without the spec saying so.
14. **`as_of` validation runs after `limit` and `after`; on `/deployments/{id}` after the path id check.** Reason: "checked after `limit` and `after`" and §4 order (path ids before query/body).

## Stage 4
15. **On a withdrawn advisory, `409 withdrawn` wins over `already_exploited`.** Reason: "Amending, withdrawing or flagging (§7) a withdrawn advisory is `409 withdrawn`" — stated for every such request without exception.
16. **A late scan (day within 14 below the highest accepted day) never lowers the highest accepted day, and is accepted with `200`; every other state-changing request keeps §3's stale rule.** Reason: "Late scans" text; §3 "rises only with a 200 or 201".
17. **`known` reconstructs state from the accepted-request order: the answer for (`as_of`, `known`) uses only requests accepted before the first accepted request with `day > known`.** Reason: "Reading what was known" text, literally; this requires keeping the acceptance sequence of every state change.
18. **`since` checks: type/range (`0..day`) → `422`; after the §4 order (stale_time), state checks `withdrawn` → `already_exploited` → `before_publication`.** Reason: §4 order puts body validation before stale and state last; decision 15 for withdrawn first.
