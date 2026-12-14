# DECISIONS

Each entry: decision, reason (from the spec text, read literally).

1. **Implementation: Python 3.12 standard library only (threaded HTTP server + SQLite).** Reason: no runtime network in the judges' container and no container runtime here; zero third-party dependencies means the clean-clone check and the Dockerfile build need nothing vendored, and the machine already has Python 3.12.
2. **Durability: every state change and its idempotent response is committed to SQLite (synchronous=FULL) before the response is sent; requests that change state are serialized.** Reason: §2 "every response the service has sent stays true after it", including a kill without shutdown; §12 repeats recognised after restart.
3. **`POST /tokens` body: `token`, `day`, and exactly one of `role` (value `feed` or `scanner`) or `team_id`.** Reason: §5 "names exactly one of `role`, `feed` or `scanner`, and `team_id`" read as: exactly one of `role` (feed|scanner) and `team_id`; any other `role` value (e.g. `ops`) is `422`. Ops itself is not listed as receivable ("Ops gives the feed, the scanner or a team").
4. **Plan selection is switchable (`PLANNER=baseline` = §14 policy verbatim; default = best planner that passes all checks).** Reason: §14 / scoring measures loss against the starting policy; we need our own baseline build to compare.
5. **Latency is measured with the service pinned to 2 CPUs at the §2 maximum volume.** Reason: §2 grades on 2 vCPU with up to 50 requests in flight; a 12-core pass (0.81 s worst) is not evidence for 2 vCPU.
6. **Safety tag may be moved with a forced tag push; branches are never rewritten.** Reason: mandate "move the tag forward"; commits themselves stay append-only.
7. **No post-final improvement round for stage 1.** Reason: the Reviewer's two remaining weak points (container image never built; host fsync stalls) cannot be exercised on this machine (no container runtime, disk outside our control), so no change could be shown to pass all checks; the tag stays on 5d459c0.
