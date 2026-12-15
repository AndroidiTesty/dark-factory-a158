# DECISIONS

Decisions by the Lead, each with the reason. Newer at the bottom.

1. **No container runtime on this machine → verification is host-process based.** The service is started as `stage-1/RUN.md` says (a host command as well as the Dockerfile), the harness runs with `--base-url`, persistence is verified by hard-killing the process and restarting it. Reason: the job text item 4 states this procedure.
2. **Baseline for the Exposure estimate is the same build in starting-policy mode (env var), default mode is the improved planner.** Reason: the guide asks for "your own build of the starting policy"; one code base avoids two services drifting apart, and the judged default stays the improved planner.
3. **Spec probes live in `factory-checks/stage-1/`, outside the stage folder.** Reason: they are factory evidence, not part of the service the judges build.
4. **`POST /tokens` body (§5):** the body carries `day`, `token` and exactly one of `role` (value `"feed"` or `"scanner"`) or `team_id`. Both, neither, another `role` value, or any other field is `422 validation_failed`. Reason: §5 says ops gives a token to "the feed, the scanner or a team", and the only literal reading that names those three callers is a `role` of feed or scanner, or a `team_id`. Raised by spec_judge.
