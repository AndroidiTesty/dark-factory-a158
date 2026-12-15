# Exposure — stage 3: run

Python 3.12 standard library only; no packages are installed and nothing is fetched at run time.

## Docker (how judges run it)

```sh
docker build -t exposure-stage-3 stage-3 && docker run --rm -e PORT=8080 -p 8080:8080 -v exposure-stage-3-data:/data exposure-stage-3
```

State lives in the journal under `/data` (a volume), so it survives a container restart or
a hard kill.

## Host (no container runtime)

From the repository root, with Python 3.12+:

```sh
PORT=8301 EXPOSURE_DATA_DIR=../band-work/builder-data/s3 python stage-3/app.py
```

PowerShell:

```powershell
$env:PORT="8301"; $env:EXPOSURE_DATA_DIR="C:\a158b\band-work\builder-data\s3"; python stage-3\app.py
```

`GET /health` answers `200` once it listens; the operations dashboard is at `GET /dashboard`. Use a different `PORT` and data folder per seat.

## Environment

| Variable | Default | Meaning |
|---|---|---|
| `PORT` | `8080` | Port to bind on all interfaces |
| `EXPOSURE_DATA_DIR` | `stage-3/data` (`/data` in the image) | Folder of the journal; never committed |
| `EXPOSURE_POLICY` | improved planner | `start` plays the starting policy (§14 as stages 2 and 3 amend it). **For baseline measurement only.** |

## Durability

Every state-changing request (and every remembered idempotent response, refusals included) is
appended to `journal.jsonl` and fsynced before its response is sent. On start the service
replays the journal; a torn last line (a write that never got a response) is dropped. Reset and
import replace the journal atomically (write temporary file, fsync, rename).

## State transfer

`GET /_test/export` returns this service's own signed document. `POST /_test/import` restores
that, and also a document exported by the stage-2 or stage-1 service: its releases require
nothing, stage-1 packages are read as `plain`, and its completed responses repeat exactly. After
such an import `as_of` starts at the highest day the document records.

## Reading the past

Requests arrive in non-decreasing `day` order, so when a request moves the day forward the
service keeps an immutable view of every deployment as it stood at the end of the previous day
(rebuilt only for deployments that changed). The views are derived from the journal on replay,
so `as_of` reads survive a restart and an export/import.

## Tests

```sh
cd stage-3 && python -m unittest discover -s tests
```

`tools/compare.py <kickoff>/challenges/exposure/test <seeds...>` plays `world_3` quarters (`STAGE=1`/`2` for earlier worlds, `PROFILE=` a `world_3` profile)
in-process against both policies and prints each loss and the implied score (needs `httpx`,
e.g. the harness venv). It is a development tool; the image does not include it.
