# Exposure — stage 2: run

Python 3.12 standard library only; no packages are installed and nothing is fetched at run time.

## Docker (how judges run it)

```sh
docker build -t exposure-stage-2 stage-2 && docker run --rm -e PORT=8080 -p 8080:8080 -v exposure-stage-2-data:/data exposure-stage-2
```

State lives in the journal under `/data` (a volume), so it survives a container restart or
a hard kill.

## Host (no container runtime)

From the repository root, with Python 3.12+:

```sh
PORT=8201 EXPOSURE_DATA_DIR=../band-work/builder-data/s2 python stage-2/app.py
```

PowerShell:

```powershell
$env:PORT="8201"; $env:EXPOSURE_DATA_DIR="C:\a158b\band-work\builder-data\s2"; python stage-2\app.py
```

`GET /health` answers `200` once it listens; the operations dashboard is at `GET /dashboard`. Use a different `PORT` and data folder per seat.

## Environment

| Variable | Default | Meaning |
|---|---|---|
| `PORT` | `8080` | Port to bind on all interfaces |
| `EXPOSURE_DATA_DIR` | `stage-2/data` (`/data` in the image) | Folder of the journal; never committed |
| `EXPOSURE_POLICY` | improved planner | `start` plays the starting policy (§14 as stage 2 amends it). **For baseline measurement only.** |

## Durability

Every state-changing request (and every remembered idempotent response, refusals included) is
appended to `journal.jsonl` and fsynced before its response is sent. On start the service
replays the journal; a torn last line (a write that never got a response) is dropped. Reset and
import replace the journal atomically (write temporary file, fsync, rename).

## State transfer

`GET /_test/export` returns this service's own signed document. `POST /_test/import` restores
that, and also a document exported by the stage-1 service (`stage-1/`): its packages are read
as `plain`, and its completed responses repeat exactly.

## Tests

```sh
cd stage-2 && python -m unittest discover -s tests
```

`tools/compare.py <kickoff>/challenges/exposure/test <seeds...>` plays `world_2` quarters (`STAGE=1` for `world_1`)
in-process against both policies and prints each loss and the implied score (needs `httpx`,
e.g. the harness venv). It is a development tool; the image does not include it.
