# Exposure — stage 1: run

Python 3.12 standard library only; no packages are installed and nothing is fetched at run time.

## Docker (how judges run it)

```sh
docker build -t exposure-stage-1 stage-1 && docker run --rm -e PORT=8080 -p 8080:8080 -v exposure-stage-1-data:/data exposure-stage-1
```

State lives in the journal under `/data` (a volume), so it survives a container restart or
a hard kill.

## Host (no container runtime)

From the repository root, with Python 3.12+:

```sh
PORT=8101 EXPOSURE_DATA_DIR=../band-work/builder-data/s1 python stage-1/app.py
```

PowerShell:

```powershell
$env:PORT="8101"; $env:EXPOSURE_DATA_DIR="C:\a158b\band-work\builder-data\s1"; python stage-1\app.py
```

`GET /health` answers `200` once it listens. Use a different `PORT` and data folder per seat.

## Environment

| Variable | Default | Meaning |
|---|---|---|
| `PORT` | `8080` | Port to bind on all interfaces |
| `EXPOSURE_DATA_DIR` | `stage-1/data` (`/data` in the image) | Folder of the journal; never committed |
| `EXPOSURE_POLICY` | improved planner | `start` plays the §14 starting policy. **For baseline measurement only.** |

## Durability

Every state-changing request (and every remembered idempotent response, refusals included) is
appended to `journal.jsonl` and fsynced before its response is sent. On start the service
replays the journal; a torn last line (a write that never got a response) is dropped. Reset and
import replace the journal atomically (write temporary file, fsync, rename).

## Tests

```sh
cd stage-1 && python -m unittest discover -s tests
```

`tools/compare.py <kickoff>/challenges/exposure/test <seeds...>` plays `world_1` quarters
in-process against both policies and prints each loss and the implied score (needs `httpx`,
e.g. the harness venv). It is a development tool; the image does not include it.
