# Exposure — stage 4: run

Python 3.12 standard library only; no packages are installed and nothing is fetched at run time.

## Docker (how judges run it)

```sh
docker build -t exposure-stage-4 stage-4 && docker run --rm -e PORT=8080 -p 8080:8080 -v exposure-stage-4-data:/data exposure-stage-4
```

State lives in the journal under `/data` (a volume), so it survives a container restart or
a hard kill.

## Host (no container runtime)

From the repository root, with Python 3.12+:

```sh
PORT=8401 EXPOSURE_DATA_DIR=../band-work/builder-data/s4 python stage-4/app.py
```

PowerShell:

```powershell
$env:PORT="8401"; $env:EXPOSURE_DATA_DIR="C:\a158b\band-work\builder-data\s4"; python stage-4\app.py
```

`GET /health` answers `200` once it listens; the operations dashboard is at `GET /dashboard`. Use a different `PORT` and data folder per seat.

## Environment

| Variable | Default | Meaning |
|---|---|---|
| `PORT` | `8080` | Port to bind on all interfaces |
| `EXPOSURE_DATA_DIR` | `stage-4/data` (`/data` in the image) | Folder of the journal; never committed |
| `EXPOSURE_POLICY` | improved planner | `start` plays the starting policy (§14 as stages 2, 3 and 4 amend it). **For baseline measurement only.** |

## Durability

Every state-changing request (and every remembered idempotent response, refusals included) is
appended to `journal.jsonl` and fsynced before its response is sent. On start the service
replays the journal; a torn last line (a write that never got a response) is dropped. Reset and
import replace the journal atomically (write temporary file, fsync, rename).

## State transfer

`GET /_test/export` returns this service's own signed document. `POST /_test/import` restores
that, and also a document exported by the stage-3, stage-2 or stage-1 service, and its
completed responses repeat exactly. After a stage-3 import, scans and `known` start at the
highest day the document records; after a stage-1 or stage-2 import, `as_of` does too.

## Exposures over time

Every applied request gets a sequence number; a moment is `(day, sequence)`. Each deployment's
exposures are a timeline worked out moment by moment from its scans and from the publication,
amendments and withdrawal of the advisories of packages it ran. A request at the newest moment
extends the timeline; a late scan rebuilds that deployment's timeline. `as_of` reads the
timelines as known now; `known` reads frozen copies taken just before the first request of a
later day. All of it is derived from the journal on replay, so it survives a restart and an
export/import.

## Tests

```sh
cd stage-4 && python -m unittest discover -s tests
```

`tools/compare.py <kickoff>/challenges/exposure/test <seeds...>` plays `world_4` quarters (`STAGE=1`..`3` for earlier worlds, `PROFILE=` a profile)
in-process against both policies and prints each loss and the implied score (needs `httpx`,
e.g. the harness venv). It is a development tool; the image does not include it.
