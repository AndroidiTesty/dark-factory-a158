# Exposure — stage 3: run

Python 3.12 standard library only; no third-party packages, no network at run time.

## Container (what the judges run)

```sh
docker build -t exposure-s3 stage-3 && docker run --rm -e PORT=8080 -p 8080:8080 -v exposure-s3-data:/data exposure-s3
```

State lives in SQLite under `/data` (`DATA_DIR`), committed before each response is sent,
so it survives a container restart or kill.

## Without a container (local checks)

From the repository root (PowerShell):

```powershell
$env:PORT=8301; $env:DATA_DIR="$PWD\stage-3\data"; python stage-3\app.py
```

POSIX shell: `PORT=8301 DATA_DIR=stage-3/data python stage-3/app.py`

Environment:

| Variable | Default | Meaning |
|---|---|---|
| `PORT` | 8080 | listen port (all interfaces) |
| `DATA_DIR` | `./data` (`/data` in the image) | SQLite log directory |
| `PLANNER` | `default` | `baseline` = the spec §14 starting policy verbatim |

## Tests

```sh
python -m unittest discover -s stage-3/tests
```

## Stage 2 notes

- `GET /dashboard` is the ops dashboard (no token to load the page; it asks for the ops token).
- `PLANNER=baseline` plans by the stage-3 starting policy; the default planner buys slots for
  whole groups (one non-plain package at one version across many deployments).
- `POST /_test/import` accepts this service's exports and the stage-1 service's exports
  (every package `plain`).
- `DEBUG_TIMING=1` logs requests slower than 0.1 s with lock wait / work / disk wait.

## Stage 3 notes

- Releases carry `requires`; exposures carry `via`; `GET /exposures`, `/summary` and
  `/deployments/{id}` take `as_of` (the state at the end of an earlier day).
- `POST /_test/import` accepts this service's exports and the stage-2 and stage-1 services'
  exports; after an earlier stage's document, `as_of` must be at least its last day.
