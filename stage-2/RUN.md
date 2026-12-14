# Exposure — stage 2: run

Python 3.12 standard library only; no third-party packages, no network at run time.

## Container (what the judges run)

```sh
docker build -t exposure-s2 stage-2 && docker run --rm -e PORT=8080 -p 8080:8080 -v exposure-s2-data:/data exposure-s2
```

State lives in SQLite under `/data` (`DATA_DIR`), committed before each response is sent,
so it survives a container restart or kill.

## Without a container (local checks)

From the repository root (PowerShell):

```powershell
$env:PORT=8201; $env:DATA_DIR="$PWD\stage-2\data"; python stage-2\app.py
```

POSIX shell: `PORT=8201 DATA_DIR=stage-2/data python stage-2/app.py`

Environment:

| Variable | Default | Meaning |
|---|---|---|
| `PORT` | 8080 | listen port (all interfaces) |
| `DATA_DIR` | `./data` (`/data` in the image) | SQLite log directory |
| `PLANNER` | `default` | `baseline` = the spec §14 starting policy verbatim |

## Tests

```sh
python -m unittest discover -s stage-2/tests
```

## Stage 2 notes

- `GET /dashboard` is the ops dashboard (no token to load the page; it asks for the ops token).
- `PLANNER=baseline` plans by the stage-2 starting policy; the default planner buys slots for
  whole groups (one non-plain package at one version across many deployments).
- `POST /_test/import` accepts this service's exports and the stage-1 service's exports
  (every package `plain`).
- `DEBUG_TIMING=1` logs requests slower than 0.1 s with lock wait / work / disk wait.
