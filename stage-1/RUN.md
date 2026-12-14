# Exposure — stage 1: run

Python 3.12 standard library only; no third-party packages, no network at run time.

## Container (what the judges run)

```sh
docker build -t exposure-s1 stage-1 && docker run --rm -e PORT=8080 -p 8080:8080 -v exposure-s1-data:/data exposure-s1
```

State lives in SQLite under `/data` (`DATA_DIR`), committed before each response is sent,
so it survives a container restart or kill.

## Without a container (local checks)

From the repository root (PowerShell):

```powershell
$env:PORT=8101; $env:DATA_DIR="$PWD\stage-1\data"; python stage-1\app.py
```

POSIX shell: `PORT=8101 DATA_DIR=stage-1/data python stage-1/app.py`

Environment:

| Variable | Default | Meaning |
|---|---|---|
| `PORT` | 8080 | listen port (all interfaces) |
| `DATA_DIR` | `./data` (`/data` in the image) | SQLite log directory |
| `PLANNER` | `default` | `baseline` = the spec §14 starting policy verbatim |

## Tests

```sh
python -m unittest discover -s stage-1/tests
```
