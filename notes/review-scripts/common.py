"""Shared helpers for the reviewer's kill/concurrency checks (stdlib only)."""
import json
import os
import shlex
import subprocess
import time
import urllib.error
import urllib.request

FEED, SCAN, OPS, T1, T2 = "feed-tok", "scan-tok", "ops-tok", "t1-tok", "t2-tok"


def call(base, method, path, body=None, token=None, key=None, timeout=10):
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = "Bearer " + token
    if key is not None:
        headers["Idempotency-Key"] = key
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(base + path, data=data, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            txt = r.read()
            return r.status, (json.loads(txt) if txt else None)
    except urllib.error.HTTPError as e:
        txt = e.read()
        try:
            return e.code, (json.loads(txt) if txt else None)
        except ValueError:
            return e.code, {"_raw": txt.decode(errors="replace")}


def reset_body(n_deps=30):
    teams = [{"team_id": "t1", "token": T1}, {"team_id": "t2", "token": T2}]
    deps = [{"deployment_id": f"d{i:03d}", "team_id": "t1" if i % 2 else "t2",
             "criticality": 1 + i % 5, "windows": [i % 7, (i + 3) % 7]} for i in range(n_deps)]
    return {"teams": teams, "deployments": deps, "feed_token": FEED,
            "scanner_token": SCAN, "ops_token": OPS}


def start_service(cmd, cwd, port, log_path):
    """Start the service exactly as RUN.md says (cmd string), with PORT set. Returns Popen."""
    env = dict(os.environ, PORT=str(port))
    log = open(log_path, "ab")
    args = shlex.split(cmd, posix=False)
    p = subprocess.Popen(args, cwd=cwd, env=env, stdout=log, stderr=subprocess.STDOUT)
    return p


def wait_healthy(base, limit=60.0):
    t0 = time.time()
    while time.time() - t0 < limit:
        try:
            if call(base, "GET", "/health", timeout=2)[0] == 200:
                return time.time() - t0
        except Exception:
            pass
        time.sleep(0.2)
    raise RuntimeError("service not healthy within %ss" % limit)


def hard_kill(pid):
    """taskkill /F on the exact PID we started (plus its child tree)."""
    return subprocess.run(["taskkill", "/F", "/T", "/PID", str(pid)], capture_output=True, text=True)


def pin(pid, mask):
    """Pin a process to CPUs (Windows affinity bitmask), e.g. mask=12 -> CPUs 2,3."""
    return subprocess.run(["powershell", "-NoProfile", "-Command",
                           f"(Get-Process -Id {pid}).ProcessorAffinity = {mask}; (Get-Process -Id {pid}).ProcessorAffinity"],
                          capture_output=True, text=True).stdout.strip()
