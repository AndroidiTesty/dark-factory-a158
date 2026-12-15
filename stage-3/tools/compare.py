"""Dev tool, not part of the service: play world_<STAGE> quarters (STAGE=3 by default; PROFILE picks a world_3 profile) in-process against both policies and
print each quarter's loss and the score it implies.

  python tools/compare.py <kickoff>/challenges/exposure/test 1 2 3

The simulator (`world_N.py`) is the kickoff's; it needs `httpx` importable (the harness venv).
"""
from __future__ import annotations

import json
import os
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)

from service import Service  # noqa: E402


class InProcess:
    """The `world_1.Http` interface over a `Service` in this process (no fsync)."""

    def __init__(self, policy: str):
        self.folder = tempfile.mkdtemp(prefix="exposure-cmp-")
        self.service = Service(self.folder, policy, sync=False)
        self.calls, self.slowest = 0, 0.0

    def _call(self, method, path, token, body=None, key=None, params=None):
        target = path
        if params:
            from urllib.parse import urlencode  # pylint: disable=import-outside-toplevel
            target += "?" + urlencode(params)
        headers = {"authorization": f"Bearer {token}"} if token else {}
        if key is not None:
            headers["idempotency-key"] = key
        raw = b"" if body is None else json.dumps(body).encode()
        started = time.monotonic()
        status, answer = self.service.handle(method, target, headers, raw)
        self.slowest = max(self.slowest, time.monotonic() - started)
        self.calls += 1
        return status, json.loads(json.dumps(answer)) if answer is not None else None

    def reset(self, body):
        status, answer = self._call("POST", "/_test/reset", None, body)
        assert status == 204, answer

    def get(self, path, token, **params):
        status, answer = self._call("GET", path, token, params=params)
        if status != 200:
            raise RuntimeError(f"GET {path} {status} {answer}")
        return answer

    def post(self, path, token, body, key):
        return self._call("POST", path, token, body, key)

    def close(self):
        pass


def main() -> None:
    sys.path.insert(0, sys.argv[1])
    import importlib  # pylint: disable=import-outside-toplevel
    stage = int(os.environ.get("STAGE", "3"))
    world = importlib.import_module(f"world_{stage}")
    seeds = [int(s) for s in sys.argv[2:]] or [1, 2, 3]
    big = os.environ.get("BIG") == "1"
    scores = []
    for seed in seeds:
        profile = os.environ.get("PROFILE")
        extra = {"profile": profile} if profile else {}
        sizes = (world.largest(profile) if profile else world.largest()) if big else {}
        quarter = world.make_quarter(seed, **sizes, **extra)
        losses = {}
        for policy in ("start", "improved"):
            quarter_copy = json.loads(json.dumps(quarter))
            service = InProcess(policy)
            started = time.monotonic()
            played = world.World(quarter_copy, service, stage)
            played.play()
            world.audit(played)
            losses[policy] = played.result.loss
            print(f"seed {seed} {policy:8} loss {played.result.loss:>12} "
                  f"slowest {service.slowest:.3f}s in {time.monotonic() - started:.1f}s",
                  flush=True)
        score = round(100 * max(0.0, (losses["start"] - losses["improved"]) / losses["start"]), 1)
        scores.append(score)
        print(f"seed {seed} score {score}", flush=True)
    print(f"mean score {sum(scores) / len(scores):.1f}")


if __name__ == "__main__":
    main()
