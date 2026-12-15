"""Append-only journal on disk: one JSON record per line, fsynced before a response is sent.

The first record of a journal is the reset (`{"k": "reset", ...}`); every later record is a
completed idempotent request with the effect it had, if any. A torn last line (a crash in the
middle of a write, so its response was never sent) is dropped on load.
"""
from __future__ import annotations

import json
import os

FILE = "journal.jsonl"


def dumps(record: dict) -> bytes:
    return json.dumps(record, separators=(",", ":"), ensure_ascii=False).encode("utf-8") + b"\n"


class Journal:
    def __init__(self, folder: str, sync: bool = True):
        self.folder, self.sync = folder, sync
        os.makedirs(folder, exist_ok=True)
        self.path = os.path.join(folder, FILE)
        self.handle = None

    def load(self) -> list[dict]:
        """Every complete record on disk, oldest first."""
        records: list[dict] = []
        if not os.path.exists(self.path):
            return records
        with open(self.path, "rb") as source:
            data = source.read()
        lines = data.split(b"\n")
        good = 0
        for line in lines:
            if not line.strip():
                good += len(line) + 1
                continue
            try:
                records.append(json.loads(line))
            except ValueError:
                break      # a torn tail: never acknowledged
            good += len(line) + 1
        if good < len(data):
            with open(self.path, "r+b") as target:
                target.truncate(min(good, len(data)))
                target.flush()
                os.fsync(target.fileno())
        return records

    def _open(self):
        if self.handle is None:
            self.handle = open(self.path, "ab")  # pylint: disable=consider-using-with
        return self.handle

    def append(self, record: dict) -> None:
        handle = self._open()
        handle.write(dumps(record))
        handle.flush()
        if self.sync:
            os.fsync(handle.fileno())

    def rewrite(self, records: list[dict]) -> None:
        """Replace the whole journal atomically with `records`."""
        if self.handle is not None:
            self.handle.close()
            self.handle = None
        temp = self.path + ".tmp"
        with open(temp, "wb") as target:
            for record in records:
                target.write(dumps(record))
            target.flush()
            os.fsync(target.fileno())
        os.replace(temp, self.path)
        if hasattr(os, "O_DIRECTORY"):
            fd = os.open(self.folder, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)

    def close(self) -> None:
        if self.handle is not None:
            self.handle.close()
            self.handle = None
