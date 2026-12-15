"""Append-only journal on disk: one JSON record per line, fsynced before a response is sent.

The first record of a journal is the reset (`{"k": "reset", ...}`); every later record is a
completed idempotent request with the effect it had, if any. A torn last line (a crash in the
middle of a write, so its response was never sent) is dropped on load.
"""
from __future__ import annotations

import json
import os
import threading

FILE = "journal.jsonl"


def dumps(record: dict) -> bytes:
    return json.dumps(record, separators=(",", ":"), ensure_ascii=False).encode("utf-8") + b"\n"


class Journal:
    def __init__(self, folder: str, sync: bool = True):
        self.folder, self.sync = folder, sync
        os.makedirs(folder, exist_ok=True)
        self.path = os.path.join(folder, FILE)
        self.handle = None
        # Group commit: records are written in order under the service lock; a request waits
        # outside that lock until an fsync covers its record. One fsync serves every record
        # written before it started.
        self.cv = threading.Condition()
        self.written = 0       # records handed to the OS
        self.durable = 0       # records covered by a completed fsync
        self.syncing = False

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

    def append(self, record: dict) -> int:
        """Write `record` (not yet durable); returns its sequence number for `wait`. Callers
        hold the service lock, so records reach the file in order."""
        handle = self._open()
        handle.write(dumps(record))
        handle.flush()
        with self.cv:
            self.written += 1
            if not self.sync:
                self.durable = self.written
            return self.written

    def mark(self) -> int:
        """The sequence number a read must wait for: everything written so far."""
        with self.cv:
            return self.written

    def wait(self, seq: int) -> None:
        """Return once an fsync covers every record up to `seq`."""
        with self.cv:
            while self.durable < seq:
                if self.syncing:
                    self.cv.wait()
                    continue
                self.syncing = True
                target, handle = self.written, self.handle
                self.cv.release()
                try:
                    if handle is not None:
                        os.fsync(handle.fileno())
                finally:
                    self.cv.acquire()
                    self.syncing = False
                    self.durable = max(self.durable, target)
                    self.cv.notify_all()

    def rewrite(self, records: list[dict]) -> None:
        """Replace the whole journal atomically with `records`. Pending records of the old
        journal are flushed first so no fsync runs on a closed handle."""
        self.wait(self.mark())
        with self.cv:
            while self.syncing:
                self.cv.wait()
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
        with self.cv:
            self.durable = self.written

    def close(self) -> None:
        if self.handle is not None:
            self.handle.close()
            self.handle = None
