"""A log of everything Cerberus did, chained with a local key so later edits show up."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets as rnd
import threading
from datetime import UTC, datetime
from pathlib import Path


def home() -> Path:
    return Path(os.environ.get("CERBERUS_HOME") or Path.home() / ".cerberus")


def local_key() -> bytes:
    path = home() / "key"
    try:
        return path.read_bytes()
    except FileNotFoundError:
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        key = rnd.token_bytes(32)
        try:
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:
            return path.read_bytes()
        with os.fdopen(fd, "wb") as f:
            f.write(key)
        return key


def _mac(key: bytes, prev: str, entry: dict) -> str:
    return hmac.new(key, (prev + json.dumps(entry, sort_keys=True)).encode(), hashlib.sha256).hexdigest()


class Audit:
    def __init__(self) -> None:
        folder = home() / "audit"
        folder.mkdir(mode=0o700, parents=True, exist_ok=True)
        stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%S")
        self.path = folder / f"{stamp}-{rnd.token_hex(3)}.jsonl"
        self.key, self.prev, self.lock = local_key(), "", threading.Lock()

    def log(self, event: str, **data: object) -> None:
        with self.lock:
            entry = {"time": datetime.now(UTC).isoformat(), "event": event, **data}
            self.prev = _mac(self.key, self.prev, entry)
            fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
            with os.fdopen(fd, "a") as f:
                f.write(json.dumps({"entry": entry, "mac": self.prev}) + "\n")


def verify(path: Path) -> tuple[bool, str]:
    key, prev, last = local_key(), "", None
    for n, line in enumerate(path.read_text().splitlines(), 1):
        try:
            row = json.loads(line)
            good = hmac.compare_digest(row["mac"], _mac(key, prev, row["entry"]))
        except (ValueError, KeyError, TypeError):
            good = False
        if not good:
            return False, f"Line {n} was changed, or the log came from another machine"
        prev, last = row["mac"], row["entry"]["event"]
    if last != "run.end":
        return False, "The end of the log is missing: the run was interrupted or lines were removed"
    return True, "The log is complete and unchanged"
