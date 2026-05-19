"""Best-effort credential and temporary-file wiping helpers."""

from __future__ import annotations

import gc
import os
from pathlib import Path


def wipe_bytearray(secret: bytearray) -> None:
    """Overwrite a mutable bytearray in place."""
    for idx in range(len(secret)):
        secret[idx] = 0


def wipe_string_reference(value: str) -> None:
    """Best-effort memory cleanup for immutable Python strings."""
    _ = value
    del _
    gc.collect()


def overwrite_and_delete(path: Path, passes: int = 3) -> None:
    """Overwrite a file with random bytes several times and delete it."""
    if not path.exists() or not path.is_file():
        return
    size = path.stat().st_size
    with path.open("r+b") as handle:
        for _ in range(passes):
            handle.seek(0)
            handle.write(os.urandom(size))
            handle.flush()
            os.fsync(handle.fileno())
    path.unlink(missing_ok=True)


def collect_garbage() -> None:
    """Trigger Python garbage collection."""
    gc.collect()

