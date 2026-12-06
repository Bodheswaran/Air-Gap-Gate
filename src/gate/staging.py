"""
Stage 1 Untrusted Ingestion & Atomic Staging (Anti-TOCTOU):
- Ignores partial browser downloads (.crdownload, .part, .tmp, .download)
- Debounces until file size stabilizes and file locks are released without PermissionError crashes
- Atomically moves incoming files into private temp/<uuid>/ before any inspection
"""

from __future__ import annotations

import logging
import os
import shutil
import time
import uuid
from pathlib import Path
from typing import Iterable, Set, Tuple

logger = logging.getLogger("gate.staging")


def is_ignored_partial(path: Path, ignore_extensions: Iterable[str]) -> bool:
    name_lower = path.name.lower()
    if name_lower.startswith(".") or path.is_dir():
        return True
    ext_set: Set[str] = {e.lower() for e in ignore_extensions} | {".crdownload", ".part", ".tmp", ".download"}
    return path.suffix.lower() in ext_set


def wait_for_lock_release(
    path: Path,
    debounce_seconds: float = 0.5,
    attempts: int = 5,
    interval_seconds: float = 0.5,
) -> bool:
    """
    Wait until file size stabilizes and exclusive read access succeeds.
    Logs a clean warning if still locked after retries instead of crashing with PermissionError.
    """
    last_size = -1
    for attempt in range(max(1, attempts)):
        if not path.exists():
            return False
        try:
            current_size = path.stat().st_size
            with open(path, "rb") as handle:
                handle.read(1)
            # On Windows, also verify no exclusive write lock is held by browser/AV by opening r+b briefly if writable
            if os.name == "nt":
                try:
                    with open(path, "r+b"):
                        pass
                except PermissionError:
                    raise
                except OSError:
                    pass
            if current_size == last_size and current_size >= 0:
                return True
            last_size = current_size
        except OSError as exc:
            if attempt == max(1, attempts) - 1:
                logger.warning("File lock still held on %s after %d attempts (%s); skipping.", path.name, attempts, exc)
                return False
        time.sleep(max(interval_seconds, debounce_seconds if last_size == -1 else interval_seconds))

    if path.exists():
        try:
            with open(path, "rb"):
                return True
        except OSError as exc:
            logger.warning("File lock check failed for %s: %s", path.name, exc)
            return False
    return False


def atomic_stage_file(src_path: Path, temp_root: Path) -> Tuple[Path, Path]:
    """
    Atomically move `src_path` into a private `temp/<uuid>/<filename>` directory
    before any triage, hashing, or parsing occurs.
    """
    if not src_path.exists():
        raise FileNotFoundError(f"Source file disappeared before staging: {src_path}")

    stage_dir = temp_root / str(uuid.uuid4())
    stage_dir.mkdir(parents=True, exist_ok=True)
    if os.name != "nt":
        os.chmod(stage_dir, 0o700)

    staged_path = stage_dir / src_path.name
    try:
        os.replace(src_path, staged_path)
    except OSError:
        shutil.move(str(src_path), str(staged_path))

    return stage_dir, staged_path
