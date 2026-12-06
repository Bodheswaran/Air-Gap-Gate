"""
Hardened Zip Inspector & Safe Extractor:
- Never calls blind extractall()
- Validates os.path.realpath() on every archive member to block Zip Slip path traversal
- Rejects symlinks (Unix S_IFLNK)
- Enforces compressed size (100 MB), uncompressed size (500 MB) via actual streaming byte counts,
  and max nesting depth (3) to defeat zip bombs
"""

from __future__ import annotations

import io
import os
import stat
import zipfile
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import List, Optional, Tuple


class UnsafeZipError(Exception):
    """Raised when a ZIP archive violates safety bounds (Zip Slip, symlink, bomb, corrupt)."""


DEFAULT_MAX_COMPRESSED = 100 * 1024 * 1024     # 100 MB
DEFAULT_MAX_UNCOMPRESSED = 500 * 1024 * 1024   # 500 MB
DEFAULT_MAX_DEPTH = 3
STREAM_CHUNK_SIZE = 65536


@dataclass
class ZipInspectionSummary:
    entry_count: int = 0
    total_compressed_bytes: int = 0
    total_uncompressed_bytes: int = 0
    max_depth_seen: int = 1
    entries: List[str] = field(default_factory=list)


def _is_symlink_info(info: zipfile.ZipInfo) -> bool:
    unix_mode = (info.external_attr >> 16) & 0o170000
    return unix_mode == stat.S_IFLNK


def _validate_member_path(entry_name: str, dest_root: Optional[Path] = None) -> Path:
    """
    Validate an archive entry name against path traversal (Zip Slip), null bytes,
    absolute paths, drive letters, and backslashes.
    """
    if "\x00" in entry_name:
        raise UnsafeZipError(f"Null byte in zip entry name: {entry_name!r}")

    normalized = entry_name.replace("\\", "/")
    if normalized.startswith("/") or (len(normalized) >= 2 and normalized[1] == ":"):
        raise UnsafeZipError(f"Absolute or drive-prefixed path blocked (Zip Slip): {entry_name!r}")

    parts = PurePosixPath(normalized).parts
    if ".." in parts:
        raise UnsafeZipError(f"Parent directory traversal '..' blocked (Zip Slip): {entry_name!r}")

    if dest_root is not None:
        dest_real = os.path.realpath(dest_root)
        candidate = os.path.realpath(os.path.join(dest_real, *parts))
        if candidate != dest_real and not candidate.startswith(dest_real + os.sep):
            raise UnsafeZipError(f"realpath escape blocked (Zip Slip): {entry_name!r}")
        return Path(candidate)

    return Path(*parts) if parts else Path(".")


def inspect_zip_safe(
    zip_source: Path | io.BytesIO,
    max_compressed: int = DEFAULT_MAX_COMPRESSED,
    max_uncompressed: int = DEFAULT_MAX_UNCOMPRESSED,
    max_depth: int = DEFAULT_MAX_DEPTH,
    _depth: int = 1,
    _summary: Optional[ZipInspectionSummary] = None,
) -> ZipInspectionSummary:
    """
    Recursively inspect a ZIP archive without blind extraction.
    Streams every entry's decompressed bytes to verify true uncompressed size (defeats header spoofing).
    """
    if _depth > max_depth:
        raise UnsafeZipError(f"ZIP nesting depth ({_depth}) exceeds max allowed ({max_depth}).")

    summary = _summary or ZipInspectionSummary(max_depth_seen=_depth)
    summary.max_depth_seen = max(summary.max_depth_seen, _depth)

    if isinstance(zip_source, Path):
        comp_size = zip_source.stat().st_size
        if comp_size > max_compressed:
            raise UnsafeZipError(
                f"ZIP compressed size ({comp_size} B) exceeds limit ({max_compressed} B)."
            )
        summary.total_compressed_bytes += comp_size
    else:
        comp_size = zip_source.getbuffer().nbytes
        summary.total_compressed_bytes += comp_size

    if summary.total_compressed_bytes > max_compressed:
        raise UnsafeZipError(
            f"Cumulative compressed size ({summary.total_compressed_bytes} B) exceeds limit ({max_compressed} B)."
        )

    # Virtual sandbox root for realpath containment validation
    virtual_root = Path(os.path.abspath("._zip_virtual_root"))

    try:
        zf_ctx = zipfile.ZipFile(zip_source, "r")
    except Exception as exc:
        raise UnsafeZipError(f"Invalid or corrupt ZIP archive: {exc}") from exc

    with zf_ctx as zf:
        for info in zf.infolist():
            if info.flag_bits & 0x1:
                raise UnsafeZipError(f"Encrypted ZIP entry rejected (Fail-Closed): {info.filename!r}")

            if _is_symlink_info(info):
                raise UnsafeZipError(f"Symlink entry blocked in ZIP: {info.filename!r}")

            _validate_member_path(info.filename, virtual_root)
            summary.entry_count += 1
            summary.entries.append(info.filename)

            if info.file_size > max_uncompressed:
                raise UnsafeZipError(
                    f"ZIP entry {info.filename!r} header uncompressed size ({info.file_size} B) "
                    f"exceeds limit ({max_uncompressed} B)."
                )

            if info.is_dir():
                continue

            is_nested_zip = info.filename.lower().endswith(".zip")
            nested_buf = io.BytesIO() if is_nested_zip else None

            try:
                with zf.open(info, "r") as member_stream:
                    while True:
                        chunk = member_stream.read(STREAM_CHUNK_SIZE)
                        if not chunk:
                            break
                        summary.total_uncompressed_bytes += len(chunk)
                        if summary.total_uncompressed_bytes > max_uncompressed:
                            raise UnsafeZipError(
                                f"ZIP uncompressed byte count exceeded limit ({max_uncompressed} B) — Zip Bomb blocked."
                            )
                        if nested_buf is not None:
                            if nested_buf.getbuffer().nbytes + len(chunk) > max_compressed:
                                raise UnsafeZipError(
                                    f"Nested ZIP {info.filename!r} exceeds compressed limit."
                                )
                            nested_buf.write(chunk)
            except UnsafeZipError:
                raise
            except Exception as exc:
                raise UnsafeZipError(f"Failed reading ZIP entry {info.filename!r}: {exc}") from exc

            if nested_buf is not None:
                nested_buf.seek(0)
                inspect_zip_safe(
                    nested_buf,
                    max_compressed=max_compressed,
                    max_uncompressed=max_uncompressed,
                    max_depth=max_depth,
                    _depth=_depth + 1,
                    _summary=summary,
                )

    return summary


def safe_extract_zip(
    zip_path: Path,
    dest_dir: Path,
    max_compressed: int = DEFAULT_MAX_COMPRESSED,
    max_uncompressed: int = DEFAULT_MAX_UNCOMPRESSED,
    max_depth: int = DEFAULT_MAX_DEPTH,
) -> List[Path]:
    """
    Safely extract a validated ZIP archive into `dest_dir` without calling extractall().
    Returns list of extracted file paths.
    """
    inspect_zip_safe(
        zip_path,
        max_compressed=max_compressed,
        max_uncompressed=max_uncompressed,
        max_depth=max_depth,
    )
    dest_dir.mkdir(parents=True, exist_ok=True)
    extracted: List[Path] = []

    with zipfile.ZipFile(zip_path, "r") as zf:
        for info in zf.infolist():
            if _is_symlink_info(info):
                raise UnsafeZipError(f"Symlink blocked: {info.filename!r}")
            target_path = _validate_member_path(info.filename, dest_dir)
            if info.is_dir():
                target_path.mkdir(parents=True, exist_ok=True)
                continue
            target_path.parent.mkdir(parents=True, exist_ok=True)
            with zf.open(info, "r") as src_stream, open(target_path, "wb") as dst_stream:
                while True:
                    chunk = src_stream.read(STREAM_CHUNK_SIZE)
                    if not chunk:
                        break
                    dst_stream.write(chunk)
            extracted.append(target_path)

    return extracted
