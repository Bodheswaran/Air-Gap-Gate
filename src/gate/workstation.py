"""
Optional Workstation Mode (Auto-Detect Downloads + Windows NTFS Mark of the Web):
- Resolves user's Downloads folder (Path.home() / "Downloads").
- On Windows (sys.platform == "win32"), inspects NTFS Alternate Data Stream `:Zone.Identifier`
  so local user-created files without MOTW are left untouched.
- On Linux/macOS, logs a notice once and falls back to extension-filtered watching.
"""

from __future__ import annotations

import logging
import sys
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

from .config import GatePaths
from .policy import IngressChannel, WorkstationConfig, get_workstation_config
from .staging import is_ignored_partial

logger = logging.getLogger("gate.workstation")
_NON_WIN_NOTICED = False

WORKSTATION_WARNING = (
    "Workstation Mode (Convenience Only): Monitors browser downloads via Mark of the Web. "
    "Not a substitute for an air-gapped drop-box or enterprise GPO lockdown."
)


def get_downloads_dir() -> Path:
    """Auto-resolve current user's Downloads directory."""
    return (Path.home() / "Downloads").resolve()


def has_motw_zone_identifier(file_path: Path) -> bool:
    """
    Check for Windows NTFS Mark of the Web (:Zone.Identifier Alternate Data Stream).
    Returns True if present and readable, False otherwise.
    """
    global _NON_WIN_NOTICED
    if sys.platform != "win32":
        if not _NON_WIN_NOTICED:
            logger.info(
                "NTFS Zone.Identifier MOTW check is unavailable on %s; "
                "falling back to extension-filtered watching.",
                sys.platform,
            )
            _NON_WIN_NOTICED = True
        return False

    ads_path = f"{file_path}:Zone.Identifier"
    try:
        with open(ads_path, "rb") as handle:
            data = handle.read(256)
        return len(data) > 0
    except OSError:
        return False


def should_ingest_workstation_file(
    file_path: Path,
    verified_dir: Path,
    policy: Dict[str, Any],
    wm_cfg: WorkstationConfig,
) -> Tuple[bool, bool, str]:
    """
    Determine if a file in Downloads should be ingested by Workstation Mode.
    Returns (should_ingest, motw_detected, skip_reason).
    """
    try:
        resolved = file_path.resolve()
        verified_resolved = verified_dir.resolve()
        if resolved == verified_resolved or resolved.is_relative_to(verified_resolved):
            return False, False, "Inside Verified output folder"
    except OSError:
        pass

    ignore_exts = set(policy["ingestion"].get("ignore_extensions", [])) | {
        ".crdownload",
        ".part",
        ".tmp",
        ".download",
    }
    if is_ignored_partial(file_path, ignore_exts):
        return False, False, "Ignored partial or hidden file"

    if wm_cfg.only_supported_types:
        supported = set(policy["tiers"]["tier1_cdr_and_sign"]) | set(
            policy["tiers"]["tier2_inspect_and_sign"]
        )
        if file_path.suffix.lower() not in supported:
            return False, False, f"Ignored unsupported type ({file_path.suffix or 'none'}) in Workstation Mode"

    motw_detected = has_motw_zone_identifier(file_path)
    if sys.platform == "win32" and wm_cfg.require_motw and not motw_detected:
        return False, False, "Missing Zone.Identifier Mark of the Web"

    return True, motw_detected, ""


def build_workstation_channel(paths: GatePaths, policy: Dict[str, Any]) -> Optional[IngressChannel]:
    """Build the virtual IngressChannel for Workstation Mode when enabled in signed policy."""
    wm = get_workstation_config(policy)
    if not wm.enabled:
        return None

    in_dir = get_downloads_dir() if wm.auto_detect_downloads else (paths.untrusted_in / "downloads").resolve()
    out_dir = (
        (in_dir / "Verified").resolve()
        if wm.verified_output_in_downloads
        else (paths.trusted_out / "workstation_downloads").resolve()
    )
    max_mb = max(1, int(policy["limits"]["tier1_max_bytes"]) // (1024 * 1024))
    return IngressChannel(
        name="workstation_downloads",
        in_dir=in_dir,
        out_dir=out_dir,
        strict_flatten=bool(policy["cdr"].get("pdf_strict_flatten", False)),
        max_file_size_mb=max_mb,
        enabled=True,
        is_workstation=True,
    )
