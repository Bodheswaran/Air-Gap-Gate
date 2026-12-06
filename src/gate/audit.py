"""
Stage 4 Audit Receipt Generator, Admin Vault Archiver, and Quarantine Desktop Alerts.
"""

from __future__ import annotations

import json
import logging
import os
import shutil
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from .config import restrict_permissions
from .triage import TriageResult

logger = logging.getLogger("gate.audit")


def compute_risk_score(
    status: str,
    triage: TriageResult,
    stripped_elements: List[str],
    mitre_ids: List[str],
) -> str:
    if status == "QUARANTINED":
        return "High"
    if mitre_ids or any("vba" in s.lower() or "javascript" in s.lower() or "launch" in s.lower() for s in stripped_elements):
        return "High" if len(mitre_ids) >= 2 else "Medium"
    if stripped_elements or triage.risk_score == "Medium":
        return "Medium"
    return "Low"


def dir_size_bytes(directory: Path) -> int:
    """Calculate total size in bytes of files inside `directory`."""
    if not directory.exists():
        return 0
    total = 0
    for item in directory.rglob("*"):
        if item.is_file():
            try:
                total += item.stat().st_size
            except OSError:
                pass
    return total


def build_audit_report(
    filename: str,
    status: str,
    triage: TriageResult,
    new_sha256: Optional[str],
    sanitized_size: Optional[int],
    stripped_elements: List[str],
    extra_mitre_ids: List[str],
    extra_reasons: List[str],
    vault_backup_path: Optional[Path],
    ingress_channel: str = "default",
    motw_detected: bool = False,
) -> Dict[str, Any]:
    merged_mitre = sorted(set(triage.mitre_ids) | set(extra_mitre_ids))
    merged_reasons = list(dict.fromkeys(triage.reasons + extra_reasons))
    risk_score = compute_risk_score(status, triage, stripped_elements, merged_mitre)

    return {
        "filename": filename,
        "status": status,
        "ingress_channel": ingress_channel,
        "motw_detected": motw_detected,
        "tier": triage.tier,
        "original_sha256": triage.original_sha256,
        "new_sha256": new_sha256,
        "detected_magic_type": triage.detected_magic,
        "extension": triage.extension,
        "file_size_original": triage.file_size,
        "file_size_sanitized": sanitized_size,
        "entropy": triage.entropy,
        "yara_matches": triage.yara_matches,
        "stripped_elements": stripped_elements,
        "mitre_attack_ids": merged_mitre,
        "risk_score": risk_score,
        "reasons": merged_reasons,
        "vault_backup_path": str(vault_backup_path) if vault_backup_path else None,
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }


def write_audit_report(report: Dict[str, Any], report_path: Path) -> None:
    report_path.write_text(json.dumps(report, indent=2), encoding="utf-8")


def archive_to_vault(
    staged_file: Path,
    vault_dir: Path,
    original_sha256: str,
) -> Optional[Path]:
    """Copy untouched original into locked admin_vault/ before CDR runs."""
    vault_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    vault_name = f"{stamp}_{original_sha256[:12]}_{staged_file.name}"
    dest = vault_dir / vault_name
    shutil.copy2(staged_file, dest)
    restrict_permissions(dest, is_dir=False)
    return dest


def send_quarantine_notification(filename: str, reason: str, risk_score: str) -> None:
    """
    Trigger a lightweight, non-blocking OS desktop notification on quarantine.
    Disabled cleanly when GATE_DISABLE_NOTIFICATIONS=1 (e.g., headless CI/pytest).
    """
    logger.warning("QUARANTINE ALERT [%s] %s: %s", risk_score, filename, reason)
    if os.environ.get("GATE_DISABLE_NOTIFICATIONS") == "1":
        return

    title = f"Air-Gap Gate: File Quarantined ({risk_score})"
    body = f"{filename}: {reason[:140]}"

    try:
        if os.name == "nt":
            safe_title = title.replace("'", "''")
            safe_body = body.replace("'", "''")
            ps_script = (
                "Add-Type -AssemblyName System.Windows.Forms; "
                "$n = New-Object System.Windows.Forms.NotifyIcon; "
                "$n.Icon = [System.Drawing.SystemIcons]::Warning; "
                f"$n.BalloonTipTitle = '{safe_title}'; "
                f"$n.BalloonTipText = '{safe_body}'; "
                "$n.Visible = $true; "
                "$n.ShowBalloonTip(4000); "
                "Start-Sleep -Milliseconds 500; "
                "$n.Dispose()"
            )
            subprocess.Popen(
                ["powershell", "-NoProfile", "-WindowStyle", "Hidden", "-Command", ps_script],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
        else:
            notify_bin = shutil.which("notify-send")
            if notify_bin:
                subprocess.Popen(
                    [notify_bin, "-u", "critical", title, body],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
    except Exception as exc:
        logger.debug("Desktop notification skipped: %s", exc)
