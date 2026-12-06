"""Cross-platform path configuration and strict OS permission enforcement."""

from __future__ import annotations

import logging
import os
import subprocess
from dataclasses import dataclass
from pathlib import Path

logger = logging.getLogger("gate.config")


@dataclass(frozen=True)
class GatePaths:
    base_dir: Path
    untrusted_in: Path
    temp: Path
    trusted_out: Path
    quarantine: Path
    admin_vault: Path
    keys_dir: Path
    rules_dir: Path
    policy_path: Path
    policy_sig_path: Path
    admin_public_key: Path
    admin_private_key: Path
    gate_private_key: Path
    gate_public_key: Path

    @classmethod
    def from_base(cls, base_dir: Path | str) -> "GatePaths":
        root = Path(base_dir).resolve()
        keys = root / "keys"
        return cls(
            base_dir=root,
            untrusted_in=root / "untrusted_in",
            temp=root / "temp",
            trusted_out=root / "trusted_out",
            quarantine=root / "quarantine",
            admin_vault=root / "admin_vault",
            keys_dir=keys,
            rules_dir=root / "rules",
            policy_path=root / "policy.json",
            policy_sig_path=root / "policy.json.sig",
            admin_public_key=keys / "admin_public.pem",
            admin_private_key=keys / "admin_private.pem",
            gate_private_key=keys / "gate_private.pem",
            gate_public_key=keys / "gate_public.pem",
        )


def ensure_directories(paths: GatePaths) -> None:
    """Create pipeline directories and enforce restrictive permissions on sensitive dirs."""
    for directory in (
        paths.untrusted_in,
        paths.temp,
        paths.trusted_out,
        paths.quarantine,
        paths.admin_vault,
        paths.keys_dir,
        paths.rules_dir,
    ):
        directory.mkdir(parents=True, exist_ok=True)

    for sensitive_dir in (paths.temp, paths.admin_vault, paths.keys_dir):
        restrict_permissions(sensitive_dir, is_dir=True)


def restrict_permissions(target: Path, is_dir: bool = False) -> None:
    """
    Enforce strict owner-only permissions cross-platform:
    - POSIX (Linux/macOS): chmod 600 (files) or 700 (directories).
    - Windows: icacls removing inherited ACLs and granting access only to the current user.
    """
    target = Path(target).resolve()
    if not target.exists():
        return

    if os.name != "nt":
        mode = 0o700 if is_dir else 0o600
        try:
            os.chmod(target, mode)
        except OSError as exc:
            logger.warning("Failed to chmod %s to %o: %s", target, mode, exc)
        return

    # Windows ACL hardening via icacls
    username = os.environ.get("USERNAME") or os.environ.get("USER")
    if not username:
        return
    domain = os.environ.get("USERDOMAIN")
    principal = f"{domain}\\{username}" if domain else username
    perm = "(OI)(CI)F" if is_dir else "F"
    try:
        subprocess.run(
            [
                "icacls",
                str(target),
                "/inheritance:r",
                "/grant:r",
                f"{principal}:{perm}",
            ],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
    except Exception as exc:
        logger.warning("Failed to tighten Windows ACL on %s: %s", target, exc)
