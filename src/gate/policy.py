"""Fail-Closed Signed Admin Policy loader, validator, and enterprise channel/scaling helpers."""

from __future__ import annotations

import json
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List

from .config import GatePaths
from .crypto import verify_file_signature


class PolicyError(Exception):
    """Raised when policy.json fails signature verification or schema validation."""


REQUIRED_SECTIONS = ("tiers", "limits", "cdr", "ingestion", "yara")


@dataclass(frozen=True)
class ScalingConfig:
    max_workers: int
    max_queue_size: int
    max_quarantine_mb: int
    max_ingress_mb: int


@dataclass(frozen=True)
class IngressChannel:
    name: str
    in_dir: Path
    out_dir: Path
    strict_flatten: bool
    max_file_size_mb: int
    enabled: bool
    is_workstation: bool = False


@dataclass(frozen=True)
class WorkstationConfig:
    enabled: bool
    auto_detect_downloads: bool
    require_motw: bool
    only_supported_types: bool
    verified_output_in_downloads: bool


def _normalize_ext_list(items: Any, name: str) -> list[str]:
    if not isinstance(items, list):
        raise PolicyError(f"Policy field '{name}' must be a list.")
    normalized = []
    for item in items:
        if not isinstance(item, str) or not item.strip():
            raise PolicyError(f"Invalid extension entry in '{name}': {item!r}")
        ext = item.strip().lower()
        if not ext.startswith("."):
            ext = f".{ext}"
        normalized.append(ext)
    return normalized


def _validate_positive_int(val: Any, field_name: str) -> int:
    if isinstance(val, bool) or not isinstance(val, int) or val <= 0:
        raise PolicyError(f"Fail-Closed: '{field_name}' must be a positive integer, got {val!r}")
    return val


def default_scaling_dict() -> Dict[str, int]:
    return {
        "max_workers": max(1, (os.cpu_count() or 2) - 1),
        "max_queue_size": 100,
        "max_quarantine_mb": 500,
        "max_ingress_mb": 1000,
    }


def default_channels_list() -> List[Dict[str, Any]]:
    return [
        {
            "name": "default",
            "in_dir": "untrusted_in",
            "out_dir": "trusted_out",
            "strict_flatten": False,
            "max_file_size_mb": 50,
            "enabled": True,
        }
    ]


def default_workstation_dict() -> Dict[str, bool]:
    return {
        "enabled": False,
        "auto_detect_downloads": True,
        "require_motw": True,
        "only_supported_types": True,
        "verified_output_in_downloads": True,
    }


def _validate_scaling(policy: Dict[str, Any]) -> None:
    if "scaling" not in policy:
        policy["scaling"] = default_scaling_dict()
        return
    sc = policy["scaling"]
    if not isinstance(sc, dict):
        raise PolicyError("Fail-Closed: Policy section 'scaling' must be an object.")
    defaults = default_scaling_dict()
    for key in ("max_workers", "max_queue_size", "max_quarantine_mb", "max_ingress_mb"):
        val = sc.get(key, defaults[key])
        sc[key] = _validate_positive_int(val, f"scaling.{key}")


def _validate_ingress_channels(policy: Dict[str, Any]) -> None:
    if "ingress_channels" not in policy:
        policy["ingress_channels"] = default_channels_list()
        return
    channels = policy["ingress_channels"]
    if not isinstance(channels, list) or not channels:
        raise PolicyError("Fail-Closed: 'ingress_channels' must be a non-empty list.")
    seen_names: set[str] = set()
    for idx, ch in enumerate(channels):
        if not isinstance(ch, dict):
            raise PolicyError(f"Fail-Closed: ingress_channels[{idx}] must be an object.")
        name = ch.get("name")
        in_dir = ch.get("in_dir")
        out_dir = ch.get("out_dir")
        if not isinstance(name, str) or not name.strip():
            raise PolicyError(f"Fail-Closed: ingress_channels[{idx}].name must be a non-empty string.")
        if name in seen_names:
            raise PolicyError(f"Fail-Closed: Duplicate ingress channel name {name!r}.")
        seen_names.add(name)
        if not isinstance(in_dir, str) or not in_dir.strip():
            raise PolicyError(f"Fail-Closed: ingress_channels[{idx}].in_dir invalid.")
        if not isinstance(out_dir, str) or not out_dir.strip():
            raise PolicyError(f"Fail-Closed: ingress_channels[{idx}].out_dir invalid.")
        if not isinstance(ch.get("strict_flatten", False), bool):
            raise PolicyError(f"Fail-Closed: ingress_channels[{idx}].strict_flatten must be boolean.")
        if not isinstance(ch.get("enabled", True), bool):
            raise PolicyError(f"Fail-Closed: ingress_channels[{idx}].enabled must be boolean.")
        ch["max_file_size_mb"] = _validate_positive_int(
            ch.get("max_file_size_mb", 50),
            f"ingress_channels[{idx}].max_file_size_mb",
        )
        ch["strict_flatten"] = bool(ch.get("strict_flatten", False))
        ch["enabled"] = bool(ch.get("enabled", True))


def _validate_workstation_mode(policy: Dict[str, Any]) -> None:
    if "workstation_mode" not in policy:
        policy["workstation_mode"] = default_workstation_dict()
        return
    wm = policy["workstation_mode"]
    if not isinstance(wm, dict):
        raise PolicyError("Fail-Closed: 'workstation_mode' must be an object.")
    defaults = default_workstation_dict()
    for key, default_val in defaults.items():
        val = wm.get(key, default_val)
        if not isinstance(val, bool):
            raise PolicyError(f"Fail-Closed: 'workstation_mode.{key}' must be boolean.")
        wm[key] = val


def get_scaling_config(policy: Dict[str, Any]) -> ScalingConfig:
    sc = policy.get("scaling", default_scaling_dict())
    return ScalingConfig(
        max_workers=int(sc["max_workers"]),
        max_queue_size=int(sc["max_queue_size"]),
        max_quarantine_mb=int(sc["max_quarantine_mb"]),
        max_ingress_mb=int(sc["max_ingress_mb"]),
    )


def get_workstation_config(policy: Dict[str, Any]) -> WorkstationConfig:
    wm = policy.get("workstation_mode", default_workstation_dict())
    return WorkstationConfig(
        enabled=bool(wm["enabled"]),
        auto_detect_downloads=bool(wm["auto_detect_downloads"]),
        require_motw=bool(wm["require_motw"]),
        only_supported_types=bool(wm["only_supported_types"]),
        verified_output_in_downloads=bool(wm["verified_output_in_downloads"]),
    )


def resolve_ingress_channels(policy: Dict[str, Any], paths: GatePaths) -> List[IngressChannel]:
    """Resolve all configured enterprise ingress channels relative to `paths.base_dir`."""
    raw_channels = policy.get("ingress_channels", default_channels_list())
    resolved: List[IngressChannel] = []
    for ch in raw_channels:
        in_p = Path(ch["in_dir"])
        out_p = Path(ch["out_dir"])
        if not in_p.is_absolute():
            in_p = (paths.base_dir / in_p).resolve()
        if not out_p.is_absolute():
            out_p = (paths.base_dir / out_p).resolve()
        resolved.append(
            IngressChannel(
                name=ch["name"],
                in_dir=in_p,
                out_dir=out_p,
                strict_flatten=bool(ch.get("strict_flatten", False)),
                max_file_size_mb=int(ch.get("max_file_size_mb", 50)),
                enabled=bool(ch.get("enabled", True)),
                is_workstation=False,
            )
        )
    return resolved


def load_and_verify_policy(
    policy_path: Path,
    sig_path: Path,
    admin_pub_path: Path,
) -> Dict[str, Any]:
    """
    Verify `policy.json` against `policy.json.sig` using the Admin Public Key.
    Refuses to start (raises PolicyError) on any missing file, bad signature, or invalid schema.
    """
    if not policy_path.exists():
        raise PolicyError(f"Fail-Closed: Policy file missing: {policy_path}")
    if not sig_path.exists():
        raise PolicyError(f"Fail-Closed: Policy signature missing: {sig_path}")
    if not admin_pub_path.exists():
        raise PolicyError(f"Fail-Closed: Admin public key missing: {admin_pub_path}")

    ok, detail = verify_file_signature(policy_path, sig_path, admin_pub_path)
    if not ok:
        raise PolicyError(f"Fail-Closed: Policy signature verification failed: {detail}")

    try:
        raw = policy_path.read_text(encoding="utf-8")
        policy = json.loads(raw)
    except Exception as exc:
        raise PolicyError(f"Fail-Closed: Invalid policy JSON: {exc}") from exc

    if not isinstance(policy, dict):
        raise PolicyError("Fail-Closed: Policy root must be a JSON object.")

    for section in REQUIRED_SECTIONS:
        if section not in policy or not isinstance(policy[section], dict):
            raise PolicyError(f"Fail-Closed: Missing or invalid policy section '{section}'.")

    tiers = policy["tiers"]
    tiers["tier1_cdr_and_sign"] = _normalize_ext_list(
        tiers.get("tier1_cdr_and_sign"), "tiers.tier1_cdr_and_sign"
    )
    tiers["tier2_inspect_and_sign"] = _normalize_ext_list(
        tiers.get("tier2_inspect_and_sign"), "tiers.tier2_inspect_and_sign"
    )
    tiers["tier3_auto_quarantine"] = _normalize_ext_list(
        tiers.get("tier3_auto_quarantine"), "tiers.tier3_auto_quarantine"
    )

    ing = policy["ingestion"]
    ing["ignore_extensions"] = _normalize_ext_list(
        ing.get("ignore_extensions", [".crdownload", ".part", ".tmp", ".download"]),
        "ingestion.ignore_extensions",
    )

    limits = policy["limits"]
    for key in (
        "tier1_max_bytes",
        "stream_threshold_bytes",
        "stream_chunk_bytes",
        "cdr_timeout_seconds",
        "max_image_pixels",
        "zip_max_compressed_bytes",
        "zip_max_uncompressed_bytes",
        "zip_max_nesting_depth",
    ):
        val = limits.get(key)
        if not isinstance(val, (int, float)) or val <= 0:
            raise PolicyError(f"Fail-Closed: Invalid positive numeric limit 'limits.{key}': {val!r}")

    _validate_scaling(policy)
    _validate_ingress_channels(policy)
    _validate_workstation_mode(policy)

    return policy
