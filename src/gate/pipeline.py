"""
5-Stage Fail-Closed Sanitization & Signing Gate Pipeline (Enterprise Multi-Channel + Workstation):
1. Multi-path OS-native watchdog monitoring -> bounded queue.Queue -> ThreadPoolExecutor workers
2. Signed policy verification + static triage + disk/size quotas + optional NTFS MOTW check
3. Isolated 15s subprocess CDR & safe parsers (per-channel Strict Flatten support)
4. Ed25519 signing, JSON audit receipt (with ingress_channel & motw_detected), admin_vault, alerts
"""

from __future__ import annotations

import json
import logging
import os
import queue
import shutil
import subprocess
import sys
import threading
import uuid
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

from watchdog.events import FileSystemEvent, FileSystemEventHandler
from watchdog.observers import Observer

from .audit import (
    archive_to_vault,
    build_audit_report,
    dir_size_bytes,
    send_quarantine_notification,
    write_audit_report,
)
from .config import GatePaths, ensure_directories
from .crypto import load_private_key, sign_file_sha256
from .policy import (
    IngressChannel,
    get_scaling_config,
    get_workstation_config,
    load_and_verify_policy,
    resolve_ingress_channels,
)
from .staging import atomic_stage_file, is_ignored_partial, wait_for_lock_release
from .triage import TriageResult, YaraScanner, triage_file
from .workstation import build_workstation_channel, should_ingest_workstation_file

logger = logging.getLogger("gate.pipeline")


@dataclass
class ProcessOutcome:
    filename: str
    status: str  # "CLEAN_SIGNED" | "QUARANTINED" | "SKIPPED" | "PAUSED"
    ingress_channel: str = "default"
    motw_detected: bool = False
    output_path: Optional[Path] = None
    sig_path: Optional[Path] = None
    report_path: Optional[Path] = None
    quarantine_path: Optional[Path] = None
    reason: str = ""


class SanitizationGate:
    """Core 5-stage Fail-Closed pipeline coordinator with multi-channel & bounded worker pool."""

    def __init__(
        self,
        paths: GatePaths,
        gate_passphrase: Optional[bytes],
        strict_flatten_override: bool = False,
        on_outcome: Optional[Callable[[ProcessOutcome], None]] = None,
    ) -> None:
        self.paths = paths
        self.gate_passphrase = gate_passphrase
        self.strict_flatten_override = strict_flatten_override
        self.on_outcome = on_outcome

        ensure_directories(self.paths)

        # Stage 2 Fail-Closed Startup: Verify signed policy.json
        self.policy: Dict[str, Any] = load_and_verify_policy(
            self.paths.policy_path,
            self.paths.policy_sig_path,
            self.paths.admin_public_key,
        )

        # Fail-Closed Startup: Verify Gate Private Key unlocks cleanly
        load_private_key(self.paths.gate_private_key, self.gate_passphrase)

        # Compile offline YARA rules once
        rules_rel = self.policy["yara"]["rules_path"]
        rules_path = (
            Path(rules_rel)
            if Path(rules_rel).is_absolute()
            else (self.paths.base_dir / rules_rel)
        )
        self.yara_scanner = YaraScanner(rules_path)

        # Enterprise Scaling, Multi-Path Channels, and Optional Workstation Mode
        self.scaling = get_scaling_config(self.policy)
        self.workstation_cfg = get_workstation_config(self.policy)

        all_channels = resolve_ingress_channels(self.policy, self.paths)
        self.channels: List[IngressChannel] = [ch for ch in all_channels if ch.enabled]
        wm_channel = build_workstation_channel(self.paths, self.policy)
        if wm_channel is not None:
            self.channels.append(wm_channel)

        for ch in self.channels:
            ch.in_dir.mkdir(parents=True, exist_ok=True)
            ch.out_dir.mkdir(parents=True, exist_ok=True)

        # Bounded Queue + ThreadPoolExecutor consumer pool
        self.task_queue: queue.Queue[Optional[Tuple[Path, IngressChannel]]] = queue.Queue(
            maxsize=self.scaling.max_queue_size
        )
        self.executor = ThreadPoolExecutor(
            max_workers=self.scaling.max_workers,
            thread_name_prefix="gate-worker",
        )
        self._inflight_lock = threading.Lock()
        self._inflight_paths: Set[str] = set()
        self._shutdown_lock = threading.Lock()
        self._shutdown_called = False
        self._worker_futures = [
            self.executor.submit(self._worker_loop) for _ in range(self.scaling.max_workers)
        ]

    def _worker_loop(self) -> None:
        while True:
            item = self.task_queue.get()
            try:
                if item is None:
                    return
                file_path, channel = item
                key = str(file_path.resolve())
                try:
                    self.process_file(file_path, channel=channel)
                except Exception as exc:
                    logger.exception("Unhandled error processing %s on channel %s: %s", file_path, channel.name, exc)
                finally:
                    with self._inflight_lock:
                        self._inflight_paths.discard(key)
            finally:
                self.task_queue.task_done()

    def _default_channel(self, src_path: Path) -> IngressChannel:
        try:
            parent_resolved = src_path.parent.resolve()
            for ch in self.channels:
                if ch.in_dir.resolve() == parent_resolved:
                    return ch
        except OSError:
            pass
        if self.channels:
            return self.channels[0]
        return IngressChannel(
            name="default",
            in_dir=self.paths.untrusted_in,
            out_dir=self.paths.trusted_out,
            strict_flatten=False,
            max_file_size_mb=50,
            enabled=True,
        )

    def _reserve_output_path(self, base_dir: Path, filename: str) -> Path:
        base_dir.mkdir(parents=True, exist_ok=True)
        candidate = base_dir / filename
        if not candidate.exists():
            return candidate
        p = Path(filename)
        return base_dir / f"{p.stem}_{uuid.uuid4().hex[:6]}{p.suffix}"

    def _check_disk_quotas(self, src_path: Path, channel: IngressChannel) -> Optional[ProcessOutcome]:
        quarantine_bytes = dir_size_bytes(self.paths.quarantine)
        max_q_bytes = self.scaling.max_quarantine_mb * 1024 * 1024
        if quarantine_bytes >= max_q_bytes:
            reason = (
                f"Quarantine disk quota exceeded ({quarantine_bytes // (1024 * 1024)} MB / "
                f"{self.scaling.max_quarantine_mb} MB) — ingestion paused"
            )
            send_quarantine_notification(src_path.name, reason, "High")
            outcome = ProcessOutcome(
                filename=src_path.name,
                status="PAUSED",
                ingress_channel=channel.name,
                reason=reason,
            )
            if self.on_outcome is not None:
                self.on_outcome(outcome)
            return outcome

        ingress_bytes = sum(
            dir_size_bytes(ch.in_dir) for ch in self.channels if not ch.is_workstation
        )
        max_in_bytes = self.scaling.max_ingress_mb * 1024 * 1024
        if not channel.is_workstation and ingress_bytes > max_in_bytes:
            reason = (
                f"Ingress disk quota exceeded ({ingress_bytes // (1024 * 1024)} MB / "
                f"{self.scaling.max_ingress_mb} MB) — ingestion paused"
            )
            send_quarantine_notification(src_path.name, reason, "High")
            outcome = ProcessOutcome(
                filename=src_path.name,
                status="PAUSED",
                ingress_channel=channel.name,
                reason=reason,
            )
            if self.on_outcome is not None:
                self.on_outcome(outcome)
            return outcome

        return None

    def _quarantine(
        self,
        staged_file: Path,
        triage: Optional[TriageResult],
        extra_reasons: List[str],
        extra_mitre: Optional[List[str]] = None,
        channel_name: str = "default",
        motw_detected: bool = False,
    ) -> ProcessOutcome:
        q_target = self._reserve_output_path(self.paths.quarantine, staged_file.name)
        shutil.move(str(staged_file), str(q_target))

        reason_str = "; ".join(extra_reasons) if extra_reasons else (
            "; ".join(triage.reasons) if triage and triage.reasons else "Quarantined by Fail-Closed Gate"
        )
        if triage is not None:
            report = build_audit_report(
                filename=q_target.name,
                status="QUARANTINED",
                triage=triage,
                new_sha256=None,
                sanitized_size=None,
                stripped_elements=[],
                extra_mitre_ids=extra_mitre or [],
                extra_reasons=extra_reasons,
                vault_backup_path=None,
                ingress_channel=channel_name,
                motw_detected=motw_detected,
            )
            q_report = q_target.parent / f"{q_target.name}_report.json"
            write_audit_report(report, q_report)
            risk_score = report["risk_score"]
        else:
            q_report = None
            risk_score = "High"

        send_quarantine_notification(staged_file.name, reason_str, risk_score)
        outcome = ProcessOutcome(
            filename=staged_file.name,
            status="QUARANTINED",
            ingress_channel=channel_name,
            motw_detected=motw_detected,
            quarantine_path=q_target,
            report_path=q_report,
            reason=reason_str,
        )
        if self.on_outcome is not None:
            self.on_outcome(outcome)
        return outcome

    def _run_isolated_worker(
        self,
        mode: str,
        src_file: Path,
        dst_file: Optional[Path],
        strict_flatten: bool,
    ) -> Dict[str, Any]:
        limits = self.policy["limits"]
        timeout_sec = int(limits["cdr_timeout_seconds"])

        cmd = [
            sys.executable,
            "-m",
            "src.gate.cdr_worker",
            "--mode",
            mode,
            "--input",
            str(src_file),
            "--max-image-pixels",
            str(int(limits["max_image_pixels"])),
            "--zip-max-compressed",
            str(int(limits["zip_max_compressed_bytes"])),
            "--zip-max-uncompressed",
            str(int(limits["zip_max_uncompressed_bytes"])),
            "--zip-max-depth",
            str(int(limits["zip_max_nesting_depth"])),
        ]
        if dst_file is not None:
            cmd.extend(["--output", str(dst_file)])
        if strict_flatten:
            cmd.append("--strict-flatten")

        repo_root = str(Path(__file__).resolve().parents[2])
        env = os.environ.copy()
        existing_pp = env.get("PYTHONPATH", "")
        env["PYTHONPATH"] = (
            f"{repo_root}{os.pathsep}{existing_pp}" if existing_pp else repo_root
        )

        popen_kwargs: Dict[str, Any] = {}
        if os.name == "nt":
            popen_kwargs["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP
        else:
            popen_kwargs["start_new_session"] = True

        proc = subprocess.run(
            cmd,
            cwd=str(self.paths.base_dir),
            env=env,
            capture_output=True,
            text=True,
            timeout=timeout_sec,
            check=False,
            **popen_kwargs,
        )
        if proc.returncode != 0:
            raw_out = proc.stdout.strip()
            detail = raw_out or proc.stderr.strip() or f"exit code {proc.returncode}"
            if raw_out:
                try:
                    err_json = json.loads(raw_out.splitlines()[-1])
                    if isinstance(err_json, dict) and err_json.get("error"):
                        detail = str(err_json["error"])
                except Exception:
                    pass
            raise RuntimeError(detail)

        try:
            payload = json.loads(proc.stdout.strip().splitlines()[-1])
        except Exception as exc:
            raise RuntimeError(f"Invalid worker output JSON: {exc}") from exc

        if payload.get("status") != "ok":
            raise RuntimeError(payload.get("error", "Unknown isolated worker error"))
        return payload

    def process_file(
        self,
        src_path: Path,
        channel: Optional[IngressChannel] = None,
    ) -> ProcessOutcome:
        """Run full 5-stage Fail-Closed pipeline for a single incoming file on a given channel."""
        active_channel = channel or self._default_channel(src_path)
        ing = self.policy["ingestion"]

        if is_ignored_partial(src_path, ing["ignore_extensions"]):
            return ProcessOutcome(
                filename=src_path.name,
                status="SKIPPED",
                ingress_channel=active_channel.name,
                reason="Ignored partial/hidden file",
            )

        motw_detected = False
        if active_channel.is_workstation:
            should_ingest, motw_detected, skip_reason = should_ingest_workstation_file(
                src_path,
                active_channel.out_dir,
                self.policy,
                self.workstation_cfg,
            )
            if not should_ingest:
                return ProcessOutcome(
                    filename=src_path.name,
                    status="SKIPPED",
                    ingress_channel=active_channel.name,
                    motw_detected=motw_detected,
                    reason=skip_reason,
                )

        # Disk quota pre-check (quarantine & ingress)
        quota_pause = self._check_disk_quotas(src_path, active_channel)
        if quota_pause is not None:
            return quota_pause

        lock_attempts = max(5, int(ing.get("lock_retry_attempts", 5))) if active_channel.is_workstation else int(ing.get("lock_retry_attempts", 10))
        lock_interval = max(0.5, float(ing.get("lock_retry_interval_seconds", 0.5))) if active_channel.is_workstation else float(ing.get("lock_retry_interval_seconds", 0.3))

        if not wait_for_lock_release(
            src_path,
            debounce_seconds=float(ing.get("debounce_seconds", 0.5)),
            attempts=lock_attempts,
            interval_seconds=lock_interval,
        ):
            return ProcessOutcome(
                filename=src_path.name,
                status="SKIPPED",
                ingress_channel=active_channel.name,
                motw_detected=motw_detected,
                reason="File unavailable or locked",
            )

        stage_dir: Optional[Path] = None
        try:
            # Stage 1: Atomic Staging in temp/<uuid>/ (Eliminates TOCTOU)
            try:
                stage_dir, staged_file = atomic_stage_file(src_path, self.paths.temp)
            except FileNotFoundError:
                return ProcessOutcome(
                    filename=src_path.name,
                    status="SKIPPED",
                    ingress_channel=active_channel.name,
                    motw_detected=motw_detected,
                    reason="Already staged",
                )

            # Stage 2: Static Triage
            triage = triage_file(staged_file, self.policy, yara_scanner=self.yara_scanner)

            # Channel-specific max_file_size_mb quota enforcement
            max_ch_bytes = active_channel.max_file_size_mb * 1024 * 1024
            if triage.file_size > max_ch_bytes:
                return self._quarantine(
                    staged_file,
                    triage,
                    extra_reasons=[
                        f"File size ({triage.file_size} B) exceeds channel '{active_channel.name}' "
                        f"limit ({active_channel.max_file_size_mb} MB)"
                    ],
                    extra_mitre=["T1499"],
                    channel_name=active_channel.name,
                    motw_detected=motw_detected,
                )

            if triage.decision == "QUARANTINE":
                return self._quarantine(
                    staged_file,
                    triage,
                    extra_reasons=[],
                    channel_name=active_channel.name,
                    motw_detected=motw_detected,
                )

            # Optional Admin Vault backup of untouched original
            vault_backup: Optional[Path] = None
            if self.policy["cdr"].get("archive_original_in_vault", True):
                vault_backup = archive_to_vault(
                    staged_file,
                    self.paths.admin_vault,
                    triage.original_sha256,
                )

            stripped_elements: List[str] = []
            extra_mitre: List[str] = []
            clean_candidate: Path
            effective_strict_flatten = (
                bool(active_channel.strict_flatten)
                or bool(self.policy["cdr"].get("pdf_strict_flatten", False))
                or self.strict_flatten_override
            )

            if triage.decision == "INSPECT_SIGN":
                if triage.extension == ".zip":
                    try:
                        self._run_isolated_worker(
                            "inspect_zip",
                            staged_file,
                            dst_file=None,
                            strict_flatten=False,
                        )
                    except subprocess.TimeoutExpired:
                        return self._quarantine(
                            staged_file,
                            triage,
                            extra_reasons=["ZIP inspection timed out (15s Fail-Closed)"],
                            extra_mitre=["T1499"],
                            channel_name=active_channel.name,
                            motw_detected=motw_detected,
                        )
                    except Exception as exc:
                        err_msg = str(exc)
                        lower = err_msg.lower()
                        zip_mitre = (
                            ["T1499", "T1027"]
                            if any(k in lower for k in ("bomb", "exceeds", "depth"))
                            else ["T1027"]
                        )
                        return self._quarantine(
                            staged_file,
                            triage,
                            extra_reasons=[err_msg],
                            extra_mitre=zip_mitre,
                            channel_name=active_channel.name,
                            motw_detected=motw_detected,
                        )
                clean_candidate = staged_file
            else:
                # Stage 3: Tier 1 Isolated CDR Subprocess (15s timeout)
                sanitized_temp = stage_dir / f"sanitized_{staged_file.name}"
                try:
                    worker_res = self._run_isolated_worker(
                        "cdr",
                        staged_file,
                        dst_file=sanitized_temp,
                        strict_flatten=effective_strict_flatten,
                    )
                except subprocess.TimeoutExpired:
                    return self._quarantine(
                        staged_file,
                        triage,
                        extra_reasons=[
                            f"CDR subprocess timed out after {self.policy['limits']['cdr_timeout_seconds']}s"
                        ],
                        extra_mitre=["T1499"],
                        channel_name=active_channel.name,
                        motw_detected=motw_detected,
                    )
                except Exception as exc:
                    err_msg = str(exc)
                    cdr_mitre = ["T1499"] if "decompressionbomb" in err_msg.lower() else ["T1027"]
                    return self._quarantine(
                        staged_file,
                        triage,
                        extra_reasons=[f"CDR failure (Fail-Closed): {err_msg}"],
                        extra_mitre=cdr_mitre,
                        channel_name=active_channel.name,
                        motw_detected=motw_detected,
                    )

                if not sanitized_temp.exists() or sanitized_temp.stat().st_size == 0:
                    return self._quarantine(
                        staged_file,
                        triage,
                        extra_reasons=["CDR produced missing or empty output (Fail-Closed)"],
                        extra_mitre=["T1027"],
                        channel_name=active_channel.name,
                        motw_detected=motw_detected,
                    )

                # Post-CDR defense-in-depth verification
                post_triage = triage_file(
                    sanitized_temp,
                    self.policy,
                    yara_scanner=self.yara_scanner,
                    post_cdr_check=True,
                )
                if post_triage.decision == "QUARANTINE":
                    return self._quarantine(
                        staged_file,
                        triage,
                        extra_reasons=["Post-CDR verification failed: " + "; ".join(post_triage.reasons)],
                        extra_mitre=post_triage.mitre_ids or ["T1027"],
                        channel_name=active_channel.name,
                        motw_detected=motw_detected,
                    )

                stripped_elements = list(worker_res.get("stripped_elements", []))
                extra_mitre = list(worker_res.get("mitre_ids", []))
                clean_candidate = sanitized_temp

            # Stage 4: Output to channel.out_dir + Ed25519 Detached Signature + JSON Audit Receipt
            out_path = self._reserve_output_path(active_channel.out_dir, staged_file.name)
            shutil.move(str(clean_candidate), str(out_path))

            sig_path = out_path.parent / f"{out_path.name}.sig"
            chunk_size = int(self.policy["limits"]["stream_chunk_bytes"])
            new_sha256 = sign_file_sha256(
                out_path,
                self.paths.gate_private_key,
                self.gate_passphrase,
                sig_path,
                chunk_size=chunk_size,
            )

            report = build_audit_report(
                filename=out_path.name,
                status="CLEAN_SIGNED",
                triage=triage,
                new_sha256=new_sha256,
                sanitized_size=out_path.stat().st_size,
                stripped_elements=stripped_elements,
                extra_mitre_ids=extra_mitre,
                extra_reasons=[],
                vault_backup_path=vault_backup,
                ingress_channel=active_channel.name,
                motw_detected=motw_detected,
            )
            report_path = out_path.parent / f"{out_path.name}_report.json"
            write_audit_report(report, report_path)

            logger.info(
                "CLEAN & SIGNED [%s]: %s (risk=%s, motw=%s)",
                active_channel.name,
                out_path.name,
                report["risk_score"],
                motw_detected,
            )
            outcome = ProcessOutcome(
                filename=out_path.name,
                status="CLEAN_SIGNED",
                ingress_channel=active_channel.name,
                motw_detected=motw_detected,
                output_path=out_path,
                sig_path=sig_path,
                report_path=report_path,
            )
            if self.on_outcome is not None:
                self.on_outcome(outcome)
            return outcome
        finally:
            if stage_dir is not None and stage_dir.exists():
                shutil.rmtree(stage_dir, ignore_errors=True)

    def submit_path(self, path: Path, channel: Optional[IngressChannel] = None) -> bool:
        """Push `(path, channel)` into the bounded queue for concurrent ThreadPoolExecutor workers."""
        target_ch = channel or self._default_channel(path)
        key = str(path.resolve())
        with self._inflight_lock:
            if key in self._inflight_paths:
                return False
            self._inflight_paths.add(key)

        try:
            self.task_queue.put_nowait((path, target_ch))
            return True
        except queue.Full:
            with self._inflight_lock:
                self._inflight_paths.discard(key)
            logger.warning(
                "Bounded queue full (%d); deferred %s on channel %s",
                self.scaling.max_queue_size,
                path.name,
                target_ch.name,
            )
            return False

    def scan_existing(self, include_workstation: bool = False) -> List[ProcessOutcome]:
        """Process all files currently waiting across enabled ingress channels."""
        outcomes: List[ProcessOutcome] = []
        for ch in self.channels:
            if ch.is_workstation and not include_workstation:
                continue
            if not ch.in_dir.exists():
                continue
            for entry in sorted(ch.in_dir.iterdir()):
                if entry.is_file():
                    outcomes.append(self.process_file(entry, channel=ch))
        return outcomes

    def shutdown(self) -> None:
        with self._shutdown_lock:
            if self._shutdown_called:
                return
            self._shutdown_called = True
        for _ in range(self.scaling.max_workers):
            self.task_queue.put(None)
        self.executor.shutdown(wait=True)


class _GateEventHandler(FileSystemEventHandler):
    def __init__(self, gate: SanitizationGate, channel: IngressChannel) -> None:
        super().__init__()
        self.gate = gate
        self.channel = channel

    def _enqueue(self, raw_path: str) -> None:
        p = Path(raw_path)
        if not is_ignored_partial(p, self.gate.policy["ingestion"]["ignore_extensions"]):
            self.gate.submit_path(p, channel=self.channel)

    def on_created(self, event: FileSystemEvent) -> None:
        if not event.is_directory:
            self._enqueue(event.src_path)

    def on_moved(self, event: FileSystemEvent) -> None:
        if not event.is_directory and getattr(event, "dest_path", None):
            self._enqueue(event.dest_path)


class GateWatcher:
    """OS-native watchdog observer watching all enabled enterprise & workstation channels."""

    def __init__(self, gate: SanitizationGate) -> None:
        self.gate = gate
        self.observer = Observer()

    def start(self) -> None:
        for ch in self.gate.channels:
            ch.in_dir.mkdir(parents=True, exist_ok=True)
            ch.out_dir.mkdir(parents=True, exist_ok=True)

            # Sweep pre-existing files in enterprise drop-boxes (not raw Downloads unless live event)
            if not ch.is_workstation:
                for entry in sorted(ch.in_dir.iterdir()):
                    if entry.is_file():
                        self.gate.submit_path(entry, channel=ch)

            handler = _GateEventHandler(self.gate, ch)
            self.observer.schedule(handler, str(ch.in_dir), recursive=False)
        self.observer.start()

    def stop(self) -> None:
        self.observer.stop()
        self.observer.join(timeout=5)
        self.gate.shutdown()
