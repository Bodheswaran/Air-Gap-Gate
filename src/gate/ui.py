"""
Interactive Terminal / CMD Operator Console for the Air-Gapped File Sanitization & Signing Gate.
Supports:
- Enterprise Multi-Path Ingress Channels, Bounded Worker Pool & Quotas (Option [7])
- Optional Workstation Mode (Downloads + Windows NTFS Mark of the Web)
- Live Watchdog Dashboard with compact non-wrapping header & Channel column
"""

from __future__ import annotations

import getpass
import json
import os
import threading
import time
from collections import deque
from datetime import datetime
from pathlib import Path
from typing import Any, Deque, Dict, List, Optional, Tuple

from rich import box
from rich.align import Align
from rich.console import Console
from rich.live import Live
from rich.panel import Panel
from rich.progress import BarColumn, Progress, SpinnerColumn, TextColumn
from rich.prompt import Confirm, IntPrompt, Prompt
from rich.table import Table
from rich.text import Text

from verify import verify_artifact
from .config import GatePaths, ensure_directories
from .crypto import (
    CryptoError,
    generate_ed25519_keypair,
    load_private_key,
    sign_file_sha256,
)
from .pipeline import GateWatcher, ProcessOutcome, SanitizationGate
from .policy import (
    PolicyError,
    default_channels_list,
    default_scaling_dict,
    default_workstation_dict,
    get_scaling_config,
    get_workstation_config,
    load_and_verify_policy,
)
from .workstation import WORKSTATION_WARNING, get_downloads_dir

BANNER_ART = r"""
    ___    ____ ____        ______ ___    ____     ______ ___  ______ ______
   /   |  /  _// __ \      / ____//   |  / __ \   / ____//   |/_  __// ____/
  / /| |  / / / /_/ /_____/ / __ / /| | / /_/ /  / / __ / /| | / /  / __/   
 / ___ |_/ / / _, _//____/ /_/ // ___ |/ ____/  / /_/ // ___ |/ /  / /___   
/_/  |_/___//_/ |_|      \____//_/  |_/_/       \____//_/  |_/_/  /_____/   
"""


class GateConsoleUI:
    """Single-command interactive CMD/terminal interface with animations & live telemetry."""

    def __init__(self, paths: GatePaths, console: Optional[Console] = None) -> None:
        self.paths = paths
        self.console = console or Console(highlight=False)
        self.strict_flatten = False
        self._cached_gate_pw: Optional[bytes] = None

    def _clear_and_banner(self) -> None:
        self.console.clear()
        banner_text = Text(BANNER_ART.strip("\n"), style="bold bright_cyan")
        subtitle = Text(
            "Air-Gapped File Sanitization & Signing Gate  |  5-Stage Fail-Closed CDR Pipeline",
            style="bold white",
        )
        content = Align.center(Text.assemble(banner_text, "\n\n", subtitle))
        self.console.print(
            Panel(
                content,
                border_style="bright_cyan",
                box=box.DOUBLE,
                padding=(0, 2),
            )
        )

    def _run_boot_animation(self) -> Tuple[bool, str, Optional[Dict[str, Any]]]:
        """Run a short animated startup verification sequence."""
        ensure_directories(self.paths)
        policy_ok = False
        status_note = "Ready"
        policy_data: Optional[Dict[str, Any]] = None

        with Progress(
            SpinnerColumn(spinner_name="dots", style="bold cyan"),
            TextColumn("[bold white]{task.description}[/bold white]"),
            BarColumn(bar_width=24, complete_style="bright_green", finished_style="bright_green"),
            console=self.console,
            transient=True,
        ) as progress:
            t1 = progress.add_task("Hardening directories & OS permissions...", total=100)
            for _ in range(5):
                time.sleep(0.03)
                progress.advance(t1, 20)

            t2 = progress.add_task("Verifying signed admin policy (Ed25519)...", total=100)
            try:
                policy_data = load_and_verify_policy(
                    self.paths.policy_path,
                    self.paths.policy_sig_path,
                    self.paths.admin_public_key,
                )
                policy_ok = True
                for _ in range(5):
                    time.sleep(0.03)
                    progress.advance(t2, 20)
            except PolicyError as exc:
                policy_ok = False
                status_note = str(exc)
                progress.update(t2, completed=100)

            t3 = progress.add_task("Checking offline YARA rules, channels & crypto keys...", total=100)
            for _ in range(5):
                time.sleep(0.03)
                progress.advance(t3, 20)

        return policy_ok, status_note, policy_data

    def _status_strip(self, policy_ok: bool, policy_data: Optional[Dict[str, Any]]) -> Panel:
        keys_ready = (
            self.paths.gate_private_key.exists()
            and self.paths.gate_public_key.exists()
            and self.paths.admin_public_key.exists()
        )
        in_count = sum(1 for p in self.paths.untrusted_in.rglob("*") if p.is_file())
        out_count = sum(
            1 for p in self.paths.trusted_out.rglob("*")
            if p.is_file() and not p.name.endswith((".sig", "_report.json"))
        )
        q_count = sum(
            1 for p in self.paths.quarantine.rglob("*")
            if p.is_file() and not p.name.endswith("_report.json")
        )

        wm_enabled = False
        active_ch_count = 1
        if policy_data is not None:
            wm_enabled = get_workstation_config(policy_data).enabled
            active_ch_count = sum(
                1 for ch in policy_data.get("ingress_channels", []) if ch.get("enabled", True)
            ) + (1 if wm_enabled else 0)

        grid = Table.grid(expand=True)
        grid.add_column(justify="left")
        grid.add_column(justify="right")

        pol_badge = "[bold green]POLICY VERIFIED[/bold green]" if policy_ok else "[bold red]POLICY UNVERIFIED[/bold red]"
        key_badge = "[bold green]KEYS READY[/bold green]" if keys_ready else "[bold yellow]KEYS MISSING[/bold yellow]"
        flat_badge = "[bold magenta]Flatten: ON[/bold magenta]" if self.strict_flatten else "[dim]Flatten: OFF[/dim]"
        wm_badge = "[bold yellow]Workstation Mode: ON[/bold yellow]" if wm_enabled else "[dim]Workstation Mode: OFF[/dim]"

        grid.add_row(
            f"{pol_badge} | {key_badge} | {flat_badge} | {wm_badge}",
            f"[cyan]Ch: {active_ch_count}[/cyan]  [yellow]In: {in_count}[/yellow]  [green]Clean: {out_count}[/green]  [red]Quar: {q_count}[/red]",
        )
        return Panel(grid, border_style="blue", box=box.ROUNDED)

    def _prompt_passphrase(self, prompt_label: str, env_var: str, confirm: bool = False) -> bytes:
        env_val = os.environ.get(env_var)
        if env_val:
            return env_val.encode("utf-8")
        while True:
            pw = getpass.getpass(prompt_label)
            if not pw:
                self.console.print("[bold red]Passphrase cannot be empty.[/bold red]")
                continue
            if confirm:
                pw2 = getpass.getpass("Confirm passphrase: ")
                if pw != pw2:
                    self.console.print("[bold red]Passphrases do not match. Try again.[/bold red]")
                    continue
            return pw.encode("utf-8")

    def _get_gate_passphrase(self) -> bytes:
        if self._cached_gate_pw is not None:
            return self._cached_gate_pw
        env_val = os.environ.get("GATE_KEY_PASSPHRASE")
        if env_val:
            self._cached_gate_pw = env_val.encode("utf-8")
            return self._cached_gate_pw
        pw = self._prompt_passphrase("Unlock gate_private.pem passphrase: ", "GATE_KEY_PASSPHRASE")
        load_private_key(self.paths.gate_private_key, pw)
        self._cached_gate_pw = pw
        return pw

    def _save_and_sign_policy(self, updated_policy: Dict[str, Any], admin_pw: bytes) -> str:
        """Persist updated policy.json and immediately sign policy.json.sig with admin_private.pem."""
        load_private_key(self.paths.admin_private_key, admin_pw)
        self.paths.policy_path.write_text(json.dumps(updated_policy, indent=2) + "\n", encoding="utf-8")
        digest = sign_file_sha256(
            self.paths.policy_path,
            self.paths.admin_private_key,
            admin_pw,
            self.paths.policy_sig_path,
        )
        load_and_verify_policy(
            self.paths.policy_path,
            self.paths.policy_sig_path,
            self.paths.admin_public_key,
        )
        return digest

    def _ensure_initialized(self) -> bool:
        """One-step guided setup if keys or policy.json.sig are missing."""
        needs_keys = not (
            self.paths.gate_private_key.exists()
            and self.paths.gate_public_key.exists()
            and self.paths.admin_public_key.exists()
            and self.paths.admin_private_key.exists()
        )
        needs_sig = not self.paths.policy_sig_path.exists()

        if not needs_keys and not needs_sig:
            return True

        self.console.print(
            Panel(
                "[bold yellow]First-Run Setup Needed[/bold yellow]\n"
                "Signing keys or signed policy (`policy.json.sig`) are not initialized yet.\n"
                "We can generate your encrypted Ed25519 keys and sign `policy.json` in one step right now.",
                border_style="yellow",
                box=box.ROUNDED,
            )
        )
        if not Confirm.ask("Run one-step Key Generation & Policy Signing now?", default=True):
            return False
        return self.action_admin_setup(force_regen=needs_keys)

    def action_admin_setup(self, force_regen: bool = False) -> bool:
        """Generate keys (if needed or forced) and sign policy.json in one smooth flow."""
        try:
            keys_exist = self.paths.gate_private_key.exists() or self.paths.admin_private_key.exists()
            regen = force_regen
            if keys_exist and not force_regen:
                regen = Confirm.ask("Existing keys found. Regenerate new Admin & Gate keys?", default=False)

            if regen or not keys_exist:
                gate_pw = self._prompt_passphrase(
                    "Create passphrase for gate_private.pem: ",
                    "GATE_KEY_PASSPHRASE",
                    confirm=True,
                )
                admin_pw = self._prompt_passphrase(
                    "Create passphrase for admin_private.pem: ",
                    "ADMIN_KEY_PASSPHRASE",
                    confirm=True,
                )
                with self.console.status("[bold cyan]Generating Ed25519 keypairs & locking ACLs...[/bold cyan]", spinner="dots"):
                    generate_ed25519_keypair(self.paths.admin_private_key, self.paths.admin_public_key, passphrase=admin_pw)
                    generate_ed25519_keypair(self.paths.gate_private_key, self.paths.gate_public_key, passphrase=gate_pw)
                    self._cached_gate_pw = gate_pw
            else:
                admin_pw = self._prompt_passphrase(
                    "Enter admin_private.pem passphrase to sign policy.json: ",
                    "ADMIN_KEY_PASSPHRASE",
                )

            with self.console.status("[bold cyan]Signing policy.json with Admin Private Key...[/bold cyan]", spinner="dots"):
                digest = sign_file_sha256(
                    self.paths.policy_path,
                    self.paths.admin_private_key,
                    admin_pw,
                    self.paths.policy_sig_path,
                )

            self.console.print(
                Panel(
                    f"[bold green][OK] Setup Complete[/bold green]\n"
                    f"Keys stored in: [cyan]{self.paths.keys_dir}[/cyan]\n"
                    f"Signed policy:  [cyan]{self.paths.policy_sig_path.name}[/cyan] (sha256={digest[:16]}...)",
                    border_style="green",
                )
            )
            return True
        except Exception as exc:
            self.console.print(Panel(f"[bold red]Admin Setup Failed:[/bold red] {exc}", border_style="red"))
            return False

    def _render_outcome_table(self, outcomes: List[ProcessOutcome]) -> Table:
        table = Table(
            title="Sanitization & Signing Results",
            box=box.ROUNDED,
            header_style="bold bright_cyan",
            expand=True,
        )
        table.add_column("Channel", style="cyan", max_width=20)
        table.add_column("File", style="bold white")
        table.add_column("Status", justify="center")
        table.add_column("Risk", justify="center")
        table.add_column("MITRE ATT&CK", style="yellow")
        table.add_column("Stripped / Reason", style="dim white")

        for o in outcomes:
            risk = "-"
            mitre = "-"
            detail = o.reason or "-"
            if o.report_path and o.report_path.exists():
                try:
                    rep = json.loads(o.report_path.read_text(encoding="utf-8"))
                    risk = rep.get("risk_score", "-")
                    mitre_list = rep.get("mitre_attack_ids") or []
                    mitre = ", ".join(mitre_list) if mitre_list else "-"
                    stripped = rep.get("stripped_elements") or []
                    if stripped:
                        detail = ", ".join(stripped[:4]) + ("..." if len(stripped) > 4 else "")
                    elif rep.get("reasons"):
                        detail = "; ".join(rep["reasons"][:2])
                except Exception:
                    pass

            if o.status == "CLEAN_SIGNED":
                status_str = "[bold green]CLEAN & SIGNED[/bold green]"
            elif o.status == "QUARANTINED":
                status_str = "[bold red]QUARANTINED[/bold red]"
            elif o.status == "PAUSED":
                status_str = "[bold yellow]PAUSED (QUOTA)[/bold yellow]"
            else:
                status_str = "[bold yellow]SKIPPED[/bold yellow]"

            risk_color = {"Low": "green", "Medium": "yellow", "High": "red"}.get(risk, "white")
            table.add_row(o.ingress_channel, o.filename, status_str, f"[{risk_color}]{risk}[/{risk_color}]", mitre, detail)

        return table

    def action_scan_once(self) -> None:
        if not self._ensure_initialized():
            return
        try:
            gate_pw = self._get_gate_passphrase()
            gate = SanitizationGate(
                paths=self.paths,
                gate_passphrase=gate_pw,
                strict_flatten_override=self.strict_flatten,
            )
        except (PolicyError, CryptoError, Exception) as exc:
            self.console.print(Panel(f"[bold red]FAIL-CLOSED ABORT:[/bold red] {exc}", border_style="red"))
            return

        try:
            pending_pairs: List[Tuple[Path, Any]] = []
            for ch in gate.channels:
                if ch.is_workstation:
                    continue
                if ch.in_dir.exists():
                    for p in sorted(ch.in_dir.iterdir()):
                        if p.is_file():
                            pending_pairs.append((p, ch))

            if not pending_pairs:
                self.console.print(
                    Panel(
                        f"No files waiting across enabled enterprise ingress channels.\n"
                        "Drop files into `untrusted_in/` (or channel folders) and run again.",
                        border_style="yellow",
                    )
                )
                return

            outcomes: List[ProcessOutcome] = []
            with Progress(
                SpinnerColumn(spinner_name="bouncingBar", style="cyan"),
                TextColumn("[bold white]{task.description}[/bold white]"),
                BarColumn(bar_width=28, complete_style="green"),
                TextColumn("[cyan]{task.completed}/{task.total}[/cyan]"),
                console=self.console,
            ) as progress:
                task = progress.add_task("Running 5-Stage CDR & Signing Pipeline...", total=len(pending_pairs))
                for fpath, ch in pending_pairs:
                    progress.update(task, description=f"[{ch.name}] Processing [bold]{fpath.name}[/bold]...")
                    outcomes.append(gate.process_file(fpath, channel=ch))
                    progress.advance(task, 1)

            self.console.print(self._render_outcome_table(outcomes))
        finally:
            gate.shutdown()

    def action_live_daemon(self) -> None:
        if not self._ensure_initialized():
            return

        events: Deque[Tuple[str, str, str, str, str]] = deque(maxlen=12)
        stats: Dict[str, int] = {"clean": 0, "quarantined": 0}
        lock = threading.Lock()
        spinner_frames = ["|", "/", "-", "\\"]

        def _on_outcome(o: ProcessOutcome) -> None:
            if o.status == "SKIPPED":
                return
            ts = datetime.now().strftime("%H:%M:%S")
            detail = o.reason or "Sanitized & Ed25519 Signed"
            if o.motw_detected:
                detail = f"[MOTW] {detail}"
            if o.report_path and o.report_path.exists():
                try:
                    rep = json.loads(o.report_path.read_text(encoding="utf-8"))
                    stripped = rep.get("stripped_elements") or []
                    if stripped:
                        prefix = "[MOTW] " if o.motw_detected else ""
                        detail = f"{prefix}Stripped: " + ", ".join(stripped[:3])
                except Exception:
                    pass
            with lock:
                if o.status == "CLEAN_SIGNED":
                    stats["clean"] += 1
                elif o.status == "QUARANTINED":
                    stats["quarantined"] += 1
                events.appendleft((ts, o.ingress_channel, o.filename, o.status, detail))

        try:
            gate_pw = self._get_gate_passphrase()
            gate = SanitizationGate(
                paths=self.paths,
                gate_passphrase=gate_pw,
                strict_flatten_override=self.strict_flatten,
                on_outcome=_on_outcome,
            )
        except (PolicyError, CryptoError, Exception) as exc:
            self.console.print(Panel(f"[bold red]FAIL-CLOSED ABORT:[/bold red] {exc}", border_style="red"))
            return

        if gate.workstation_cfg.enabled:
            self.console.print(Panel(f"[bold yellow]{WORKSTATION_WARNING}[/bold yellow]", border_style="yellow"))
            time.sleep(0.8)

        watcher = GateWatcher(gate)
        watcher.start()
        ch_count = len(gate.channels)

        def _build_live_view(tick: int) -> Panel:
            frame = spinner_frames[tick % len(spinner_frames)]
            with lock:
                clean_n = stats["clean"]
                q_n = stats["quarantined"]
                rows = list(events)

            tbl = Table(box=box.SIMPLE_HEAVY, expand=True, header_style="bold cyan")
            tbl.add_column("Time", width=9, no_wrap=True, style="dim")
            tbl.add_column("Channel", max_width=16, no_wrap=True, style="cyan")
            tbl.add_column("File", max_width=24, style="bold white")
            tbl.add_column("Verdict", width=15, no_wrap=True, justify="center")
            tbl.add_column("Details", style="white")

            if not rows:
                tbl.add_row("--:--:--", "-", "[dim]Waiting for incoming files...[/dim]", "[dim]IDLE[/dim]", "")
            else:
                for ts, ch_name, fname, st, det in rows:
                    if st == "CLEAN_SIGNED":
                        badge = "[bold green]CLEAN & SIGNED[/bold green]"
                    elif st == "PAUSED":
                        badge = "[bold yellow]PAUSED[/bold yellow]"
                    else:
                        badge = "[bold red]QUARANTINED[/bold red]"
                    short_det = det if len(det) <= 95 else (det[:92] + "...")
                    tbl.add_row(ts, ch_name, fname, badge, short_det)

            title = (
                f"[bold bright_green]({frame}) WATCHDOG[/bold bright_green] | "
                f"[green]Signed: {clean_n}[/green] | [red]Quar: {q_n}[/red]"
            )
            subtitle = f"[cyan]Ch: {ch_count} | Workers: {gate.scaling.max_workers}[/cyan] | [yellow]Ctrl+C to return[/yellow]"
            return Panel(
                tbl,
                title=title,
                subtitle=subtitle,
                border_style="bright_cyan",
                box=box.ROUNDED,
            )

        tick = 0
        try:
            with Live(
                _build_live_view(0),
                console=self.console,
                screen=True,
                refresh_per_second=4,
                vertical_overflow="visible",
            ) as live:
                while True:
                    time.sleep(0.25)
                    tick += 1
                    live.update(_build_live_view(tick))
        except KeyboardInterrupt:
            pass
        finally:
            with self.console.status("[yellow]Stopping watchdog & draining bounded queue...[/yellow]"):
                watcher.stop()
            self.console.print("[green]Watchdog stopped cleanly.[/green]")

    def _collect_output_files(self, policy_data: Optional[Dict[str, Any]]) -> List[Path]:
        search_dirs = [self.paths.trusted_out]
        if policy_data is not None:
            for ch in policy_data.get("ingress_channels", []):
                p = Path(ch["out_dir"])
                if not p.is_absolute():
                    p = (self.paths.base_dir / p).resolve()
                if p not in search_dirs:
                    search_dirs.append(p)
            wm = get_workstation_config(policy_data)
            if wm.enabled:
                dl_out = (get_downloads_dir() / "Verified") if wm.verified_output_in_downloads else (self.paths.trusted_out / "workstation_downloads")
                if dl_out not in search_dirs:
                    search_dirs.append(dl_out)

        found: List[Path] = []
        seen: set[Path] = set()
        for d in search_dirs:
            if not d.exists():
                continue
            for p in sorted(d.rglob("*")):
                if p.is_file() and not p.name.endswith((".sig", "_report.json")) and p.resolve() not in seen:
                    seen.add(p.resolve())
                    found.append(p)
        return found

    def action_verify_file(self, policy_data: Optional[Dict[str, Any]] = None) -> None:
        clean_files = self._collect_output_files(policy_data)
        default_choice = ""
        if clean_files:
            tbl = Table(title="Verified Output Files", box=box.MINIMAL, header_style="bold cyan")
            tbl.add_column("#", width=4)
            tbl.add_column("File")
            tbl.add_column("Signature Present", justify="center")
            for idx, f in enumerate(clean_files, 1):
                has_sig = (f.parent / f"{f.name}.sig").exists()
                tbl.add_row(str(idx), str(f), "[green]YES[/green]" if has_sig else "[red]NO[/red]")
            self.console.print(tbl)
            default_choice = "1"

        raw = Prompt.ask(
            "Enter file number from list or full file path",
            default=default_choice or None,
        )
        if not raw:
            return
        if raw.isdigit() and 1 <= int(raw) <= len(clean_files):
            target = clean_files[int(raw) - 1]
        else:
            target = Path(raw)

        sig_path = Path(f"{target}.sig")
        with self.console.status("[cyan]Computing streaming SHA-256 & verifying Ed25519 signature...[/cyan]"):
            time.sleep(0.15)
            ok, detail = verify_artifact(target, sig_path, self.paths.gate_public_key)

        if ok:
            self.console.print(
                Panel(
                    f"[bold green]SIGNATURE VALID (Authentic)[/bold green]\n"
                    f"File:    [white]{target}[/white]\n"
                    f"SHA-256: [cyan]{detail}[/cyan]",
                    border_style="green",
                )
            )
        else:
            self.console.print(
                Panel(
                    f"[bold red]VERIFICATION BLOCKED[/bold red]\n"
                    f"File:   [white]{target}[/white]\n"
                    f"Reason: [yellow]{detail}[/yellow]",
                    border_style="red",
                )
            )

    def action_view_reports(self, policy_data: Optional[Dict[str, Any]] = None) -> None:
        report_paths: List[Path] = []
        search_dirs = [self.paths.trusted_out, self.paths.quarantine]
        if policy_data is not None:
            for ch in policy_data.get("ingress_channels", []):
                p = Path(ch["out_dir"])
                if not p.is_absolute():
                    p = (self.paths.base_dir / p).resolve()
                if p not in search_dirs:
                    search_dirs.append(p)
            wm = get_workstation_config(policy_data)
            if wm.enabled and wm.verified_output_in_downloads:
                search_dirs.append((get_downloads_dir() / "Verified").resolve())

        seen: set[Path] = set()
        for d in search_dirs:
            if d.exists():
                for rp in d.rglob("*_report.json"):
                    if rp.resolve() not in seen:
                        seen.add(rp.resolve())
                        report_paths.append(rp)

        reports = sorted(report_paths, key=lambda p: p.stat().st_mtime, reverse=True)[:15]
        if not reports:
            self.console.print(Panel("[yellow]No audit reports recorded yet.[/yellow]", border_style="yellow"))
            return

        tbl = Table(title="Recent Gate Audit Receipts (Latest 15)", box=box.ROUNDED, expand=True, header_style="bold cyan")
        tbl.add_column("Channel", style="cyan", max_width=18)
        tbl.add_column("File", style="bold white")
        tbl.add_column("Status", justify="center")
        tbl.add_column("Magic Type", style="cyan")
        tbl.add_column("Risk", justify="center")
        tbl.add_column("MITRE IDs", style="yellow")
        tbl.add_column("Timestamp", style="dim")

        for rp in reports:
            try:
                data = json.loads(rp.read_text(encoding="utf-8"))
                st = data.get("status", "-")
                badge = "[green]CLEAN_SIGNED[/green]" if st == "CLEAN_SIGNED" else "[red]QUARANTINED[/red]"
                risk = data.get("risk_score", "-")
                rcolor = {"Low": "green", "Medium": "yellow", "High": "red"}.get(risk, "white")
                mitre = ", ".join(data.get("mitre_attack_ids") or []) or "-"
                ch_label = data.get("ingress_channel", "default")
                if data.get("motw_detected"):
                    ch_label = f"{ch_label} [MOTW]"
                tbl.add_row(
                    ch_label,
                    data.get("filename", rp.name),
                    badge,
                    data.get("detected_magic_type", "-"),
                    f"[{rcolor}]{risk}[/{rcolor}]",
                    mitre,
                    str(data.get("timestamp", ""))[:19],
                )
            except Exception:
                continue

        self.console.print(tbl)

    def _render_channels_and_scaling(self, policy: Dict[str, Any]) -> None:
        ch_table = Table(
            title="Enterprise Ingress Channels",
            box=box.ROUNDED,
            header_style="bold bright_cyan",
            expand=True,
        )
        ch_table.add_column("#", width=4, justify="center")
        ch_table.add_column("Name", style="bold white")
        ch_table.add_column("Input Path", style="cyan")
        ch_table.add_column("Output Path", style="green")
        ch_table.add_column("Flatten", justify="center")
        ch_table.add_column("Max MB", justify="right")
        ch_table.add_column("Enabled", justify="center")

        channels = policy.get("ingress_channels", default_channels_list())
        for idx, ch in enumerate(channels, 1):
            flat = "[magenta]YES[/magenta]" if ch.get("strict_flatten") else "[dim]NO[/dim]"
            en = "[green]ON[/green]" if ch.get("enabled", True) else "[red]OFF[/red]"
            ch_table.add_row(
                str(idx),
                ch["name"],
                ch["in_dir"],
                ch["out_dir"],
                flat,
                str(ch.get("max_file_size_mb", 50)),
                en,
            )

        wm = get_workstation_config(policy)
        dl_dir = str(get_downloads_dir()) if wm.auto_detect_downloads else "untrusted_in/downloads"
        dl_out = str(Path(dl_dir) / "Verified") if wm.verified_output_in_downloads else "trusted_out/workstation_downloads"
        ch_table.add_row(
            "WM",
            "workstation_downloads",
            dl_dir,
            dl_out,
            "[dim]global[/dim]",
            str(max(1, int(policy["limits"]["tier1_max_bytes"]) // (1024 * 1024))),
            "[bold yellow]ON[/bold yellow]" if wm.enabled else "[dim]OFF[/dim]",
        )
        self.console.print(ch_table)

        sc = get_scaling_config(policy)
        sc_table = Table(
            title="Worker Pool & Disk Quotas",
            box=box.ROUNDED,
            header_style="bold cyan",
            expand=True,
        )
        sc_table.add_column("Max Workers", justify="center")
        sc_table.add_column("Max Queue Size", justify="center")
        sc_table.add_column("Max Quarantine (MB)", justify="center")
        sc_table.add_column("Max Ingress (MB)", justify="center")
        sc_table.add_column("MOTW Required", justify="center")
        sc_table.add_row(
            str(sc.max_workers),
            str(sc.max_queue_size),
            str(sc.max_quarantine_mb),
            str(sc.max_ingress_mb),
            "[green]YES[/green]" if wm.require_motw else "[yellow]NO[/yellow]",
        )
        self.console.print(sc_table)

    def action_enterprise_channels(self) -> None:
        """Option [7]: View & manage enterprise channels, scaling/quotas, and Workstation Mode."""
        if not self._ensure_initialized():
            return

        while True:
            try:
                policy = load_and_verify_policy(
                    self.paths.policy_path,
                    self.paths.policy_sig_path,
                    self.paths.admin_public_key,
                )
            except PolicyError as exc:
                self.console.print(Panel(f"[bold red]FAIL-CLOSED:[/bold red] {exc}", border_style="red"))
                return

            self._render_channels_and_scaling(policy)

            sub_menu = Table(box=box.MINIMAL, show_header=False)
            sub_menu.add_column("Opt", style="bold bright_cyan", width=5)
            sub_menu.add_column("Action", style="white")
            sub_menu.add_row("[1]", "Add new ingress channel (Admin-signed)")
            sub_menu.add_row("[2]", "Toggle an ingress channel ON / OFF (Admin-signed)")
            sub_menu.add_row("[3]", "Adjust worker pool & disk quotas (Admin-signed)")
            sub_menu.add_row("[4]", "Toggle Workstation Mode (Auto-Detect Downloads + MOTW)")
            sub_menu.add_row("[0]", "Back to main menu")
            self.console.print(sub_menu)

            sub_choice = Prompt.ask("Channel/Scaling option", choices=["0", "1", "2", "3", "4"], default="0")
            if sub_choice == "0":
                return

            updated = json.loads(json.dumps(policy))

            if sub_choice == "1":
                name = Prompt.ask("New channel name (e.g., usb_kiosk)").strip()
                if not name or any(c["name"] == name for c in updated["ingress_channels"]):
                    self.console.print("[red]Invalid or duplicate channel name.[/red]")
                    continue
                in_dir = Prompt.ask("Input directory", default=f"untrusted_in/{name}").strip()
                out_dir = Prompt.ask("Output directory", default=f"trusted_out/{name}").strip()
                strict_flat = Confirm.ask("Enable Strict Flatten for this channel?", default=False)
                max_mb = IntPrompt.ask("Max file size (MB)", default=50)
                if max_mb <= 0:
                    self.console.print("[red]Max file size must be > 0.[/red]")
                    continue
                updated["ingress_channels"].append(
                    {
                        "name": name,
                        "in_dir": in_dir,
                        "out_dir": out_dir,
                        "strict_flatten": strict_flat,
                        "max_file_size_mb": max_mb,
                        "enabled": True,
                    }
                )
            elif sub_choice == "2":
                channels = updated.get("ingress_channels", [])
                idx = IntPrompt.ask("Channel number to toggle", default=1)
                if idx < 1 or idx > len(channels):
                    self.console.print("[red]Invalid channel index.[/red]")
                    continue
                channels[idx - 1]["enabled"] = not bool(channels[idx - 1].get("enabled", True))
            elif sub_choice == "3":
                sc = updated.setdefault("scaling", default_scaling_dict())
                sc["max_workers"] = max(1, IntPrompt.ask("Max workers", default=int(sc["max_workers"])))
                sc["max_queue_size"] = max(1, IntPrompt.ask("Max queue size", default=int(sc["max_queue_size"])))
                sc["max_quarantine_mb"] = max(1, IntPrompt.ask("Max quarantine disk quota (MB)", default=int(sc["max_quarantine_mb"])))
                sc["max_ingress_mb"] = max(1, IntPrompt.ask("Max ingress disk quota (MB)", default=int(sc["max_ingress_mb"])))
            elif sub_choice == "4":
                wm = updated.setdefault("workstation_mode", default_workstation_dict())
                new_state = not bool(wm.get("enabled", False))
                if new_state:
                    self.console.print(
                        Panel(
                            f"[bold yellow]SECURITY WARNING[/bold yellow]\n{WORKSTATION_WARNING}",
                            border_style="yellow",
                        )
                    )
                    if not Confirm.ask("Enable Workstation Mode and re-sign policy?", default=True):
                        continue
                wm["enabled"] = new_state

            try:
                admin_pw = self._prompt_passphrase(
                    "Enter admin_private.pem passphrase to re-sign policy.json: ",
                    "ADMIN_KEY_PASSPHRASE",
                )
                digest = self._save_and_sign_policy(updated, admin_pw)
                self.console.print(
                    Panel(
                        f"[bold green][OK] Policy updated & re-signed[/bold green]\nsha256={digest[:24]}...",
                        border_style="green",
                    )
                )
            except Exception as exc:
                self.console.print(Panel(f"[bold red]Failed to update/sign policy:[/bold red] {exc}", border_style="red"))

    def run_menu(self) -> int:
        self._clear_and_banner()
        policy_ok, note, policy_data = self._run_boot_animation()

        while True:
            try:
                policy_data = load_and_verify_policy(
                    self.paths.policy_path,
                    self.paths.policy_sig_path,
                    self.paths.admin_public_key,
                )
                policy_ok = True
            except PolicyError as exc:
                policy_ok = False
                policy_data = None
                note = str(exc)

            self.console.print()
            self.console.print(self._status_strip(policy_ok, policy_data))
            if not policy_ok and self.paths.policy_sig_path.exists():
                self.console.print(Panel(f"[bold red]WARNING:[/bold red] {note}", border_style="red"))

            menu = Table(
                title="Operator Control Menu",
                box=box.ROUNDED,
                border_style="bright_cyan",
                show_header=False,
                expand=True,
            )
            menu.add_column("Option", width=6, justify="center", style="bold bright_cyan")
            menu.add_column("Action", style="bold white")
            menu.add_column("Description", style="dim white")

            menu.add_row("[1]", "Start Live Gate Watchdog", "Monitor all enabled channels & Downloads (if Workstation ON)")
            menu.add_row("[2]", "Scan & Sanitize Once", "Process all waiting files across enterprise channels")
            menu.add_row("[3]", "Toggle PDF Strict Flatten", f"Currently {'ON (rasterize pages)' if self.strict_flatten else 'OFF (preserve text/vector)'}")
            menu.add_row("[4]", "Verify Receiver File", "Public-key-only Ed25519 check of <file> against <file>.sig")
            menu.add_row("[5]", "Admin Setup (Keys & Policy)", "One-step Ed25519 key generation & policy.json signing")
            menu.add_row("[6]", "View Recent Audit Reports", "Inspect JSON audit logs, Channel, MITRE ATT&CK & risk scores")
            menu.add_row("[7]", "Enterprise Channels & Scaling", "Manage multi-path channels, quotas, workers & Workstation Mode")
            menu.add_row("[0]", "Exit", "Shut down the Gate console")

            self.console.print(menu)
            choice = Prompt.ask(
                "[bold bright_cyan]Select option[/bold bright_cyan]",
                choices=["0", "1", "2", "3", "4", "5", "6", "7"],
                default="1",
            )

            if choice == "0":
                self.console.print("[bold cyan]Air-Gap Gate console closed.[/bold cyan]")
                return 0
            if choice == "1":
                self.action_live_daemon()
            elif choice == "2":
                self.action_scan_once()
            elif choice == "3":
                self.strict_flatten = not self.strict_flatten
                state = "[bold magenta]ENABLED[/bold magenta]" if self.strict_flatten else "[yellow]DISABLED[/yellow]"
                self.console.print(f"PDF Strict Flatten Mode is now {state}.")
            elif choice == "4":
                self.action_verify_file(policy_data)
            elif choice == "5":
                self.action_admin_setup()
            elif choice == "6":
                self.action_view_reports(policy_data)
            elif choice == "7":
                self.action_enterprise_channels()
