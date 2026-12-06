"""
Air-Gapped File Sanitization & Signing Gate — Main CLI Entrypoint.

Subcommands:
  init-keys    Generate Admin and Gate Ed25519 keypairs with strict OS permissions
  sign-policy  Sign policy.json -> policy.json.sig using the Admin Private Key
  run          Start the Fail-Closed OS-native watchdog gate daemon
  scan-once    Process existing files in untrusted_in/ once and exit
"""

from __future__ import annotations

import argparse
import getpass
import logging
import os
import signal
import sys
import time
from pathlib import Path
from typing import Optional

from src.gate.bootstrap import ensure_requirements

if __name__ == "__main__":
    _project_root = Path(__file__).resolve().parent
    try:
        ensure_requirements(
            req_file=_project_root / "requirements.txt",
            wheels_dir=_project_root / "wheels",
            auto_install=("--no-auto-install" not in sys.argv),
        )
    except Exception as _boot_exc:
        print(f"ERROR (Bootstrap): {_boot_exc}", file=sys.stderr)
        sys.exit(2)

from src.gate.config import GatePaths, ensure_directories
from src.gate.crypto import generate_ed25519_keypair, sign_file_sha256
from src.gate.pipeline import GateWatcher, SanitizationGate
from src.gate.policy import PolicyError


def _resolve_passphrase(arg_val: Optional[str], env_var: str, prompt: str, confirm: bool = False) -> bytes:
    if arg_val:
        return arg_val.encode("utf-8")
    env_val = os.environ.get(env_var)
    if env_val:
        return env_val.encode("utf-8")
    pw = getpass.getpass(prompt)
    if confirm:
        pw2 = getpass.getpass("Confirm passphrase: ")
        if pw != pw2:
            raise ValueError("Passphrases do not match.")
    if not pw:
        raise ValueError("Passphrase cannot be empty.")
    return pw.encode("utf-8")


def cmd_init_keys(args: argparse.Namespace, paths: GatePaths) -> int:
    ensure_directories(paths)
    if (paths.gate_private_key.exists() or paths.admin_private_key.exists()) and not args.force:
        print("Keys already exist. Pass --force to overwrite.", file=sys.stderr)
        return 1

    gate_pw = _resolve_passphrase(
        args.gate_passphrase,
        "GATE_KEY_PASSPHRASE",
        "Enter passphrase for gate_private.pem: ",
        confirm=args.gate_passphrase is None and "GATE_KEY_PASSPHRASE" not in os.environ,
    )
    admin_pw = _resolve_passphrase(
        args.admin_passphrase,
        "ADMIN_KEY_PASSPHRASE",
        "Enter passphrase for admin_private.pem: ",
        confirm=args.admin_passphrase is None and "ADMIN_KEY_PASSPHRASE" not in os.environ,
    )

    generate_ed25519_keypair(
        paths.admin_private_key,
        paths.admin_public_key,
        passphrase=admin_pw,
        require_passphrase=True,
    )
    generate_ed25519_keypair(
        paths.gate_private_key,
        paths.gate_public_key,
        passphrase=gate_pw,
        require_passphrase=True,
    )
    print(f"Generated Admin keys: {paths.admin_private_key} / {paths.admin_public_key}")
    print(f"Generated Gate keys:  {paths.gate_private_key} / {paths.gate_public_key}")
    return 0


def cmd_sign_policy(args: argparse.Namespace, paths: GatePaths) -> int:
    admin_pw = _resolve_passphrase(
        args.admin_passphrase,
        "ADMIN_KEY_PASSPHRASE",
        "Enter passphrase for admin_private.pem: ",
    )
    digest = sign_file_sha256(
        paths.policy_path,
        paths.admin_private_key,
        admin_pw,
        paths.policy_sig_path,
    )
    print(f"Signed {paths.policy_path.name} -> {paths.policy_sig_path.name} (sha256={digest})")
    return 0


def _start_gate(args: argparse.Namespace, paths: GatePaths) -> SanitizationGate:
    gate_pw = _resolve_passphrase(
        args.gate_passphrase,
        "GATE_KEY_PASSPHRASE",
        "Enter passphrase to unlock gate_private.pem: ",
    )
    return SanitizationGate(
        paths=paths,
        gate_passphrase=gate_pw,
        strict_flatten_override=bool(args.strict_flatten),
    )


def cmd_scan_once(args: argparse.Namespace, paths: GatePaths) -> int:
    gate = _start_gate(args, paths)
    try:
        outcomes = gate.scan_existing()
        for o in outcomes:
            print(f"[{o.status}] {o.filename} {f'({o.reason})' if o.reason else ''}")
        return 0
    finally:
        gate.shutdown()


def cmd_run(args: argparse.Namespace, paths: GatePaths) -> int:
    gate = _start_gate(args, paths)
    watcher = GateWatcher(gate)
    stop_flag = False

    def _handle_sig(_signum: int, _frame: object) -> None:
        nonlocal stop_flag
        stop_flag = True

    signal.signal(signal.SIGINT, _handle_sig)
    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, _handle_sig)

    watcher.start()
    print(f"Air-Gap Gate active. Monitoring: {paths.untrusted_in}")
    print("Press Ctrl+C to stop.")
    try:
        while not stop_flag:
            time.sleep(0.5)
    finally:
        watcher.stop()
    return 0


def main() -> int:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )
    parser = argparse.ArgumentParser(description="Air-Gapped File Sanitization & Signing Gate")
    parser.add_argument("--base-dir", default=".", help="Project base directory")
    parser.add_argument(
        "--no-auto-install",
        action="store_true",
        help="Disable automatic pip installation of missing requirements",
    )
    sub = parser.add_subparsers(dest="command", required=False)

    p_init = sub.add_parser("init-keys", help="Generate Admin and Gate Ed25519 keypairs")
    p_init.add_argument("--gate-passphrase", default=None)
    p_init.add_argument("--admin-passphrase", default=None)
    p_init.add_argument("--force", action="store_true")

    p_sign = sub.add_parser("sign-policy", help="Sign policy.json with admin_private.pem")
    p_sign.add_argument("--admin-passphrase", default=None)

    p_run = sub.add_parser("run", help="Run live watchdog sanitization gate")
    p_run.add_argument("--gate-passphrase", default=None)
    p_run.add_argument("--strict-flatten", action="store_true")

    p_scan = sub.add_parser("scan-once", help="Process files in untrusted_in/ once and exit")
    p_scan.add_argument("--gate-passphrase", default=None)
    p_scan.add_argument("--strict-flatten", action="store_true")

    args = parser.parse_args()
    paths = GatePaths.from_base(Path(args.base_dir))

    if args.command is None:
        from src.gate.ui import GateConsoleUI

        # Keep background INFO logs from breaking Rich live panels in interactive mode
        logging.getLogger().setLevel(logging.WARNING)
        return GateConsoleUI(paths).run_menu()

    try:
        if args.command == "init-keys":
            return cmd_init_keys(args, paths)
        if args.command == "sign-policy":
            return cmd_sign_policy(args, paths)
        if args.command == "scan-once":
            return cmd_scan_once(args, paths)
        if args.command == "run":
            return cmd_run(args, paths)
    except (PolicyError, ValueError) as exc:
        print(f"ERROR (Fail-Closed): {exc}", file=sys.stderr)
        return 2
    return 1


if __name__ == "__main__":
    sys.exit(main())
