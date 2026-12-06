"""End-to-end automated security & pipeline tests for Air-Gapped File Sanitization & Signing Gate."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

import pytest
from PIL import Image
from pypdf import PdfReader

from src.gate.config import GatePaths, ensure_directories
from src.gate.crypto import CryptoError, generate_ed25519_keypair, load_private_key, sign_file_sha256
from src.gate.pipeline import GateWatcher, SanitizationGate
from src.gate.policy import PolicyError
from tests.generate_payloads import (
    create_clean_pdf,
    create_docx_with_macro_and_external_link,
    create_image_with_exif_and_appended_bytes,
    create_mini_zip_bomb_nested,
    create_mini_zip_bomb_size,
    create_pdf_with_js_and_eof,
    create_spoofed_pdf_exe,
    create_valid_pdf_with_trailing_eof,
    create_xxe_xml,
    create_zip_slip_archive,
    create_zip_symlink_archive,
    tamper_one_byte,
    tamper_policy_json,
)
from verify import verify_artifact

GATE_PW = b"test-gate-passphrase-!@#"
ADMIN_PW = b"test-admin-passphrase-!@#"
REPO_ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture(autouse=True)
def _disable_desktop_popups(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GATE_DISABLE_NOTIFICATIONS", "1")


@pytest.fixture()
def gate_env(tmp_path: Path) -> tuple[GatePaths, SanitizationGate]:
    paths = GatePaths.from_base(tmp_path)
    ensure_directories(paths)

    # Copy policy.json and rules/gate_rules.yar into isolated tmp workspace
    shutil.copy2(REPO_ROOT / "policy.json", paths.policy_path)
    shutil.copy2(REPO_ROOT / "rules" / "gate_rules.yar", paths.rules_dir / "gate_rules.yar")

    # Also ensure src package is importable when subprocess runs with cwd=tmp_path
    # by setting PYTHONPATH or running from REPO_ROOT? Wait: subprocess uses cwd=self.paths.base_dir!
    # Let's link/copy src into tmp_path OR add REPO_ROOT to PYTHONPATH in env!
    os.environ["PYTHONPATH"] = str(REPO_ROOT)

    generate_ed25519_keypair(paths.admin_private_key, paths.admin_public_key, passphrase=ADMIN_PW)
    generate_ed25519_keypair(paths.gate_private_key, paths.gate_public_key, passphrase=GATE_PW)
    sign_file_sha256(paths.policy_path, paths.admin_private_key, ADMIN_PW, paths.policy_sig_path)

    gate = SanitizationGate(paths=paths, gate_passphrase=GATE_PW)
    yield paths, gate
    gate.shutdown()


def test_1_spoofed_pdf_exe_quarantined(gate_env: tuple[GatePaths, SanitizationGate]) -> None:
    paths, gate = gate_env
    payload = create_spoofed_pdf_exe(paths.untrusted_in / "invoice.pdf.exe")
    outcome = gate.process_file(payload)

    assert outcome.status == "QUARANTINED"
    assert outcome.quarantine_path is not None and outcome.quarantine_path.exists()
    assert not payload.exists()
    assert not (paths.trusted_out / "invoice.pdf.exe").exists()

    report = json.loads(outcome.report_path.read_text(encoding="utf-8"))
    assert report["status"] == "QUARANTINED"
    assert "T1036.007" in report["mitre_attack_ids"]
    assert report["risk_score"] == "High"


def test_magic_spoofed_mz_named_pdf_quarantined(gate_env: tuple[GatePaths, SanitizationGate]) -> None:
    paths, gate = gate_env
    payload = create_spoofed_pdf_exe(paths.untrusted_in / "disguised.pdf")
    outcome = gate.process_file(payload)
    assert outcome.status == "QUARANTINED"


def test_2_pdf_js_and_trailing_eof_sanitized_and_signed(gate_env: tuple[GatePaths, SanitizationGate]) -> None:
    paths, gate = gate_env
    payload = create_pdf_with_js_and_eof(paths.untrusted_in / "malicious_js_eof.pdf")
    outcome = gate.process_file(payload)

    assert outcome.status == "CLEAN_SIGNED"
    assert outcome.output_path is not None and outcome.output_path.exists()
    assert outcome.sig_path is not None and outcome.sig_path.exists()

    # Verify trailing bytes & JS removed
    raw_out = outcome.output_path.read_bytes()
    assert b"SIMULATED_TRAILING_POLYGLOT" not in raw_out
    assert b"SIMULATED_SAFE_PDF_JS" not in raw_out
    eof_idx = raw_out.rfind(b"%%EOF")
    assert eof_idx != -1
    assert raw_out[eof_idx + 5 :].strip(b" \t\r\n\x00") == b""

    # Verify report metadata
    report = json.loads(outcome.report_path.read_text(encoding="utf-8"))
    assert report["original_sha256"] != report["new_sha256"]
    assert "T1059.007" in report["mitre_attack_ids"]
    assert "T1027" in report["mitre_attack_ids"]
    assert report["vault_backup_path"] is not None and Path(report["vault_backup_path"]).exists()

    # Verify receiver-side signature passes
    ok, _ = verify_artifact(outcome.output_path, outcome.sig_path, paths.gate_public_key)
    assert ok


def test_2b_pdf_strict_flatten_mode(gate_env: tuple[GatePaths, SanitizationGate]) -> None:
    paths, _ = gate_env
    flat_gate = SanitizationGate(paths=paths, gate_passphrase=GATE_PW, strict_flatten_override=True)
    try:
        payload = create_pdf_with_js_and_eof(paths.untrusted_in / "flatten_me.pdf")
        outcome = flat_gate.process_file(payload)
        assert outcome.status == "CLEAN_SIGNED"
        report = json.loads(outcome.report_path.read_text(encoding="utf-8"))
        assert "pdf_strict_flatten_rasterized" in report["stripped_elements"]
        reader = PdfReader(str(outcome.output_path))
        assert len(reader.pages) == 1
    finally:
        flat_gate.shutdown()


def test_3_image_exif_and_appended_bytes_stripped(gate_env: tuple[GatePaths, SanitizationGate]) -> None:
    paths, gate = gate_env
    payload = create_image_with_exif_and_appended_bytes(paths.untrusted_in / "photo_exif.jpg")
    outcome = gate.process_file(payload)

    assert outcome.status == "CLEAN_SIGNED"
    assert outcome.output_path is not None
    raw_out = outcome.output_path.read_bytes()
    assert b"APPENDED_STEGANO_OR_POLYGLOT_BYTES" not in raw_out

    with Image.open(outcome.output_path) as clean_img:
        assert len(clean_img.getexif()) == 0
        assert clean_img.size == (64, 64)

    report = json.loads(outcome.report_path.read_text(encoding="utf-8"))
    assert any("exif_metadata" in s for s in report["stripped_elements"])
    assert any("appended_trailing_bytes" in s for s in report["stripped_elements"])

    ok, _ = verify_artifact(outcome.output_path, outcome.sig_path, paths.gate_public_key)
    assert ok


def test_4a_zip_slip_quarantined(gate_env: tuple[GatePaths, SanitizationGate]) -> None:
    paths, gate = gate_env
    payload = create_zip_slip_archive(paths.untrusted_in / "zip_slip.zip")
    outcome = gate.process_file(payload)
    assert outcome.status == "QUARANTINED"
    assert "Zip Slip" in outcome.reason
    assert "{" not in outcome.reason
    report = json.loads(outcome.report_path.read_text(encoding="utf-8"))
    assert "T1027" in report["mitre_attack_ids"]


def test_4b_zip_symlink_quarantined(gate_env: tuple[GatePaths, SanitizationGate]) -> None:
    paths, gate = gate_env
    payload = create_zip_symlink_archive(paths.untrusted_in / "zip_symlink.zip")
    outcome = gate.process_file(payload)
    assert outcome.status == "QUARANTINED"
    assert "Symlink" in outcome.reason
    assert "{" not in outcome.reason


def test_4c_zip_bomb_nested_depth_quarantined(gate_env: tuple[GatePaths, SanitizationGate]) -> None:
    paths, gate = gate_env
    payload = create_mini_zip_bomb_nested(paths.untrusted_in / "zip_bomb_nested.zip", depth=4)
    outcome = gate.process_file(payload)
    assert outcome.status == "QUARANTINED"
    assert outcome.reason.startswith("UnsafeZipError:")
    assert "nesting depth" in outcome.reason.lower()
    assert "{" not in outcome.reason
    report = json.loads(outcome.report_path.read_text(encoding="utf-8"))
    assert "T1499" in report["mitre_attack_ids"]
    assert "T1027" in report["mitre_attack_ids"]


def test_4d_zip_bomb_505mb_stream_quarantined(gate_env: tuple[GatePaths, SanitizationGate]) -> None:
    paths, gate = gate_env
    payload = create_mini_zip_bomb_size(paths.untrusted_in / "zip_bomb_size.zip", uncompressed_mb=505)
    outcome = gate.process_file(payload)
    assert outcome.status == "QUARANTINED"
    assert "bomb" in outcome.reason.lower() or "exceeds" in outcome.reason.lower()
    assert "{" not in outcome.reason
    report = json.loads(outcome.report_path.read_text(encoding="utf-8"))
    assert "T1499" in report["mitre_attack_ids"]


def test_5_tampered_sig_and_tampered_file_blocked_by_verifier(
    gate_env: tuple[GatePaths, SanitizationGate],
) -> None:
    paths, gate = gate_env
    payload = create_clean_pdf(paths.untrusted_in / "clean_sample.pdf")
    outcome = gate.process_file(payload)
    assert outcome.status == "CLEAN_SIGNED"

    # Verify CLI succeeds before tampering
    res_ok = subprocess.run(
        [sys.executable, str(REPO_ROOT / "verify.py"), str(outcome.output_path), "--pubkey", str(paths.gate_public_key)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert res_ok.returncode == 0

    # 1-byte tamper of .sig
    sig_copy = paths.trusted_out / "tampered.sig"
    shutil.copy2(outcome.sig_path, sig_copy)
    tamper_one_byte(sig_copy)
    ok_sig, _ = verify_artifact(outcome.output_path, sig_copy, paths.gate_public_key)
    assert not ok_sig

    # 1-byte tamper of sanitized file -> verify.py CLI exits non-zero
    tamper_one_byte(outcome.output_path)
    res_bad = subprocess.run(
        [sys.executable, str(REPO_ROOT / "verify.py"), str(outcome.output_path), "--pubkey", str(paths.gate_public_key)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert res_bad.returncode == 1


def test_5b_tampered_policy_refuses_startup(gate_env: tuple[GatePaths, SanitizationGate]) -> None:
    paths, _ = gate_env
    tamper_policy_json(paths.policy_path)
    with pytest.raises(PolicyError, match="Fail-Closed"):
        SanitizationGate(paths=paths, gate_passphrase=GATE_PW)


def test_xxe_xml_blocked_by_defusedxml(gate_env: tuple[GatePaths, SanitizationGate]) -> None:
    paths, gate = gate_env
    payload = create_xxe_xml(paths.untrusted_in / "xxe_bomb.xml")
    outcome = gate.process_file(payload)
    assert outcome.status == "QUARANTINED"


def test_office_docx_strips_vba_and_external_links(gate_env: tuple[GatePaths, SanitizationGate]) -> None:
    paths, gate = gate_env
    payload = create_docx_with_macro_and_external_link(paths.untrusted_in / "macro_report.docx")
    outcome = gate.process_file(payload)

    assert outcome.status == "CLEAN_SIGNED"
    report = json.loads(outcome.report_path.read_text(encoding="utf-8"))
    assert "T1059.005" in report["mitre_attack_ids"]
    assert any("vbaProject.bin" in s for s in report["stripped_elements"])
    assert any("external_link" in s for s in report["stripped_elements"])

    ok, _ = verify_artifact(outcome.output_path, outcome.sig_path, paths.gate_public_key)
    assert ok


def test_partial_downloads_ignored_and_private_key_requires_passphrase(
    gate_env: tuple[GatePaths, SanitizationGate],
) -> None:
    paths, gate = gate_env
    partial = paths.untrusted_in / "download.pdf.crdownload"
    partial.write_bytes(b"%PDF-1.4 partial")
    outcome = gate.process_file(partial)
    assert outcome.status == "SKIPPED"
    assert partial.exists()

    with pytest.raises(CryptoError):
        load_private_key(paths.gate_private_key, b"wrong-passphrase")


def test_watchdog_live_ingestion(gate_env: tuple[GatePaths, SanitizationGate]) -> None:
    paths, gate = gate_env
    watcher = GateWatcher(gate)
    watcher.start()
    try:
        create_clean_pdf(paths.untrusted_in / "live_watched.pdf")
        deadline = time.time() + 10.0
        expected = paths.trusted_out / "live_watched.pdf"
        while time.time() < deadline and not (expected.exists() and (paths.trusted_out / "live_watched.pdf.sig").exists()):
            time.sleep(0.1)
        assert expected.exists()
        assert (paths.trusted_out / "live_watched.pdf.sig").exists()
        assert (paths.trusted_out / "live_watched.pdf_report.json").exists()
    finally:
        watcher.stop()


def test_image_decompression_bomb_warning_is_fatal(
    gate_env: tuple[GatePaths, SanitizationGate],
) -> None:
    paths, gate = gate_env
    # Lower policy pixel ceiling and re-sign policy to verify DecompressionBombWarning -> QUARANTINED
    policy = json.loads(paths.policy_path.read_text(encoding="utf-8"))
    policy["limits"]["max_image_pixels"] = 1000
    paths.policy_path.write_text(json.dumps(policy, indent=2), encoding="utf-8")
    sign_file_sha256(paths.policy_path, paths.admin_private_key, ADMIN_PW, paths.policy_sig_path)

    strict_gate = SanitizationGate(paths=paths, gate_passphrase=GATE_PW)
    try:
        # 64x64 = 4096 pixels > 1000 limit triggers Pillow DecompressionBombWarning as fatal error
        payload = create_image_with_exif_and_appended_bytes(paths.untrusted_in / "bomb_img.jpg")
        outcome = strict_gate.process_file(payload)
        assert outcome.status == "QUARANTINED"
    finally:
        strict_gate.shutdown()


def test_cdr_subprocess_timeout_fail_closed(
    gate_env: tuple[GatePaths, SanitizationGate],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    paths, gate = gate_env

    def _simulate_timeout(*args: object, **kwargs: object) -> dict:
        raise subprocess.TimeoutExpired(cmd="cdr_worker", timeout=15)

    monkeypatch.setattr(gate, "_run_isolated_worker", _simulate_timeout)
    payload = create_clean_pdf(paths.untrusted_in / "timeout_test.pdf")
    outcome = gate.process_file(payload)

    assert outcome.status == "QUARANTINED"
    assert "timed out" in outcome.reason.lower()


def test_single_command_interactive_ui_menu(
    gate_env: tuple[GatePaths, SanitizationGate],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from io import StringIO
    from rich.console import Console
    from src.gate.ui import GateConsoleUI

    paths, _ = gate_env
    create_clean_pdf(paths.untrusted_in / "ui_sample.pdf")

    monkeypatch.setenv("GATE_KEY_PASSPHRASE", GATE_PW.decode("utf-8"))
    # Simulate user selecting: 3 (Toggle Strict Flatten), 2 (Scan Once), 6 (View Reports), 0 (Exit)
    inputs = iter(["3", "2", "6", "0"])
    monkeypatch.setattr("rich.prompt.Prompt.ask", lambda *a, **kw: next(inputs))

    buf = StringIO()
    console = Console(file=buf, force_terminal=False, width=120)
    ui = GateConsoleUI(paths=paths, console=console)
    rc = ui.run_menu()

    assert rc == 0
    assert (paths.trusted_out / "ui_sample.pdf").exists()
    assert (paths.trusted_out / "ui_sample.pdf.sig").exists()
    output_text = buf.getvalue()
    assert "Operator Control Menu" in output_text
    assert "CLEAN & SIGNED" in output_text


def test_bootstrap_auto_install_and_offline_wheels(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from types import SimpleNamespace
    from src.gate import bootstrap

    req = tmp_path / "requirements.txt"
    req.write_text("rich>=13.0.0\n", encoding="utf-8")

    # 1. All installed -> zero pip calls
    called_cmds: list[list[str]] = []

    def _fake_run(cmd: list[str], check: bool = False) -> SimpleNamespace:
        called_cmds.append(cmd)
        return SimpleNamespace(returncode=0)

    monkeypatch.setattr(bootstrap.subprocess, "run", _fake_run)
    installed_now = bootstrap.ensure_requirements(req, wheels_dir=tmp_path / "wheels")
    assert installed_now is False
    assert called_cmds == []

    # 2. Missing package -> triggers pip install -r requirements.txt, and offline wheels/ when present
    state = {"calls": 0}

    def _fake_missing(*args: object, **kwargs: object) -> list[str]:
        state["calls"] += 1
        return ["fake_pkg"] if state["calls"] == 1 else []

    monkeypatch.setattr(bootstrap, "find_missing_modules", _fake_missing)
    wheels = tmp_path / "wheels"
    wheels.mkdir()
    (wheels / "fake_pkg-1.0-py3-none-any.whl").write_bytes(b"")

    installed_now = bootstrap.ensure_requirements(req, wheels_dir=wheels, auto_install=True)
    assert installed_now is True
    assert "--no-index" in called_cmds[0]
    assert "--find-links" in called_cmds[0]

    # 3. Disabled auto-install fails clearly when missing
    monkeypatch.setattr(bootstrap, "find_missing_modules", lambda *a, **k: ["fake_pkg"])
    with pytest.raises(RuntimeError, match="auto-install is disabled"):
        bootstrap.ensure_requirements(req, auto_install=False)


def test_eicar_yara_rule_compiles_and_matches(gate_env: tuple[GatePaths, SanitizationGate]) -> None:
    _, gate = gate_env
    eicar_bytes = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-" + b"STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    hits = gate.yara_scanner._extract_from_bytes(eicar_bytes)
    rule_ids = [r for r, _ in hits]
    assert "EICAR_Test_File" in rule_ids


def test_valid_pdf_trailing_eof_sanitized_and_verified(gate_env: tuple[GatePaths, SanitizationGate]) -> None:
    paths, gate = gate_env
    payload = create_valid_pdf_with_trailing_eof(paths.untrusted_in / "valid_eof_polyglot.pdf")
    outcome = gate.process_file(payload)

    assert outcome.status == "CLEAN_SIGNED"
    assert outcome.output_path is not None and outcome.output_path.exists()
    assert b"APPENDED_POLYGLOT_BYTES_AFTER_EOF" not in outcome.output_path.read_bytes()

    report = json.loads(outcome.report_path.read_text(encoding="utf-8"))
    assert "T1027" in report["mitre_attack_ids"]
    assert report["ingress_channel"] == "default"
    assert report["motw_detected"] is False
    assert any("trailing_eof_data" in s for s in report["stripped_elements"])

    ok, _ = verify_artifact(outcome.output_path, outcome.sig_path, paths.gate_public_key)
    assert ok


def test_tampered_enterprise_or_workstation_policy_blocked(
    gate_env: tuple[GatePaths, SanitizationGate],
) -> None:
    paths, _ = gate_env
    policy = json.loads(paths.policy_path.read_text(encoding="utf-8"))
    policy["workstation_mode"]["enabled"] = True
    policy["scaling"]["max_workers"] = 16
    paths.policy_path.write_text(json.dumps(policy, indent=2), encoding="utf-8")

    with pytest.raises(PolicyError, match="Fail-Closed"):
        SanitizationGate(paths=paths, gate_passphrase=GATE_PW)


def test_enterprise_multi_channel_concurrent_and_quotas(
    gate_env: tuple[GatePaths, SanitizationGate],
) -> None:
    paths, _ = gate_env
    policy = json.loads(paths.policy_path.read_text(encoding="utf-8"))
    policy["scaling"]["max_workers"] = 2
    policy["scaling"]["max_queue_size"] = 20
    policy["ingress_channels"].append(
        {
            "name": "usb_kiosk",
            "in_dir": "untrusted_in/usb_kiosk",
            "out_dir": "trusted_out/usb_kiosk",
            "strict_flatten": True,
            "max_file_size_mb": 1,
            "enabled": True,
        }
    )
    paths.policy_path.write_text(json.dumps(policy, indent=2), encoding="utf-8")
    sign_file_sha256(paths.policy_path, paths.admin_private_key, ADMIN_PW, paths.policy_sig_path)

    multi_gate = SanitizationGate(paths=paths, gate_passphrase=GATE_PW)
    watcher = GateWatcher(multi_gate)
    watcher.start()
    try:
        create_clean_pdf(paths.untrusted_in / "ch_default.pdf")
        create_clean_pdf(paths.untrusted_in / "usb_kiosk" / "ch_usb.pdf")

        out_def = paths.trusted_out / "ch_default.pdf"
        out_usb = paths.trusted_out / "usb_kiosk" / "ch_usb.pdf"
        deadline = time.time() + 15.0
        while time.time() < deadline and not (
            out_def.exists()
            and (paths.trusted_out / "ch_default.pdf.sig").exists()
            and out_usb.exists()
            and (paths.trusted_out / "usb_kiosk" / "ch_usb.pdf.sig").exists()
        ):
            time.sleep(0.1)

        assert out_def.exists()
        assert out_usb.exists()

        rep_def = json.loads((paths.trusted_out / "ch_default.pdf_report.json").read_text(encoding="utf-8"))
        rep_usb = json.loads((paths.trusted_out / "usb_kiosk" / "ch_usb.pdf_report.json").read_text(encoding="utf-8"))
        assert rep_def["ingress_channel"] == "default"
        assert rep_usb["ingress_channel"] == "usb_kiosk"
        assert "pdf_strict_flatten_rasterized" in rep_usb["stripped_elements"]

        # Oversized file (> 1 MB max_file_size_mb on usb_kiosk) -> immediate quarantine
        oversized = paths.untrusted_in / "usb_kiosk" / "too_big.txt"
        oversized.write_bytes(b"A" * (1024 * 1024 + 4096))
        usb_ch = next(c for c in multi_gate.channels if c.name == "usb_kiosk")
        q_outcome = multi_gate.process_file(oversized, channel=usb_ch)
        assert q_outcome.status == "QUARANTINED"
        assert "exceeds channel 'usb_kiosk' limit" in q_outcome.reason
    finally:
        watcher.stop()


def test_quarantine_disk_quota_pauses_ingestion(
    gate_env: tuple[GatePaths, SanitizationGate],
) -> None:
    paths, _ = gate_env
    policy = json.loads(paths.policy_path.read_text(encoding="utf-8"))
    policy["scaling"]["max_quarantine_mb"] = 1
    paths.policy_path.write_text(json.dumps(policy, indent=2), encoding="utf-8")
    sign_file_sha256(paths.policy_path, paths.admin_private_key, ADMIN_PW, paths.policy_sig_path)

    # Pre-fill quarantine/ with 1.1 MB
    (paths.quarantine / "existing_quarantined.bin").write_bytes(b"Q" * (1024 * 1024 + 102400))

    q_gate = SanitizationGate(paths=paths, gate_passphrase=GATE_PW)
    try:
        sample = create_clean_pdf(paths.untrusted_in / "paused_by_quota.pdf")
        outcome = q_gate.process_file(sample)
        assert outcome.status == "PAUSED"
        assert "quota exceeded" in outcome.reason.lower()
        assert sample.exists()  # Left untouched while paused
    finally:
        q_gate.shutdown()


def test_option_7_ui_adds_channel_and_toggles_workstation(
    gate_env: tuple[GatePaths, SanitizationGate],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from io import StringIO
    from rich.console import Console
    from src.gate.ui import GateConsoleUI

    paths, _ = gate_env
    monkeypatch.setenv("GATE_KEY_PASSPHRASE", GATE_PW.decode("utf-8"))
    monkeypatch.setenv("ADMIN_KEY_PASSPHRASE", ADMIN_PW.decode("utf-8"))

    # Menu flow: [7] Enterprise Channels -> [1] Add usb_kiosk -> [4] Toggle Workstation Mode ON -> [0] Back -> [0] Exit
    prompt_answers = iter([
        "7",          # Main menu: Option 7
        "1",          # Submenu: Add channel
        "usb_kiosk",  # Channel name
        "untrusted_in/usb_kiosk",
        "trusted_out/usb_kiosk",
        "4",          # Submenu: Toggle Workstation Mode
        "0",          # Submenu: Back
        "0",          # Main menu: Exit
    ])
    confirm_answers = iter([
        True,  # strict_flatten for usb_kiosk
        True,  # Confirm Workstation Mode warning
    ])
    int_answers = iter([25])  # max_file_size_mb

    monkeypatch.setattr("rich.prompt.Prompt.ask", lambda *a, **kw: next(prompt_answers))
    monkeypatch.setattr("rich.prompt.Confirm.ask", lambda *a, **kw: next(confirm_answers))
    monkeypatch.setattr("rich.prompt.IntPrompt.ask", lambda *a, **kw: next(int_answers))

    buf = StringIO()
    console = Console(file=buf, force_terminal=False, width=120)
    ui = GateConsoleUI(paths=paths, console=console)
    rc = ui.run_menu()
    assert rc == 0

    out_txt = buf.getvalue()
    assert "Workstation Mode: OFF" in out_txt
    assert "Workstation Mode (Convenience Only)" in out_txt
    assert "Workstation Mode: ON" in out_txt

    updated = json.loads(paths.policy_path.read_text(encoding="utf-8"))
    assert updated["workstation_mode"]["enabled"] is True
    assert any(c["name"] == "usb_kiosk" and c["strict_flatten"] is True for c in updated["ingress_channels"])


def test_workstation_mode_motw_and_filtering(
    gate_env: tuple[GatePaths, SanitizationGate],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    paths, _ = gate_env
    fake_home = tmp_path / "fake_home"
    downloads_dir = fake_home / "Downloads"
    downloads_dir.mkdir(parents=True)
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: fake_home))

    policy = json.loads(paths.policy_path.read_text(encoding="utf-8"))
    policy["workstation_mode"]["enabled"] = True
    paths.policy_path.write_text(json.dumps(policy, indent=2), encoding="utf-8")
    sign_file_sha256(paths.policy_path, paths.admin_private_key, ADMIN_PW, paths.policy_sig_path)

    wm_gate = SanitizationGate(paths=paths, gate_passphrase=GATE_PW)
    try:
        wm_ch = next(c for c in wm_gate.channels if c.name == "workstation_downloads")

        # 1. Local file without Zone.Identifier -> safely skipped on Windows
        local_txt = downloads_dir / "my_local_notes.txt"
        local_txt.write_text("local notes", encoding="utf-8")
        if sys.platform == "win32":
            res_local = wm_gate.process_file(local_txt, channel=wm_ch)
            assert res_local.status == "SKIPPED"
            assert local_txt.exists()

        # 2. Unsupported file (.mp4) -> safely ignored even with MOTW
        video_file = downloads_dir / "movie.mp4"
        video_file.write_bytes(b"FAKE_MP4_DATA")
        if sys.platform == "win32":
            try:
                with open(f"{video_file}:Zone.Identifier", "w", encoding="utf-8") as ads:
                    ads.write("[ZoneTransfer]\r\nZoneId=3\r\n")
            except OSError:
                pass
        res_mp4 = wm_gate.process_file(video_file, channel=wm_ch)
        assert res_mp4.status == "SKIPPED"
        assert video_file.exists()

        # 3. Downloaded PDF with MOTW Zone.Identifier -> sanitized into Downloads/Verified/
        dl_pdf = create_valid_pdf_with_trailing_eof(downloads_dir / "browser_dl.pdf")
        ads_supported = True
        if sys.platform == "win32":
            try:
                with open(f"{dl_pdf}:Zone.Identifier", "w", encoding="utf-8") as ads:
                    ads.write("[ZoneTransfer]\r\nZoneId=3\r\n")
            except OSError:
                ads_supported = False

        res_pdf = wm_gate.process_file(dl_pdf, channel=wm_ch)
        assert res_pdf.status == "CLEAN_SIGNED"
        verified_out = downloads_dir / "Verified" / "browser_dl.pdf"
        assert verified_out.exists()
        assert (downloads_dir / "Verified" / "browser_dl.pdf.sig").exists()
        rep = json.loads((downloads_dir / "Verified" / "browser_dl.pdf_report.json").read_text(encoding="utf-8"))
        assert rep["ingress_channel"] == "workstation_downloads"
        if sys.platform == "win32" and ads_supported:
            assert rep["motw_detected"] is True

        # 4. File inside Downloads/Verified/ must be ignored to avoid infinite loops
        res_loop = wm_gate.process_file(verified_out, channel=wm_ch)
        assert res_loop.status == "SKIPPED"

        # 5. Non-Windows fallback check
        monkeypatch.setattr(sys, "platform", "linux")
        linux_pdf = create_clean_pdf(downloads_dir / "linux_dl.pdf")
        res_linux = wm_gate.process_file(linux_pdf, channel=wm_ch)
        assert res_linux.status == "CLEAN_SIGNED"
        assert res_linux.motw_detected is False
    finally:
        wm_gate.shutdown()






