"""
Stdlib-only Dependency Bootstrapper for Air-Gapped File Sanitization & Signing Gate.

Runs BEFORE third-party imports in gate.py / verify.py:
- Verifies actual importability (not only find_spec) of all runtime packages.
- If all required packages are already importable, returns immediately (zero network/pip overhead).
- If packages are missing, automatically installs from local `wheels/` (offline) if present,
  or via `pip install -r requirements.txt` (unless disabled via `--no-auto-install` or
  `GATE_NO_AUTO_INSTALL=1`), and refreshes sys.path including user site-packages.
"""

from __future__ import annotations

import importlib
import os
import site
import subprocess
import sys
from pathlib import Path
from typing import List, Sequence, Tuple

# (import_module_name, package_label)
RUNTIME_MODULES: Sequence[Tuple[str, str]] = (
    ("watchdog", "watchdog"),
    ("cryptography", "cryptography"),
    ("defusedxml", "defusedxml"),
    ("PIL", "Pillow"),
    ("pypdf", "pypdf"),
    ("pymupdf", "PyMuPDF"),
    ("docx", "python-docx"),
    ("openpyxl", "openpyxl"),
    ("pptx", "python-pptx"),
    ("oletools", "oletools"),
    ("rich", "rich"),
)


def _can_import(mod_name: str) -> bool:
    try:
        importlib.import_module(mod_name)
        return True
    except Exception:
        return False


def _refresh_site_paths() -> None:
    """Ensure newly created user site-packages directory is on sys.path in the current process."""
    importlib.invalidate_caches()
    if site.ENABLE_USER_SITE:
        user_site = site.getusersitepackages()
        if user_site and os.path.isdir(user_site) and user_site not in sys.path:
            site.addsitedir(user_site)


def find_missing_modules(
    modules: Sequence[Tuple[str, str]] = RUNTIME_MODULES,
    check_yara: bool = True,
) -> List[str]:
    """Return human-readable package names for any missing or non-importable runtime modules."""
    missing: List[str] = []
    for mod_name, pkg_label in modules:
        if not _can_import(mod_name):
            missing.append(pkg_label)

    if check_yara:
        if not (_can_import("yara") or _can_import("yara_x")):
            missing.append("yara-x")

    return missing


def ensure_requirements(
    req_file: Path,
    wheels_dir: Path | None = None,
    auto_install: bool = True,
    modules: Sequence[Tuple[str, str]] = RUNTIME_MODULES,
    check_yara: bool = True,
) -> bool:
    """
    Ensure required Python dependencies are installed and importable.
    Returns True if an installation was performed, False if all deps were already present.
    """
    missing = find_missing_modules(modules=modules, check_yara=check_yara)
    if not missing:
        return False

    if not auto_install or os.environ.get("GATE_NO_AUTO_INSTALL") == "1":
        raise RuntimeError(
            f"Missing required Python packages ({', '.join(missing)}) for {sys.executable} "
            f"and auto-install is disabled. Run: {sys.executable} -m pip install -r {req_file}"
        )

    if not req_file.exists():
        raise FileNotFoundError(
            f"Missing packages ({', '.join(missing)}) and requirements file not found: {req_file}"
        )

    print(f"[Gate Bootstrap] Python: {sys.executable}")
    print(f"[Gate Bootstrap] Missing packages detected: {', '.join(missing)}")
    cmd = [sys.executable, "-m", "pip", "install"]

    offline_wheels = wheels_dir is not None and wheels_dir.is_dir() and any(wheels_dir.glob("*.whl"))
    if offline_wheels:
        print(f"[Gate Bootstrap] Installing offline from local wheels directory: {wheels_dir}")
        cmd.extend(["--no-index", "--find-links", str(wheels_dir)])
    else:
        print(f"[Gate Bootstrap] Downloading & installing dependencies from {req_file.name}...")

    cmd.extend(["-r", str(req_file)])

    proc = subprocess.run(cmd, check=False)
    if proc.returncode != 0:
        raise RuntimeError(
            f"Automatic dependency installation failed (exit code {proc.returncode}) for {sys.executable}. "
            f"Check network access or populate '{wheels_dir}' with offline wheels."
        )

    _refresh_site_paths()
    still_missing = find_missing_modules(modules=modules, check_yara=check_yara)

    # Fallback: if yara-x is still missing (e.g. legacy requirements or yara-python wheel missing), install yara-x directly
    if "yara-x" in still_missing and not offline_wheels:
        print("[Gate Bootstrap] Installing prebuilt 'yara-x' engine...")
        subprocess.run([sys.executable, "-m", "pip", "install", "yara-x>=1.0.0"], check=False)
        _refresh_site_paths()
        still_missing = find_missing_modules(modules=modules, check_yara=check_yara)

    if still_missing:
        raise RuntimeError(
            f"Dependencies still missing after pip install for {sys.executable}: {', '.join(still_missing)}"
        )

    print("[Gate Bootstrap] All dependencies installed successfully.")
    return True
