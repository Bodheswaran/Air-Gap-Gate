"""
Stage 5 Standalone Receiver-Side Verifier (CLI & GUI):
- Uses ONLY the Gate Public Key (gate_public.pem); requires zero private keys.
- Computes streaming 64 KB SHA-256 and verifies the detached Ed25519 signature (<filename>.sig).
- Immediately blocks any 1-byte tampering of either the file or the .sig file.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib
import os
import site
import subprocess
import sys
from pathlib import Path
from typing import Tuple


def _ensure_cryptography(auto_install: bool = True) -> None:
    try:
        importlib.import_module("cryptography")
        return
    except Exception:
        pass
    if not auto_install or os.environ.get("GATE_NO_AUTO_INSTALL") == "1":
        raise RuntimeError(f"Missing 'cryptography' package in {sys.executable}. Run: pip install cryptography")
    print("[Verifier Bootstrap] Installing missing 'cryptography' package...")
    proc = subprocess.run([sys.executable, "-m", "pip", "install", "cryptography"], check=False)
    if proc.returncode != 0:
        raise RuntimeError(f"Failed to install 'cryptography' (exit code {proc.returncode}).")
    importlib.invalidate_caches()
    if site.ENABLE_USER_SITE:
        user_site = site.getusersitepackages()
        if user_site and os.path.isdir(user_site) and user_site not in sys.path:
            site.addsitedir(user_site)


if __name__ == "__main__":
    try:
        _ensure_cryptography(auto_install=("--no-auto-install" not in sys.argv))
    except Exception as _exc:
        print(f"ERROR (Bootstrap): {_exc}", file=sys.stderr)
        sys.exit(2)

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

CHUNK_SIZE = 65536
ED25519_SIG_LENGTH = 64


def compute_streaming_sha256(file_path: Path) -> str:
    hasher = hashlib.sha256()
    with open(file_path, "rb") as handle:
        while True:
            chunk = handle.read(CHUNK_SIZE)
            if not chunk:
                break
            hasher.update(chunk)
    return hasher.hexdigest()


def verify_artifact(
    file_path: Path,
    sig_path: Path,
    pubkey_path: Path,
) -> Tuple[bool, str]:
    """
    Verify `file_path` against `sig_path` using `pubkey_path`.
    Returns (True, sha256_hex) if authentic, else (False, failure_reason).
    """
    if not file_path.is_file():
        return False, f"File not found: {file_path}"
    if not sig_path.is_file():
        return False, f"Signature file not found: {sig_path}"
    if not pubkey_path.is_file():
        return False, f"Gate public key not found: {pubkey_path}"

    try:
        sig_bytes = sig_path.read_bytes()
    except OSError as exc:
        return False, f"Cannot read signature: {exc}"

    if len(sig_bytes) != ED25519_SIG_LENGTH:
        return False, (
            f"TAMPER / INVALID SIGNATURE: length is {len(sig_bytes)} bytes "
            f"(expected {ED25519_SIG_LENGTH})."
        )

    try:
        pub = serialization.load_pem_public_key(pubkey_path.read_bytes())
        if not isinstance(pub, Ed25519PublicKey):
            return False, "Public key is not an Ed25519 key."
        sha256_hex = compute_streaming_sha256(file_path)
        pub.verify(sig_bytes, bytes.fromhex(sha256_hex))
        return True, sha256_hex
    except InvalidSignature:
        return False, "VERIFICATION FAILED: 1-byte or greater tampering detected (invalid Ed25519 signature)."
    except Exception as exc:
        return False, f"Verification error: {exc}"


def open_verified_file(file_path: Path) -> None:
    """Open file using OS default handler ONLY after cryptographic verification passes."""
    if os.name == "nt":
        os.startfile(str(file_path))  # type: ignore[attr-defined]
    elif sys.platform == "darwin":
        subprocess.Popen(["open", str(file_path)])
    else:
        subprocess.Popen(["xdg-open", str(file_path)])


def launch_gui(default_pubkey: Path) -> int:
    """Launch lightweight Tkinter receiver verification GUI."""
    import tkinter as tk
    from tkinter import filedialog, messagebox

    root = tk.Tk()
    root.title("Air-Gap Gate — Receiver Verifier")
    root.geometry("560x260")
    root.resizable(False, False)

    file_var = tk.StringVar()
    sig_var = tk.StringVar()
    pub_var = tk.StringVar(value=str(default_pubkey))
    status_var = tk.StringVar(value="Select a sanitized file and click Verify.")

    def browse_file() -> None:
        chosen = filedialog.askopenfilename(title="Select Sanitized File")
        if chosen:
            file_var.set(chosen)
            auto_sig = Path(f"{chosen}.sig")
            if auto_sig.exists():
                sig_var.set(str(auto_sig))

    def browse_sig() -> None:
        chosen = filedialog.askopenfilename(title="Select .sig File")
        if chosen:
            sig_var.set(chosen)

    def browse_pub() -> None:
        chosen = filedialog.askopenfilename(title="Select gate_public.pem")
        if chosen:
            pub_var.set(chosen)

    def do_verify(open_after: bool = False) -> None:
        fpath = Path(file_var.get())
        spath = Path(sig_var.get()) if sig_var.get() else Path(f"{fpath}.sig")
        ppath = Path(pub_var.get())
        ok, detail = verify_artifact(fpath, spath, ppath)
        if ok:
            status_var.set(f"VALID (SHA-256: {detail[:24]}...)")
            if open_after:
                open_verified_file(fpath)
            else:
                messagebox.showinfo("Verified Authentic", f"Signature VALID!\n\nSHA-256:\n{detail}")
        else:
            status_var.set(f"BLOCKED: {detail}")
            messagebox.showerror("Verification Failed — BLOCKED", detail)

    pad = {"padx": 8, "pady": 6}
    tk.Label(root, text="File:").grid(row=0, column=0, sticky="e", **pad)
    tk.Entry(root, textvariable=file_var, width=50).grid(row=0, column=1, **pad)
    tk.Button(root, text="Browse", command=browse_file).grid(row=0, column=2, **pad)

    tk.Label(root, text="Signature (.sig):").grid(row=1, column=0, sticky="e", **pad)
    tk.Entry(root, textvariable=sig_var, width=50).grid(row=1, column=1, **pad)
    tk.Button(root, text="Browse", command=browse_sig).grid(row=1, column=2, **pad)

    tk.Label(root, text="Gate Public Key:").grid(row=2, column=0, sticky="e", **pad)
    tk.Entry(root, textvariable=pub_var, width=50).grid(row=2, column=1, **pad)
    tk.Button(root, text="Browse", command=browse_pub).grid(row=2, column=2, **pad)

    btn_frame = tk.Frame(root)
    btn_frame.grid(row=3, column=1, pady=12)
    tk.Button(btn_frame, text="Verify Signature", width=18, command=lambda: do_verify(False)).pack(side="left", padx=6)
    tk.Button(btn_frame, text="Verify & Open", width=18, command=lambda: do_verify(True)).pack(side="left", padx=6)

    tk.Label(root, textvariable=status_var, fg="#1f2937", wraplength=520).grid(
        row=4, column=0, columnspan=3, padx=10, pady=8
    )

    root.mainloop()
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Receiver-Side Ed25519 Signature Verifier (Public-Key Only)"
    )
    parser.add_argument("file", nargs="?", help="Sanitized file to verify")
    parser.add_argument("--sig", help="Detached .sig path (defaults to <file>.sig)")
    parser.add_argument("--pubkey", default="keys/gate_public.pem", help="Gate Ed25519 public key")
    parser.add_argument("--open", action="store_true", help="Open file only if signature is valid")
    parser.add_argument("--gui", action="store_true", help="Launch graphical verifier")
    parser.add_argument("--no-auto-install", action="store_true", help="Disable auto-install of cryptography")
    args = parser.parse_args()

    pubkey_path = Path(args.pubkey)

    if args.gui:
        return launch_gui(pubkey_path)

    if not args.file:
        parser.error("Provide a file path to verify, or pass --gui.")

    file_path = Path(args.file)
    sig_path = Path(args.sig) if args.sig else Path(f"{file_path}.sig")

    ok, detail = verify_artifact(file_path, sig_path, pubkey_path)
    if ok:
        print(f"VALID: {file_path.name} verified against {sig_path.name} (sha256={detail})")
        if args.open:
            open_verified_file(file_path)
        return 0

    print(f"BLOCKED: {detail}", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
