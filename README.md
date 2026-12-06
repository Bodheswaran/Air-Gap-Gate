# Air-Gapped File Sanitization & Signing Gate

An offline, cross-platform (Windows & Linux) 5-stage **Fail-Closed** security gate that stages untrusted incoming files, enforces signed admin policies, scans with YARA & magic-byte checks, performs Content Disarm & Reconstruction (CDR) inside a 15-second isolated subprocess, signs clean artifacts with Ed25519, and verifies them on the receiver side before opening.

## Quickstart (Single Command Console)

### 1. Launch Immediately (Automatic Dependency Setup)
Run one command — `gate.py` automatically checks for missing packages in `requirements.txt` and installs them (preferring a local `wheels/` folder for offline air-gapped hosts, or `pip install -r requirements.txt`), then launches the colored, animated CMD dashboard with numbered options (`1`, `2`, `3`, ...), including one-step key generation & policy signing:
```bash
python gate.py
```
> Pass `--no-auto-install` (or set `GATE_NO_AUTO_INSTALL=1`) on locked-down hosts to disable automatic `pip` invocation.

Menu options inside `python gate.py`:
- **`[1]` Start Live Gate Watchdog** — Real-time monitoring of all enabled channels (& `Downloads` when Workstation Mode is ON)
- **`[2]` Scan & Sanitize Once** — Process existing files across enabled enterprise channels with colored audit summary
- **`[3]` Toggle PDF Strict Flatten** — Switch between vector/text-preserving CDR and rasterized PDF flatten
- **`[4]` Verify Receiver File** — Public-key-only Ed25519 verification against `<file>.sig`
- **`[5]` Admin Setup (Keys & Policy)** — Generate Ed25519 keys & sign `policy.json` in one step
- **`[6]` View Recent Audit Reports** — Inspect `*_report.json` receipts, `Channel`, MITRE ATT&CK tags & risk scores
- **`[7]` Enterprise Channels & Scaling** — Add/toggle ingress channels, adjust `ThreadPoolExecutor` / queue / disk quotas, and toggle **Workstation Mode** (auto-detect `Downloads` + NTFS Mark of the Web) with admin re-signing

### Optional Headless / Automation Subcommands
For scripted or CI usage, direct subcommands are also supported:
```bash
python gate.py init-keys
python gate.py sign-policy
python gate.py run
python gate.py scan-once
python verify.py trusted_out/document.pdf --pubkey keys/gate_public.pem
```

### Run Automated Attack & Pipeline Tests
```bash
python -m pytest -v
```
See [SECURITY.md](SECURITY.md) for the complete threat model and mitigations.
