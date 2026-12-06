<div align="center">

# 🛡️ Air-Gap Gate

### Offline, Fail-Closed Content Disarm & Reconstruction (CDR) & Ed25519 Cryptographic File Transfer Gateway

[![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?style=for-the-badge&logo=python&logoColor=white)](https://www.python.org/)
[![Mode](https://img.shields.io/badge/Operation-100%25%20Offline%20%2F%20Air--Gapped-0F172A?style=for-the-badge)](#architecture)
[![Crypto](https://img.shields.io/badge/Trust%20Boundary-Ed25519%20Signed-10B981?style=for-the-badge)](#feature-matrix)
[![MITRE](https://img.shields.io/badge/Audit%20Logs-MITRE%20ATT%26CK-DC2626?style=for-the-badge)](#vm-lab-validation--screenshots)
[![License](https://img.shields.io/badge/License-GPLv3-blue?style=for-the-badge)](LICENSE)

[Architecture](#-architecture) • [Features](#-feature-matrix) • [Quick Start](#-quick-start) • [VM Lab Proof](#-vm-lab-validation--screenshots) • [Enterprise Scaling](#-enterprise-deployment--scaling) • [Security](SECURITY.md)

</div>

---

## 🧭 Architecture

**Air-Gap Gate** is an offline, cross-platform (Windows & Linux) **Fail-Closed** file sanitization gateway. Untrusted files entering via drop-boxes, USB kiosks, or browser downloads are validated against a cryptographically signed admin policy, scanned with YARA and magic-byte rules, stripped and rebuilt inside a 15-second isolated subprocess sandbox, and sealed with an **Ed25519** detached signature before release.

If **any** threat, crash, policy violation, or timeout occurs at any stage, the file never vanishes and is never released—it is routed directly to **`quarantine/`** with a MITRE ATT&CK–mapped JSON audit receipt.

<div align="center">
  <img src="doc/images/workflow_diagram.png" alt="Air-Gap Gate Fail-Closed CDR Workflow" width="100%" />
  <p><em>End-to-end 6-stage fail-closed pipeline with shared Quarantine bus and receiver-side Ed25519 verification.</em></p>
</div>

---

## ⚙️ Feature Matrix

| Capability | Implementation | Security Guarantee |
| :--- | :--- | :--- |
| **5-Stage Fail-Closed CDR** | Isolated 15s subprocess sandbox (`src/gate/`) | Magic-byte validation, YARA scanning, active content stripping, pixel/PDF reconstruction, and post-build integrity testing. |
| **Cryptographic Policy** | `policy.json` + `policy.json.sig` (Ed25519) | Prevents silent tampering with scan rules, size limits, or archive nesting thresholds. |
| **Asymmetric Trust Boundary** | `gate_private.pem` (Gate) vs `gate_public.pem` (Receiver) | Receivers verify `<file>.sig` offline via `verify.py` or Option `[4]` before opening any transferred file. |
| **MITRE ATT&CK Auditing** | Per-file `*_report.json` receipts | Maps blocked threats to `T1036` (Masquerading), `T1027` (Obfuscated Files), and `T1499` (DoS / Archive Bombs). |
| **Enterprise & Workstation Modes** | Multi-channel watchdogs + optional `Downloads` / NTFS Mark of the Web | Supports centralized air-gap drop-boxes (`untrusted_in/`) as well as bounded `ThreadPoolExecutor` scaling. |

---

## 🚀 Quick Start

### 1. Launch the Operator Console (Single Command)
`gate.py` automatically checks for missing packages in `requirements.txt` (preferring a local `wheels/` folder for offline air-gapped hosts) and launches the interactive dashboard:

```bash
python gate.py
```

> **Locked-down / Offline Hosts:** Pass `--no-auto-install` (or set `GATE_NO_AUTO_INSTALL=1`) to disable automatic `pip` invocation.

<details>
<summary><strong>📋 Click to view Interactive Operator Menu Options ([1]–[7])</strong></summary>

```text
[1] Start Live Gate Watchdog    — Real-time monitoring of enabled channels (& Downloads if Workstation Mode is ON)
[2] Scan & Sanitize Once        — Process existing files across enabled enterprise channels with audit summary
[3] Toggle PDF Strict Flatten   — Switch between vector/text-preserving CDR and rasterized PDF flattening
[4] Verify Receiver File        — Public-key-only Ed25519 verification against <file>.sig
[5] Admin Setup (Keys & Policy) — Generate Ed25519 keys & sign policy.json in one step
[6] View Recent Audit Reports   — Inspect *_report.json receipts, Channel, MITRE ATT&CK tags & risk scores
[7] Enterprise Channels/Scaling — Manage ingress channels, ThreadPoolExecutor quotas & Workstation Mode
```

<div align="center">
  <img src="doc/images/interface.png" alt="Air-Gap Gate Operator Console" width="85%" />
</div>

</details>

<details>
<summary><strong>⚡ Click to view Headless / CLI Automation & Pytest Commands</strong></summary>

For scripted workflows, CI pipelines, or headless servers:

```bash
# 1. Generate Ed25519 keypairs & sign policy.json
python gate.py init-keys
python gate.py sign-policy

# 2. Run live watchdog or one-shot batch scan
python gate.py run
python gate.py scan-once

# 3. Standalone receiver-side verification (public key only)
python verify.py trusted_out/document.pdf --pubkey keys/gate_public.pem

# 4. Run automated attack & pipeline test suite
python -m pytest -v
```

</details>

---

## 🧪 VM Lab Validation & Screenshots

Validated end-to-end across an isolated attack/defense lab environment testing spoofed payloads, trailing-byte injection, archive bombs, and post-transfer file tampering.

<details open>
<summary><strong>🛡️ Live Watchdog & Threat Detection Proof</strong></summary>

| Stage / Test Case | Visual Evidence |
| :--- | :--- |
| **Live Gate Watchdog Processing** | <img src="doc/images/Live_Gate_Process.png" alt="Live Gate Process" width="100%" /> |
| **Malware & Spoofed Payload Blocked** | <img src="doc/images/Malware_Detection.png" alt="Malware Detection" width="100%" /> |

</details>

<details>
<summary><strong>🔐 Ed25519 Signature Verification & Tamper Rejection Proof</strong></summary>

| Verification Scenario | Visual Evidence |
| :--- | :--- |
| **Valid Signature (`gate_public.pem`)** | <img src="doc/images/Key_Verification.png" alt="Valid Signature Verification" width="100%" /> |
| **Tampered File Rejected (Fail-Closed)** | <img src="doc/images/Failed_File_Verification.png" alt="Failed File Verification" width="100%" /> |
| **MITRE ATT&CK Audit Log Inspection** | <img src="doc/images/File_Log_Verification.png" alt="Audit Log Verification" width="100%" /> |

</details>

---

## 🏢 Enterprise Deployment & Scaling

<details>
<summary><strong>Click to expand Enterprise Channels, ThreadPool Scaling & Offline Packaging</strong></summary>

* **Bounded Concurrency & Quotas:** Configure `ThreadPoolExecutor` worker counts, queue limits, and disk quotas directly via Option `[7]`.
* **Air-Gapped Dependency Packaging:** Pre-download wheels on a staging machine (`pip download -r requirements.txt -d wheels/`) and transfer the `wheels/` directory to the offline host.
* **Zero-Trust Folder Separation:** Apply write-only permissions on `untrusted_in/` for ingress kiosks and read-only permissions on `trusted_out/` for internal receivers.

<div align="center">
  <img src="doc/images/Scaling_Value_Of_the_Project.png" alt="Enterprise Channels and Scaling Configuration" width="85%" />
</div>

</details>

---

## ❓ FAQ

<details>
<summary><strong>Why is the source code public? Doesn't that weaken security?</strong></summary>

No. Following **Kerckhoffs's Principle**, a security system should remain secure even if everything about the system except the secret keys is public knowledge. All cryptographic trust in Air-Gap Gate relies on protecting your locally generated `gate_private.pem` and `admin_vault/` keys—which are strictly excluded from version control via `.gitignore`.

</details>

<details>
<summary><strong>I downloaded a file in Chrome/Edge and it didn't scan—why?</strong></summary>

By default, Air-Gap Gate monitors the centralized drop-box folder (`untrusted_in/`). To scan browser downloads directly on a single PC, either point your browser's download path to `untrusted_in/` or enable **Workstation Mode** inside Option `[7]` to monitor your `Downloads` folder with Windows Mark of the Web (`Zone.Identifier`) detection.

</details>

---

## 📄 Security & License

* See **[SECURITY.md](SECURITY.md)** for the full threat model, key-handling guidelines, and trust boundary details.
* Released under the **GNU General Public License v3.0** — see **[LICENSE](LICENSE)** for details.
