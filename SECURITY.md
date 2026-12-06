# Security Architecture & Threat Model — Air-Gapped File Sanitization & Signing Gate

## 1. Security Philosophy: Fail-Closed by Default
The **Air-Gapped File Sanitization & Signing Gate** operates under a strict **Zero-Trust, Fail-Closed** model:
- Any missing configuration, signature verification failure, unknown extension, magic-byte mismatch, parser exception, warning-as-error (e.g., decompression bomb), or subprocess timeout results in **immediate denial / quarantine** — never passthrough.
- No network calls are ever made at runtime; all YARA rules, cryptographic keys, magic-byte signatures, and sanitizers run 100% offline.

---

## 2. Threat Model & Mitigations (5-Stage Pipeline)

### Stage 1: Untrusted Ingestion & Atomic Staging
| Threat | Attack Vector | Mitigation |
|---|---|---|
| **TOCTOU (Time-of-Check to Time-of-Use)** | Attacker swaps or mutates a file in `untrusted_in/` between triage and CDR/signing. | **Atomic Staging:** Upon lock release, incoming files are atomically moved (`os.replace` / `shutil.move` into a private UUID directory `temp/<uuid>/`) before *any* byte is inspected or hashed. |
| **Partial / Locked Writes** | Processing incomplete browser downloads (`.crdownload`, `.part`, `.tmp`) or files still held open by writers. | **OS-native Watchdog + Lock Debounce:** Ignores partial download extensions and waits until file size stabilizes and exclusive read/rename access succeeds. |
| **Resource Starvation on Ingestion** | Flooding `untrusted_in/` stalls single-threaded watchers. | **Bounded Worker Pool:** Ingestion events enqueue staged paths into a `ThreadPoolExecutor` worker queue. |

### Stage 2: Signed Admin Policy & Static Triage
| Threat | Attack Vector | Mitigation |
|---|---|---|
| **Policy Tampering** | Attacker edits `policy.json` to allow `.exe` or disable CDR/limits. | **Ed25519 Policy Verification:** On startup (and before processing), `policy.json` is verified against `policy.json.sig` using the Admin Public Key (`admin_public.pem`). Verification failure aborts startup (Fail-Closed). |
| **Extension Spoofing / Masquerading** (`T1036.007`) | Renaming malware as `invoice.pdf.exe` or placing MZ/PE bytes inside a `.pdf` filename. | **Dual Validation (Default-Deny Allow-List):** Both the file extension (and multi-extension tail check) AND raw magic bytes (or UTF-8/structural text heuristics for Tier 2 text/JSON/XML) must match the approved tier. |
| **Memory Exhaustion (DoS)** | Submitting multi-GB files to OOM the gate during hashing/scanning. | **64 KB Chunked Streaming:** Files above `stream_threshold_bytes` (50 MB) use 64 KB chunked streaming for magic-byte inspection, SHA-256 hashing, and signature verification. |
| **Packed/Obfuscated & Polyglot Payloads** | High-entropy encrypted droppers, embedded PE/script indicators, or payloads appended after PDF `%%EOF`. | **Offline Triage:** Local YARA rule scanning (`yara-python` / `yara-x`), Shannon entropy calculation, and PDF trailing-bytes detection after the final `%%EOF` marker. |

### Stage 3: Isolated CDR Engine & Safe Parsers
| Threat | Attack Vector | Mitigation |
|---|---|---|
| **Parser RCE / Memory Corruption / Infinite Loop** | Malformed PDF/Image/Office files crashing or hanging the main gate process. | **Subprocess Isolation + 15s Timeout:** All parsing and CDR execute in a fresh disposable subprocess (`cdr_worker.py`) killed after **15 seconds**. Any non-zero exit or timeout routes the original file to `quarantine/`. |
| **XXE & Billion Laughs XML Bombs** (`T1203`) | Malicious `<!DOCTYPE>` / `<!ENTITY>` definitions inside `.xml` or OOXML (`.docx`, `.xlsx`, `.pptx`) internals. | **`defusedxml` Mandatory Parsing:** All XML and OOXML inner XML parts are parsed exclusively with `defusedxml`, blocking external entities and entity expansion. |
| **Image Decompression Bombs** | Crafted PNG/JPEG headers declaring multi-gigapixel dimensions to exhaust RAM. | **Strict Pixel Ceiling:** `PIL.Image.MAX_IMAGE_PIXELS` is enforced and `Image.DecompressionBombWarning` is promoted to a fatal Python error (`warnings.simplefilter('error', Image.DecompressionBombWarning)`). |
| **Zip Slip & Zip Bombs** | Archives containing `../../etc/cron.d/pwn` entries, symlinks, or nested 42.zip-style expansion bombs. | **Hardened Zip Validation (`safe_zip.py`):** Never calls `extractall()`. Resolves `os.path.realpath()` and verifies containment inside the target root, rejects symlinks (`0o120000` Unix mode), and enforces max 100 MB compressed, 500 MB uncompressed, and max nesting depth 3. |
| **Active Content & Metadata Leakage** (`T1059.005`, `T1059.007`) | Malicious PDF JavaScript/Launch actions, trailing `%%EOF` polyglots, EXIF payloads, Office VBA macros, or external template/relationship links. | **Content Disarm & Reconstruction (CDR):** Reconstructs clean files preserving original extension — PDFs strip `/JS`, `/JavaScript`, `/OpenAction`, `/AA`, `/Launch`, `/EmbeddedFiles`, and trailing `%%EOF` bytes (with optional Strict Rasterized Flatten mode); Images decode raw RGB/RGBA pixels and re-encode fresh images; Office docs strip `vbaProject.bin`, macro relationships, and external hyperlink/target links. |

### Stage 4: Cryptographic Signing, Audit Receipt & Alerts
| Threat | Attack Vector | Mitigation |
|---|---|---|
| **Signing Key Theft** | Unauthorized process or local user reads `gate_private.pem` to forge trusted signatures. | **Encrypted Key & Strict ACLs:** `gate_private.pem` is encrypted at rest with PKCS#8 passphrase protection (`BestAvailableEncryption`). File permissions are locked down (`chmod 600` on Linux; owner-only ACL via `icacls` on Windows), and `*.pem` is excluded in `.gitignore`. |
| **Post-CDR Tampering & Repudiation** | Modifying sanitized files in `trusted_out/` or erasing forensic evidence of what was stripped. | **Detached Ed25519 Signatures & Forensic Receipts:** Every clean file receives `<filename>.sig` (Ed25519 signature over the sanitized file's SHA-256 digest) and `<filename>_report.json` (hashes, magic type, stripped elements, MITRE ATT&CK IDs, risk score, timestamp). Originals are optionally preserved in `admin_vault/`, and quarantined events trigger an OS desktop alert. |

### Stage 5: Receiver-Side Verifier
| Threat | Attack Vector | Mitigation |
|---|---|---|
| **Air-Gap Transfer Tampering** | USB/cross-domain media corruption or covert 1-byte modification of clean files or `.sig` files before opening. | **Standalone Public-Key Verification (`verify.py`):** Uses **only** `gate_public.pem` (zero private keys on the receiver side) to compute streaming SHA-256 and verify the detached Ed25519 signature, immediately rejecting any 1-byte discrepancy. |

---

## 3. Residual Risks & Operational Assumptions
- **Passphrase Handling:** In automated daemon mode, the `gate_private.pem` passphrase should be supplied via a secure environment variable (`GATE_KEY_PASSPHRASE`) or interactive prompt rather than hardcoded on disk.
- **Admin Key Separation:** The Admin Private Key (`admin_private.pem`) used to sign `policy.json` MUST be stored offline outside the gate host; only `admin_public.pem` belongs on the gate.
- **Strict Flatten Trade-off:** Enabling `pdf_strict_flatten` rasterizes PDF pages into clean images wrapped in a new PDF, removing text selectability in exchange for maximum defense against zero-day PDF parser exploits.
