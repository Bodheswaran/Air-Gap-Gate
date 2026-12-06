"""
Stage 2 Static Triage Engine:
- Default-deny extension + raw magic-byte dual validation
- Double-extension spoofing detection (.pdf.exe, .exe.pdf)
- 64 KB streaming SHA-256 + Shannon entropy + PDF %%EOF trailing data detection
- Offline YARA rule scanning (supports both yara-x and yara-python)
- Safe XML/JSON structural pre-check (defusedxml)
"""

from __future__ import annotations

import json
import math
import sys
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

from defusedxml import DefusedXmlException
import defusedxml.ElementTree as DefusedET

# Optional YARA backends: prefer yara-python if available, fall back to yara-x
_yara_import_errors: List[str] = []
try:
    import yara as _yara_legacy  # type: ignore
except Exception as _exc:
    _yara_legacy = None
    _yara_import_errors.append(f"yara: {_exc}")

try:
    import yara_x as _yara_x  # type: ignore
except Exception as _exc:
    _yara_x = None
    _yara_import_errors.append(f"yara_x: {_exc}")

HEADER_CAPTURE_BYTES = 4096
YARA_STREAM_WINDOW_BYTES = 1024 * 1024  # 1 MB window for >50 MB files
YARA_STREAM_OVERLAP_BYTES = 4096

# Dangerous magic headers blocked unconditionally inside Tier 1/2 files
DANGEROUS_MAGIC_HEADERS: List[Tuple[bytes, str]] = [
    (b"MZ", "PE/MZ Executable"),
    (b"\x7fELF", "ELF Executable"),
    (b"\xfe\xed\xfa\xce", "Mach-O Executable (32-bit)"),
    (b"\xfe\xed\xfa\xcf", "Mach-O Executable (64-bit)"),
    (b"\xcf\xfa\xed\xfe", "Mach-O Executable (64-bit LE)"),
    (b"\xce\xfa\xed\xfe", "Mach-O Executable (32-bit LE)"),
    (b"\xca\xfe\xba\xbe", "Mach-O Universal Binary"),
    (b"\x4c\x00\x00\x00\x01\x14\x02\x00", "Windows Shortcut (.lnk)"),
    (b"#!", "Shebang Script"),
]

# YARA rules that always force immediate quarantine vs rules disarmed by Stage 3 CDR
DISARMABLE_YARA_RULES: Set[str] = {
    "PDF_Embedded_JavaScript_Or_Action",
    "Office_VBA_Macro_Indicator",
}

OOXML_EXPECTED_PREFIXES: Dict[str, str] = {
    ".docx": "word/",
    ".xlsx": "xl/",
    ".pptx": "ppt/",
}


@dataclass
class TriageResult:
    decision: str  # "CDR_SIGN" | "INSPECT_SIGN" | "QUARANTINE"
    tier: str      # "TIER_1" | "TIER_2" | "TIER_3"
    extension: str
    file_size: int
    original_sha256: str
    detected_magic: str
    entropy: float
    yara_matches: List[str] = field(default_factory=list)
    mitre_ids: List[str] = field(default_factory=list)
    flags: List[str] = field(default_factory=list)
    reasons: List[str] = field(default_factory=list)
    trailing_eof_bytes: int = 0
    risk_score: str = "Low"


class YaraScanner:
    """Offline YARA compiler/scanner supporting yara-python and yara-x."""

    def __init__(self, rules_path: Path) -> None:
        self.rules_path = rules_path
        self._backend: str = "none"
        self._compiled: Any = None
        if not rules_path.exists():
            raise FileNotFoundError(f"YARA rules file missing: {rules_path}")

        source = rules_path.read_text(encoding="utf-8")
        if _yara_legacy is not None:
            self._compiled = _yara_legacy.compile(source=source)
            self._backend = "yara-python"
        elif _yara_x is not None:
            self._compiled = _yara_x.compile(source)
            self._backend = "yara-x"
        else:
            details = "; ".join(_yara_import_errors)
            raise RuntimeError(
                f"Neither yara-python nor yara-x is installed in {sys.executable} ({details}). "
                f"Run: \"{sys.executable}\" -m pip install yara-x"
            )

    def _extract_from_bytes(self, data: bytes) -> List[Tuple[str, Dict[str, Any]]]:
        hits: List[Tuple[str, Dict[str, Any]]] = []
        if self._backend == "yara-python":
            for match in self._compiled.match(data=data):
                hits.append((match.rule, dict(getattr(match, "meta", {}) or {})))
        elif self._backend == "yara-x":
            res = self._compiled.scan(data)
            for match in res.matching_rules:
                meta = dict(match.metadata)
                hits.append((match.identifier, meta))
        return hits

    def scan_file(self, file_path: Path, stream_threshold: int) -> List[Tuple[str, Dict[str, Any]]]:
        """Scan file in one pass for normal files or sliding overlapping windows for >50 MB."""
        size = file_path.stat().st_size
        if size <= stream_threshold:
            return self._extract_from_bytes(file_path.read_bytes())

        seen: Dict[str, Dict[str, Any]] = {}
        overlap = b""
        with open(file_path, "rb") as handle:
            while True:
                chunk = handle.read(YARA_STREAM_WINDOW_BYTES)
                if not chunk:
                    break
                window = overlap + chunk
                for rule_id, meta in self._extract_from_bytes(window):
                    seen[rule_id] = meta
                overlap = window[-YARA_STREAM_OVERLAP_BYTES:]
        return list(seen.items())


def detect_magic_type(header: bytes, file_path: Path) -> str:
    """Identify raw magic-byte file type from header bytes (and ISO offset if applicable)."""
    for sig, label in DANGEROUS_MAGIC_HEADERS:
        if header.startswith(sig):
            return label

    if header.startswith(b"%PDF-"):
        return "PDF Document"
    if header.startswith(b"\x89PNG\r\n\x1a\n"):
        return "PNG Image"
    if header.startswith(b"\xff\xd8\xff"):
        return "JPEG Image"
    if header.startswith((b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")):
        return "ZIP/OOXML Archive"

    # Check ISO-9660 signature at offset 0x8001
    try:
        if file_path.stat().st_size >= 0x8006:
            with open(file_path, "rb") as handle:
                handle.seek(0x8001)
                if handle.read(5) == b"CD001":
                    return "ISO-9660 Disc Image"
    except OSError:
        pass

    # Heuristic check for UTF-8/ASCII text vs unknown binary
    if b"\x00" not in header:
        try:
            header.decode("utf-8", errors="strict")
            return "UTF-8 Text"
        except UnicodeDecodeError:
            # Header might end mid-multibyte UTF-8 sequence; try ignore on tail up to 3 bytes
            try:
                header[:-3].decode("utf-8", errors="strict")
                return "UTF-8 Text"
            except UnicodeDecodeError:
                pass
    elif header.startswith((b"\xff\xfe", b"\xfe\xff")):
        return "UTF-16 Text"

    return "Unknown Binary"


def _streaming_metrics(
    file_path: Path,
    chunk_size: int,
    check_pdf_eof: bool,
) -> Tuple[int, str, bytes, float, int]:
    """
    Single-pass 64 KB streaming scan returning:
    (file_size, sha256_hex, header_4kb, shannon_entropy, pdf_trailing_eof_bytes)
    """
    import hashlib

    hasher = hashlib.sha256()
    counts = [0] * 256
    total_bytes = 0
    header = bytearray()

    last_eof_end: Optional[int] = None
    overlap = b""
    marker = b"%%EOF"
    non_ws_after_last_eof = 0

    with open(file_path, "rb") as handle:
        while True:
            chunk = handle.read(chunk_size)
            if not chunk:
                break
            chunk_len = len(chunk)
            if len(header) < HEADER_CAPTURE_BYTES:
                need = HEADER_CAPTURE_BYTES - len(header)
                header.extend(chunk[:need])

            hasher.update(chunk)
            for b in chunk:
                counts[b] += 1

            if check_pdf_eof:
                search_buf = overlap + chunk
                base_offset = total_bytes - len(overlap)
                idx = search_buf.rfind(marker)
                if idx != -1:
                    last_eof_end = base_offset + idx + len(marker)
                    tail = search_buf[idx + len(marker) :]
                    non_ws_after_last_eof = len(tail.strip(b" \t\r\n\x00"))
                elif last_eof_end is not None:
                    non_ws_after_last_eof += len(chunk.strip(b" \t\r\n\x00"))
                overlap = search_buf[-(len(marker) - 1) :] if len(search_buf) >= len(marker) - 1 else search_buf

            total_bytes += chunk_len

    entropy = 0.0
    if total_bytes > 0:
        for count in counts:
            if count:
                p = count / total_bytes
                entropy -= p * math.log2(p)

    trailing_bytes = 0
    if check_pdf_eof:
        if last_eof_end is None:
            trailing_bytes = -1  # Missing %%EOF marker entirely
        else:
            trailing_bytes = non_ws_after_last_eof

    return total_bytes, hasher.hexdigest(), bytes(header), round(entropy, 4), trailing_bytes


def _validate_ooxml_structure(file_path: Path, ext: str) -> Tuple[bool, str]:
    """Verify OOXML ZIP container contains [Content_Types].xml and expected root folder."""
    expected_prefix = OOXML_EXPECTED_PREFIXES[ext]
    try:
        with zipfile.ZipFile(file_path, "r") as zf:
            names = zf.namelist()
            if "[Content_Types].xml" not in names:
                return False, "Missing [Content_Types].xml in OOXML container"
            if not any(n.startswith(expected_prefix) for n in names):
                return False, f"Missing '{expected_prefix}' directory for {ext}"
        return True, "Valid OOXML structure"
    except Exception as exc:
        return False, f"Corrupt OOXML ZIP container: {exc}"


def _validate_tier2_structure(file_path: Path, ext: str, file_size: int, stream_threshold: int) -> Tuple[bool, str]:
    """Validate Tier 2 structured formats (JSON, XML via defusedxml, UTF-8 text/CSV)."""
    if ext == ".json":
        if file_size > stream_threshold:
            return True, "Large JSON skipped full DOM parse"
        try:
            json.loads(file_path.read_text(encoding="utf-8"))
            return True, "Valid JSON"
        except Exception as exc:
            return False, f"Invalid JSON structure: {exc}"

    if ext == ".xml":
        try:
            DefusedET.parse(str(file_path))
            return True, "Valid safe XML (defusedxml)"
        except DefusedXmlException as exc:
            return False, f"Blocked unsafe XML (XXE/Entity Bomb): {exc}"
        except Exception as exc:
            return False, f"Malformed XML: {exc}"

    return True, "Valid text/CSV"


def _expected_magic_matches(ext: str, detected_magic: str) -> bool:
    if ext == ".pdf":
        return detected_magic == "PDF Document"
    if ext == ".png":
        return detected_magic == "PNG Image"
    if ext in (".jpg", ".jpeg"):
        return detected_magic == "JPEG Image"
    if ext in (".docx", ".xlsx", ".pptx", ".zip"):
        return detected_magic == "ZIP/OOXML Archive"
    if ext in (".txt", ".csv", ".json", ".xml"):
        return detected_magic in ("UTF-8 Text", "UTF-16 Text")
    return False


def triage_file(
    file_path: Path,
    policy: Dict[str, Any],
    yara_scanner: Optional[YaraScanner] = None,
    post_cdr_check: bool = False,
) -> TriageResult:
    """
    Execute Stage 2 static triage on a staged file.
    Fail-Closed: any mismatch, Tier 3 extension, dangerous magic, or fatal YARA hit -> QUARANTINE.
    """
    tiers = policy["tiers"]
    limits = policy["limits"]
    tier1_exts = set(tiers["tier1_cdr_and_sign"])
    tier2_exts = set(tiers["tier2_inspect_and_sign"])
    tier3_exts = set(tiers["tier3_auto_quarantine"])

    chunk_size = int(limits["stream_chunk_bytes"])
    stream_threshold = int(limits["stream_threshold_bytes"])
    tier1_max_bytes = int(limits["tier1_max_bytes"])
    max_entropy = float(limits.get("max_entropy_threshold", 7.95))

    ext = file_path.suffix.lower()
    all_suffixes = [s.lower() for s in file_path.suffixes]

    file_size, sha256_hex, header, entropy, trailing_eof = _streaming_metrics(
        file_path,
        chunk_size=chunk_size,
        check_pdf_eof=(ext == ".pdf"),
    )
    detected_magic = detect_magic_type(header, file_path)

    flags: List[str] = []
    reasons: List[str] = []
    mitre_ids: Set[str] = set()
    yara_matches: List[str] = []

    # 1. Double-extension / Tier 3 extension check
    if ext in tier3_exts:
        return TriageResult(
            decision="QUARANTINE",
            tier="TIER_3",
            extension=ext,
            file_size=file_size,
            original_sha256=sha256_hex,
            detected_magic=detected_magic,
            entropy=entropy,
            mitre_ids=["T1036.007"] if len(all_suffixes) > 1 else ["T1204.002"],
            flags=["tier3_blocked_extension"] + (["spoofed_double_extension"] if len(all_suffixes) > 1 else []),
            reasons=[f"Extension '{ext}' is in Tier 3 auto-quarantine list"],
            risk_score="High",
        )

    if any(s in tier3_exts for s in all_suffixes[:-1]):
        return TriageResult(
            decision="QUARANTINE",
            tier="TIER_3",
            extension=ext,
            file_size=file_size,
            original_sha256=sha256_hex,
            detected_magic=detected_magic,
            entropy=entropy,
            mitre_ids=["T1036.007"],
            flags=["spoofed_double_extension"],
            reasons=[f"Dangerous intermediate extension detected in filename: {file_path.name}"],
            risk_score="High",
        )

    # 2. Default-Deny allow-list classification
    if ext in tier1_exts:
        tier = "TIER_1"
    elif ext in tier2_exts:
        tier = "TIER_2"
    else:
        return TriageResult(
            decision="QUARANTINE",
            tier="TIER_3",
            extension=ext,
            file_size=file_size,
            original_sha256=sha256_hex,
            detected_magic=detected_magic,
            entropy=entropy,
            flags=["unrecognized_extension"],
            reasons=[f"Default-Deny: extension '{ext or '(none)'}' is not allow-listed"],
            risk_score="Medium",
        )

    # 3. Empty file / size ceiling check
    if file_size == 0:
        return TriageResult(
            decision="QUARANTINE",
            tier=tier,
            extension=ext,
            file_size=file_size,
            original_sha256=sha256_hex,
            detected_magic=detected_magic,
            entropy=entropy,
            flags=["empty_file"],
            reasons=["Zero-byte file rejected (Fail-Closed)"],
            risk_score="Low",
        )

    if tier == "TIER_1" and file_size > tier1_max_bytes:
        return TriageResult(
            decision="QUARANTINE",
            tier=tier,
            extension=ext,
            file_size=file_size,
            original_sha256=sha256_hex,
            detected_magic=detected_magic,
            entropy=entropy,
            flags=["tier1_size_exceeded"],
            reasons=[f"File size ({file_size} B) exceeds Tier 1 max ({tier1_max_bytes} B)"],
            risk_score="Medium",
        )

    # 4. Raw Magic-Byte verification (Extension vs Magic mismatch)
    if not _expected_magic_matches(ext, detected_magic):
        return TriageResult(
            decision="QUARANTINE",
            tier=tier,
            extension=ext,
            file_size=file_size,
            original_sha256=sha256_hex,
            detected_magic=detected_magic,
            entropy=entropy,
            mitre_ids=["T1036.007"],
            flags=["magic_extension_mismatch"],
            reasons=[f"Extension '{ext}' does not match detected magic '{detected_magic}'"],
            risk_score="High",
        )

    # 5. OOXML / Tier 2 structural check
    if ext in OOXML_EXPECTED_PREFIXES:
        ok_oo, msg_oo = _validate_ooxml_structure(file_path, ext)
        if not ok_oo:
            return TriageResult(
                decision="QUARANTINE",
                tier=tier,
                extension=ext,
                file_size=file_size,
                original_sha256=sha256_hex,
                detected_magic=detected_magic,
                entropy=entropy,
                flags=["invalid_ooxml_structure"],
                reasons=[msg_oo],
                risk_score="High",
            )

    if tier == "TIER_2":
        ok_t2, msg_t2 = _validate_tier2_structure(file_path, ext, file_size, stream_threshold)
        if not ok_t2:
            mitre = ["T1203"] if "XXE" in msg_t2 or "Entity" in msg_t2 else []
            return TriageResult(
                decision="QUARANTINE",
                tier=tier,
                extension=ext,
                file_size=file_size,
                original_sha256=sha256_hex,
                detected_magic=detected_magic,
                entropy=entropy,
                mitre_ids=mitre,
                flags=["invalid_tier2_structure"],
                reasons=[msg_t2],
                risk_score="High",
            )

    # 6. PDF %%EOF trailing polyglot detection
    if ext == ".pdf":
        if trailing_eof == -1:
            flags.append("missing_pdf_eof")
            reasons.append("PDF missing %%EOF marker")
        elif trailing_eof > 0:
            flags.append("trailing_eof_data")
            mitre_ids.add("T1027")
            reasons.append(f"Detected {trailing_eof} trailing non-whitespace bytes after %%EOF")
            if post_cdr_check:
                return TriageResult(
                    decision="QUARANTINE",
                    tier=tier,
                    extension=ext,
                    file_size=file_size,
                    original_sha256=sha256_hex,
                    detected_magic=detected_magic,
                    entropy=entropy,
                    mitre_ids=sorted(mitre_ids),
                    flags=flags,
                    reasons=reasons,
                    trailing_eof_bytes=trailing_eof,
                    risk_score="High",
                )

    # 7. High-entropy flag (note: compressed formats like PNG/JPG/ZIP/OOXML naturally have high entropy)
    if ext in (".txt", ".csv", ".json", ".xml") and entropy > max_entropy:
        flags.append("high_entropy_text")
        mitre_ids.add("T1027")
        reasons.append(f"Abnormally high Shannon entropy ({entropy}) for text format")
        return TriageResult(
            decision="QUARANTINE",
            tier=tier,
            extension=ext,
            file_size=file_size,
            original_sha256=sha256_hex,
            detected_magic=detected_magic,
            entropy=entropy,
            mitre_ids=sorted(mitre_ids),
            flags=flags,
            reasons=reasons,
            risk_score="High",
        )

    # 8. Local YARA scan
    fatal_yara_hit = False
    if yara_scanner is not None:
        hits = yara_scanner.scan_file(file_path, stream_threshold=stream_threshold)
        for rule_id, meta in hits:
            yara_matches.append(rule_id)
            mitre_tag = meta.get("mitre_attack")
            if mitre_tag:
                mitre_ids.add(str(mitre_tag))
            reasons.append(f"YARA match: {rule_id}")

            # On post-CDR check or Tier 2, ANY YARA match is fatal.
            # On pre-CDR Tier 1, non-disarmable rules (e.g. Embedded PE) are immediately fatal.
            if post_cdr_check or tier == "TIER_2" or rule_id not in DISARMABLE_YARA_RULES:
                fatal_yara_hit = True

    if fatal_yara_hit and policy["yara"].get("quarantine_on_match", True):
        return TriageResult(
            decision="QUARANTINE",
            tier=tier,
            extension=ext,
            file_size=file_size,
            original_sha256=sha256_hex,
            detected_magic=detected_magic,
            entropy=entropy,
            yara_matches=yara_matches,
            mitre_ids=sorted(mitre_ids),
            flags=flags + ["yara_quarantine"],
            reasons=reasons,
            trailing_eof_bytes=max(0, trailing_eof),
            risk_score="High",
        )

    risk_score = "Low"
    if yara_matches or "trailing_eof_data" in flags or "missing_pdf_eof" in flags:
        risk_score = "Medium"

    decision = "CDR_SIGN" if tier == "TIER_1" else "INSPECT_SIGN"
    return TriageResult(
        decision=decision,
        tier=tier,
        extension=ext,
        file_size=file_size,
        original_sha256=sha256_hex,
        detected_magic=detected_magic,
        entropy=entropy,
        yara_matches=yara_matches,
        mitre_ids=sorted(mitre_ids),
        flags=flags,
        reasons=reasons,
        trailing_eof_bytes=max(0, trailing_eof),
        risk_score=risk_score,
    )
