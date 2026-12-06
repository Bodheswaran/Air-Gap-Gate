"""
Automated Safe Attack Payload Generator for Air-Gapped File Sanitization & Signing Gate.

Generates harmless, deterministic simulated attack fixtures for all 5 required threat scenarios:
1. Spoofed .pdf.exe (and MZ-masqueraded .pdf)
2. PDF with dummy JavaScript (/JS) + trailing polyglot data after %%EOF
3. Image (JPEG) with EXIF metadata + appended trailing bytes
4. Safe Zip Slip path-traversal archive & mini zip bombs (depth-4 & 505 MB stream)
5. Helpers for 1-byte tampering of .sig files and policy.json, plus XXE XML & macro DOCX
"""

from __future__ import annotations

import io
import json
import stat
import zipfile
from pathlib import Path
from typing import Dict

import docx
from PIL import Image
from pypdf import PdfWriter


def create_clean_pdf(out_path: Path) -> Path:
    writer = PdfWriter()
    writer.add_blank_page(width=612, height=792)
    with open(out_path, "wb") as handle:
        writer.write(handle)
    return out_path


def create_spoofed_pdf_exe(out_path: Path) -> Path:
    """Payload 1: Spoofed .pdf.exe carrying benign dummy MZ/PE header bytes."""
    dummy_pe = b"MZ" + (b"\x90" * 58) + b"\x40\x00\x00\x00" + b"PE\x00\x00" + b"SIMULATED_SAFE_PE_PAYLOAD"
    out_path.write_bytes(dummy_pe)
    return out_path


def create_pdf_with_js_and_eof(out_path: Path) -> Path:
    """Payload 2: Valid PDF containing dummy JavaScript + trailing polyglot bytes after %%EOF."""
    writer = PdfWriter()
    writer.add_blank_page(width=612, height=792)
    writer.add_js("app.alert('SIMULATED_SAFE_PDF_JS');")
    with open(out_path, "wb") as handle:
        writer.write(handle)

    with open(out_path, "ab") as handle:
        handle.write(b"\nSIMULATED_TRAILING_POLYGLOT_AFTER_EOF_12345\n")
    return out_path


def create_valid_pdf_with_trailing_eof(out_path: Path) -> Path:
    """Valid PDF with proper startxref + trailing data appended after %%EOF (no JS)."""
    writer = PdfWriter()
    writer.add_blank_page(width=612, height=792)
    with open(out_path, "wb") as handle:
        writer.write(handle)
    with open(out_path, "ab") as handle:
        handle.write(b"\nAPPENDED_POLYGLOT_BYTES_AFTER_EOF\n")
    return out_path


def create_eicar_test_file(out_path: Path) -> Path:
    """Harmless standard EICAR test string file for YARA verification."""
    part1 = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-"
    part2 = "STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    out_path.write_text(part1 + part2, encoding="ascii")
    return out_path


def create_image_with_exif_and_appended_bytes(out_path: Path) -> Path:
    """Payload 3: JPEG image containing EXIF metadata tags + appended bytes after EOI."""
    img = Image.new("RGB", (64, 64), color=(30, 120, 200))
    exif = img.getexif()
    exif[0x010E] = "SIMULATED_EXIF_PAYLOAD_TAG"
    exif[0x0131] = "SimulatedEditor 1.0"
    img.save(out_path, format="JPEG", exif=exif.tobytes())

    with open(out_path, "ab") as handle:
        handle.write(b"APPENDED_STEGANO_OR_POLYGLOT_BYTES_999")
    return out_path


def create_zip_slip_archive(out_path: Path) -> Path:
    """Payload 4a: Safe ZIP containing a Zip Slip path-traversal entry (../../)."""
    with zipfile.ZipFile(out_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("../../escaped_zip_slip_test.txt", b"SIMULATED_ZIP_SLIP")
    return out_path


def create_zip_symlink_archive(out_path: Path) -> Path:
    """Payload 4b: ZIP containing a Unix symlink entry."""
    with zipfile.ZipFile(out_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        info = zipfile.ZipInfo("evil_link.txt")
        info.create_system = 3  # Unix
        info.external_attr = (stat.S_IFLNK | 0o777) << 16
        zf.writestr(info, b"/etc/passwd")
    return out_path


def create_mini_zip_bomb_nested(out_path: Path, depth: int = 4) -> Path:
    """Payload 4c: Nested ZIP bomb exceeding max nesting depth of 3."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("core.txt", b"A" * 4096)

    for lvl in range(depth - 1):
        outer = io.BytesIO()
        with zipfile.ZipFile(outer, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr(f"layer_{lvl}.zip", buf.getvalue())
        buf = outer

    out_path.write_bytes(buf.getvalue())
    return out_path


def create_mini_zip_bomb_size(out_path: Path, uncompressed_mb: int = 505) -> Path:
    """Payload 4d: Streams >500 MB of zeros into a tiny ~500 KB DEFLATE zip bomb."""
    chunk = b"\x00" * (1024 * 1024)
    with zipfile.ZipFile(out_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        info = zipfile.ZipInfo("bomb.bin")
        with zf.open(info, "w") as entry:
            for _ in range(uncompressed_mb):
                entry.write(chunk)
    return out_path


def create_xxe_xml(out_path: Path) -> Path:
    """Harmless Billion Laughs / XXE test XML blocked by defusedxml."""
    xml_payload = (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<!DOCTYPE lolz [\n'
        '  <!ENTITY lol "lol">\n'
        '  <!ENTITY lol2 "&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;">\n'
        ']>\n'
        '<root>&lol2;</root>\n'
    )
    out_path.write_text(xml_payload, encoding="utf-8")
    return out_path


def create_docx_with_macro_and_external_link(out_path: Path) -> Path:
    """Create a valid DOCX injected with a simulated vbaProject.bin and External relationship."""
    base_buf = io.BytesIO()
    doc = docx.Document()
    doc.add_paragraph("Quarterly Air-Gap Report (Simulated Macro Test)")
    doc.save(base_buf)
    base_buf.seek(0)

    with zipfile.ZipFile(base_buf, "r") as zin, zipfile.ZipFile(
        out_path, "w", compression=zipfile.ZIP_DEFLATED
    ) as zout:
        for item in zin.infolist():
            data = zin.read(item.filename)
            if item.filename == "word/_rels/document.xml.rels":
                xml_str = data.decode("utf-8")
                injected_rel = (
                    '<Relationship Id="rId999" '
                    'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/hyperlink" '
                    'Target="http://malicious.example.invalid/beacon" TargetMode="External"/>'
                    '<Relationship Id="rId998" '
                    'Type="http://schemas.microsoft.com/office/2006/relationships/vbaProject" '
                    'Target="vbaProject.bin"/>'
                )
                xml_str = xml_str.replace("</Relationships>", f"{injected_rel}</Relationships>")
                data = xml_str.encode("utf-8")
            zout.writestr(item.filename, data)
        # Dummy simulated vbaProject.bin entry
        zout.writestr("word/vbaProject.bin", b"SIMULATED_VBA_MACRO_AutoOpen_WScript.Shell")

    return out_path


def tamper_one_byte(path: Path) -> Path:
    """Flip 1 bit in the first byte of `path` to simulate 1-byte tampering."""
    data = bytearray(path.read_bytes())
    if not data:
        raise ValueError(f"Cannot tamper empty file: {path}")
    data[0] ^= 0x01
    path.write_bytes(bytes(data))
    return path


def tamper_policy_json(policy_path: Path) -> Path:
    """Modify policy.json without re-signing policy.json.sig."""
    policy = json.loads(policy_path.read_text(encoding="utf-8"))
    policy["tiers"]["tier1_cdr_and_sign"].append(".exe")
    policy_path.write_text(json.dumps(policy, indent=2), encoding="utf-8")
    return policy_path


def generate_all(output_dir: Path, include_eicar: bool = False) -> Dict[str, Path]:
    """Generate the full suite of safe simulated attack payloads in `output_dir`."""
    output_dir.mkdir(parents=True, exist_ok=True)
    generated = {
        "clean_pdf": create_clean_pdf(output_dir / "clean_sample.pdf"),
        "spoofed_pdf_exe": create_spoofed_pdf_exe(output_dir / "invoice.pdf.exe"),
        "pdf_js_eof": create_pdf_with_js_and_eof(output_dir / "malicious_js_eof.pdf"),
        "valid_pdf_eof": create_valid_pdf_with_trailing_eof(output_dir / "valid_eof_polyglot.pdf"),
        "image_exif_appended": create_image_with_exif_and_appended_bytes(output_dir / "photo_exif.jpg"),
        "zip_slip": create_zip_slip_archive(output_dir / "zip_slip.zip"),
        "zip_symlink": create_zip_symlink_archive(output_dir / "zip_symlink.zip"),
        "zip_bomb_nested": create_mini_zip_bomb_nested(output_dir / "zip_bomb_nested.zip", depth=4),
        "zip_bomb_size": create_mini_zip_bomb_size(output_dir / "zip_bomb_size.zip", uncompressed_mb=505),
        "xxe_xml": create_xxe_xml(output_dir / "xxe_bomb.xml"),
        "docx_macro_ext": create_docx_with_macro_and_external_link(output_dir / "macro_report.docx"),
    }
    if include_eicar:
        generated["eicar_test"] = create_eicar_test_file(output_dir / "eicar_test.txt")
    return generated


if __name__ == "__main__":
    import sys

    target = Path(__file__).resolve().parent / "generated_payloads"
    files = generate_all(target, include_eicar=("--eicar" in sys.argv))
    for label, p in files.items():
        print(f"Generated {label}: {p} ({p.stat().st_size} bytes)")
