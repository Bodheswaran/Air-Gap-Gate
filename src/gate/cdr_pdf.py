"""
Stage 3 PDF CDR Engine:
- Strips JavaScript (/JS, /JavaScript, /Names->/JavaScript), Launch actions (/Launch),
  OpenAction/AA triggers, EmbeddedFiles, RichMedia, and trailing %%EOF polyglot data.
- Supports optional Strict Flatten mode (rasterizes each page via PyMuPDF into a clean image-backed PDF).
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Set

import pymupdf
from pypdf import PdfReader, PdfWriter
from pypdf.generic import ArrayObject, DictionaryObject, IndirectObject, NameObject

DANGEROUS_KEYS = {
    "/JS",
    "/JavaScript",
    "/OpenAction",
    "/AA",
    "/Launch",
    "/EmbeddedFiles",
    "/RichMedia",
    "/XFA",
}

DANGEROUS_ACTION_TYPES = {"/JavaScript", "/Launch", "/ImportData", "/SubmitForm"}


def _count_trailing_eof_bytes(pdf_path: Path) -> int:
    data = pdf_path.read_bytes()
    idx = data.rfind(b"%%EOF")
    if idx == -1:
        return 0
    tail = data[idx + len(b"%%EOF") :].strip(b" \t\r\n\x00")
    return len(tail)


def _clean_pdf_object(obj: Any, stripped: Set[str], visited: Set[int]) -> Any:
    """Recursively sanitize pypdf DictionaryObject / ArrayObject in-place."""
    if isinstance(obj, IndirectObject):
        obj_id = id(obj.get_object())
        if obj_id in visited:
            return obj
        visited.add(obj_id)
        try:
            resolved = obj.get_object()
        except Exception:
            return obj
        _clean_pdf_object(resolved, stripped, visited)
        return obj

    if isinstance(obj, DictionaryObject):
        keys_to_delete: List[Any] = []
        for k in list(obj.keys()):
            k_str = str(k)
            if k_str in DANGEROUS_KEYS:
                keys_to_delete.append(k)
                stripped.add(f"pdf_key:{k_str}")
                continue

            val = obj[k]
            # Check nested action dictionaries (/A, /Next) for /S /JavaScript or /Launch
            resolved_val = val.get_object() if isinstance(val, IndirectObject) else val
            if isinstance(resolved_val, DictionaryObject):
                action_type = str(resolved_val.get("/S", ""))
                if action_type in DANGEROUS_ACTION_TYPES:
                    keys_to_delete.append(k)
                    stripped.add(f"pdf_action:{action_type}")
                    continue
                if "/JS" in resolved_val or "/JavaScript" in resolved_val:
                    keys_to_delete.append(k)
                    stripped.add("pdf_action:/JavaScript")
                    continue

            _clean_pdf_object(val, stripped, visited)

        for k in keys_to_delete:
            del obj[k]
        return obj

    if isinstance(obj, ArrayObject):
        for item in obj:
            _clean_pdf_object(item, stripped, visited)
        return obj

    return obj


def _strict_flatten_pdf(src_path: Path, dest_path: Path) -> None:
    """Rasterize every page via PyMuPDF into a fresh, zero-active-content PDF."""
    src_doc = pymupdf.open(str(src_path))
    out_doc = pymupdf.open()
    try:
        if src_doc.page_count == 0:
            raise ValueError("PDF contains zero pages.")
        for page in src_doc:
            pix = page.get_pixmap(dpi=150, alpha=False)
            new_page = out_doc.new_page(width=page.rect.width, height=page.rect.height)
            new_page.insert_image(new_page.rect, pixmap=pix)
        out_doc.set_metadata({"producer": "AirGapGate-StrictFlatten"})
        out_doc.save(str(dest_path), garbage=4, deflate=True, clean=True)
    finally:
        out_doc.close()
        src_doc.close()


def sanitize_pdf(
    src_path: Path,
    dest_path: Path,
    strict_flatten: bool = False,
) -> Dict[str, Any]:
    """
    Sanitize a PDF file and write clean output to `dest_path`.
    Returns metadata dictionary with `stripped_elements` and `mitre_ids`.
    """
    stripped: Set[str] = set()
    mitre_ids: Set[str] = set()

    trailing_bytes = _count_trailing_eof_bytes(src_path)
    if trailing_bytes > 0:
        stripped.add(f"trailing_eof_data:{trailing_bytes}_bytes")
        mitre_ids.add("T1027")

    # Inspect original PDF object tree to discover and strip active content
    reader = PdfReader(str(src_path), strict=False)
    if reader.is_encrypted:
        raise ValueError("Encrypted PDF rejected (Fail-Closed).")

    visited: Set[int] = set()
    root = reader.trailer.get("/Root")
    if root is not None:
        _clean_pdf_object(root, stripped, visited)

    for page in reader.pages:
        _clean_pdf_object(page, stripped, visited)

    # Check PyMuPDF embedded files / JS count as defense-in-depth detection
    fitz_doc = pymupdf.open(str(src_path))
    try:
        if fitz_doc.embfile_count() > 0:
            stripped.add(f"embedded_files:{fitz_doc.embfile_count()}")
            mitre_ids.add("T1027.009")
    finally:
        fitz_doc.close()

    if any("JavaScript" in s or "/JS" in s or "/OpenAction" in s or "/AA" in s for s in stripped):
        mitre_ids.add("T1059.007")
    if any("Launch" in s for s in stripped):
        mitre_ids.add("T1204.002")

    if strict_flatten:
        _strict_flatten_pdf(src_path, dest_path)
        stripped.add("pdf_strict_flatten_rasterized")
    else:
        writer = PdfWriter()
        for page in reader.pages:
            writer.add_page(page)
        writer.add_metadata({"/Producer": "AirGapGate-CDR"})
        with open(dest_path, "wb") as out_f:
            writer.write(out_f)

        # Defense-in-depth second pass with PyMuPDF scrubbing any leftover embedded files/JS
        verify_doc = pymupdf.open(str(dest_path))
        try:
            for name in list(verify_doc.embfile_names()):
                verify_doc.embfile_del(name)
                stripped.add(f"embedded_file:{name}")
            temp_clean = dest_path.with_suffix(".clean.pdf")
            verify_doc.save(str(temp_clean), garbage=4, deflate=True, clean=True)
        finally:
            verify_doc.close()
        temp_clean.replace(dest_path)

    return {
        "stripped_elements": sorted(stripped),
        "mitre_ids": sorted(mitre_ids),
    }
