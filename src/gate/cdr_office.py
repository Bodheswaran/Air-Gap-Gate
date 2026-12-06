"""
Stage 3 Office CDR Engine (.docx, .xlsx, .pptx):
- Uses oletools (olevba) to detect VBA macro projects
- Uses defusedxml to parse ALL internal OOXML XML & .rels files (blocking XXE & Billion Laughs)
- Strips vbaProject.bin, activeX binaries, macro relationship links, and external target links
- Re-validates the reconstructed archive with python-docx / openpyxl / python-pptx
"""

from __future__ import annotations

import zipfile
import xml.etree.ElementTree as StdET
from pathlib import Path
from typing import Any, Dict, Set

import defusedxml.ElementTree as DefusedET
import docx
import openpyxl
import pptx
from oletools.olevba import VBA_Parser

from .safe_zip import inspect_zip_safe

MACRO_BINARY_SUFFIXES = (
    "vbaproject.bin",
    "vbadata.xml",
)

MACRO_PATH_FRAGMENTS = (
    "/activex/",
    "/embeddings/",
)

MACRO_REL_TYPES = (
    "http://schemas.microsoft.com/office/2006/relationships/vbaProject",
    "http://schemas.microsoft.com/office/2007/relationships/vbaProject",
    "http://schemas.openxmlformats.org/officeDocument/2006/relationships/attachedTemplate",
)

MACRO_CONTENT_TYPE_REMAP = {
    "application/vnd.ms-word.document.macroEnabled.main+xml":
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml",
    "application/vnd.ms-excel.sheet.macroEnabled.main+xml":
        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml",
    "application/vnd.ms-powerpoint.presentation.macroEnabled.main+xml":
        "application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml",
}


def _strip_rels_xml(raw_xml: bytes, stripped: Set[str], mitre_ids: Set[str]) -> bytes:
    """Parse .rels safely via defusedxml and drop external/macro relationships."""
    root = DefusedET.fromstring(raw_xml)
    to_remove = []
    for rel in list(root):
        target_mode = (rel.attrib.get("TargetMode") or "").strip().lower()
        rel_type = (rel.attrib.get("Type") or "").strip()
        target = (rel.attrib.get("Target") or "").strip()

        if target_mode == "external":
            to_remove.append(rel)
            stripped.add(f"external_link:{target[:120]}")
            mitre_ids.add("T1566.001")
        elif rel_type in MACRO_REL_TYPES or "vbaproject" in target.lower() or "activex" in target.lower():
            to_remove.append(rel)
            stripped.add(f"macro_relationship:{target}")
            mitre_ids.add("T1059.005")

    for rel in to_remove:
        root.remove(rel)

    return StdET.tostring(root, encoding="utf-8", xml_declaration=True)


def _strip_content_types_xml(raw_xml: bytes, stripped: Set[str]) -> bytes:
    """Parse [Content_Types].xml safely via defusedxml and strip macro/VBA content type entries."""
    root = DefusedET.fromstring(raw_xml)
    to_remove = []
    for elem in list(root):
        part_name = (elem.attrib.get("PartName") or "").lower()
        content_type = elem.attrib.get("ContentType") or ""
        ext_attr = (elem.attrib.get("Extension") or "").lower()

        if "vbaproject" in part_name or "activex" in part_name or ext_attr == "bin":
            to_remove.append(elem)
            stripped.add(f"content_type_entry:{part_name or ext_attr}")
        elif content_type in MACRO_CONTENT_TYPE_REMAP:
            elem.set("ContentType", MACRO_CONTENT_TYPE_REMAP[content_type])
            stripped.add("remapped_macro_content_type")

    for elem in to_remove:
        root.remove(elem)

    return StdET.tostring(root, encoding="utf-8", xml_declaration=True)


def _validate_rebuilt_office(dest_path: Path, ext: str) -> None:
    """Confirm the sanitized OOXML file loads cleanly with its standard library."""
    if ext == ".docx":
        docx.Document(str(dest_path))
    elif ext == ".xlsx":
        wb = openpyxl.load_workbook(str(dest_path), read_only=True, data_only=True)
        wb.close()
    elif ext == ".pptx":
        pptx.Presentation(str(dest_path))


def sanitize_office(
    src_path: Path,
    dest_path: Path,
    max_compressed: int = 100 * 1024 * 1024,
    max_uncompressed: int = 500 * 1024 * 1024,
    max_depth: int = 3,
) -> Dict[str, Any]:
    """
    Inspect and sanitize OOXML documents (.docx, .xlsx, .pptx).
    Fail-Closed on XXE, Zip Slip, Zip Bombs, or invalid OOXML.
    """
    ext = src_path.suffix.lower()
    stripped: Set[str] = set()
    mitre_ids: Set[str] = set()

    # 1. Safe Zip validation first (blocks Zip Slip, symlinks, zip bombs)
    inspect_zip_safe(
        src_path,
        max_compressed=max_compressed,
        max_uncompressed=max_uncompressed,
        max_depth=max_depth,
    )

    # 2. Macro detection with oletools
    vba_parser = None
    try:
        vba_parser = VBA_Parser(str(src_path))
        if vba_parser.detect_vba_macros():
            stripped.add("vba_macros_detected")
            mitre_ids.add("T1059.005")
    finally:
        if vba_parser is not None:
            vba_parser.close()

    # 3. Rebuild clean OOXML zip using defusedxml for every XML/rels member
    with zipfile.ZipFile(src_path, "r") as zin, zipfile.ZipFile(
        dest_path, "w", compression=zipfile.ZIP_DEFLATED
    ) as zout:
        for info in zin.infolist():
            if info.is_dir():
                continue
            name_lower = info.filename.lower()

            if name_lower.endswith(MACRO_BINARY_SUFFIXES) or any(
                frag in f"/{name_lower}" for frag in MACRO_PATH_FRAGMENTS
            ):
                stripped.add(f"removed_part:{info.filename}")
                mitre_ids.add("T1059.005")
                continue

            raw_bytes = zin.read(info.filename)

            if info.filename == "[Content_Types].xml":
                raw_bytes = _strip_content_types_xml(raw_bytes, stripped)
            elif name_lower.endswith(".rels"):
                raw_bytes = _strip_rels_xml(raw_bytes, stripped, mitre_ids)
            elif name_lower.endswith(".xml"):
                # Mandatory defusedxml check blocks XXE & Billion Laughs in any OOXML XML part
                DefusedET.fromstring(raw_bytes)

            zout.writestr(info.filename, raw_bytes)

    _validate_rebuilt_office(dest_path, ext)

    return {
        "stripped_elements": sorted(stripped),
        "mitre_ids": sorted(mitre_ids),
    }
