"""
Stage 3 Image CDR Engine:
- Enforces Pillow Image.MAX_IMAGE_PIXELS
- Promotes DecompressionBombWarning to a fatal error (Fail-Closed)
- Decodes raw pixels and reconstructs a brand-new image to destroy EXIF, XMP, ICC,
  PNG text chunks, and appended trailing polyglot payloads.
"""

from __future__ import annotations

import warnings
from pathlib import Path
from typing import Any, Dict, List, Set

from PIL import Image


def _detect_trailing_image_bytes(src_path: Path, ext: str) -> int:
    data = src_path.read_bytes()
    if ext == ".png":
        iend_pos = data.find(b"IEND")
        if iend_pos != -1 and iend_pos + 8 <= len(data):
            return len(data) - (iend_pos + 8)
    elif ext in (".jpg", ".jpeg"):
        # Standard JPEG EOI marker 0xFFD9 at end of entropy stream
        eoi_pos = data.rfind(b"\xff\xd9")
        if eoi_pos != -1 and eoi_pos + 2 < len(data):
            return len(data) - (eoi_pos + 2)
    return 0


def sanitize_image(
    src_path: Path,
    dest_path: Path,
    max_image_pixels: int = 25_000_000,
) -> Dict[str, Any]:
    """
    Decode raw pixels from PNG/JPEG and encode a fresh metadata-free image.
    Treats DecompressionBombWarning as fatal.
    """
    ext = src_path.suffix.lower()
    stripped: Set[str] = set()
    mitre_ids: Set[str] = set()

    trailing_bytes = _detect_trailing_image_bytes(src_path, ext)
    if trailing_bytes > 0:
        stripped.add(f"appended_trailing_bytes:{trailing_bytes}_bytes")
        mitre_ids.add("T1027")

    prev_limit = Image.MAX_IMAGE_PIXELS
    Image.MAX_IMAGE_PIXELS = max_image_pixels

    try:
        with warnings.catch_warnings():
            warnings.simplefilter("error", Image.DecompressionBombWarning)
            if hasattr(Image, "DecompressionBombError"):
                warnings.simplefilter("error", Image.DecompressionBombError)

            with Image.open(src_path) as probe:
                probe.verify()

            with Image.open(src_path) as img:
                img.load()

                exif = img.getexif()
                if exif and len(exif) > 0:
                    stripped.add(f"exif_metadata:{len(exif)}_tags")
                if img.info:
                    for key in img.info.keys():
                        stripped.add(f"image_chunk_or_info:{key}")

                if ext == ".png":
                    target_mode = "RGBA" if img.mode in ("RGBA", "LA", "PA") or (
                        img.mode == "P" and "transparency" in img.info
                    ) else "RGB"
                    converted = img.convert(target_mode)
                    rebuilt = Image.frombytes(target_mode, converted.size, converted.tobytes())
                    rebuilt.save(dest_path, format="PNG", optimize=True)
                else:
                    converted = img.convert("RGB")
                    rebuilt = Image.frombytes("RGB", converted.size, converted.tobytes())
                    rebuilt.save(dest_path, format="JPEG", quality=92, optimize=True)
    finally:
        Image.MAX_IMAGE_PIXELS = prev_limit

    return {
        "stripped_elements": sorted(stripped),
        "mitre_ids": sorted(mitre_ids),
    }
