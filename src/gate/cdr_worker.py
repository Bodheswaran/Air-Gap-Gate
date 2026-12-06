"""
Stage 3 Disposable Subprocess Worker:
Executed in an isolated child process with a strict 15-second parent timeout.
Crash or timeout = Fail-Closed to quarantine/.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict

from .cdr_image import sanitize_image
from .cdr_office import sanitize_office
from .cdr_pdf import sanitize_pdf
from .safe_zip import inspect_zip_safe


def run_worker(args: argparse.Namespace) -> Dict[str, Any]:
    src = Path(args.input)
    dst = Path(args.output) if args.output else None
    ext = src.suffix.lower()

    if args.mode == "inspect_zip":
        summary = inspect_zip_safe(
            src,
            max_compressed=args.zip_max_compressed,
            max_uncompressed=args.zip_max_uncompressed,
            max_depth=args.zip_max_depth,
        )
        return {
            "status": "ok",
            "stripped_elements": [],
            "mitre_ids": [],
            "zip_summary": {
                "entry_count": summary.entry_count,
                "total_compressed_bytes": summary.total_compressed_bytes,
                "total_uncompressed_bytes": summary.total_uncompressed_bytes,
                "max_depth_seen": summary.max_depth_seen,
            },
        }

    if dst is None:
        raise ValueError("--output is required for cdr mode")

    if ext == ".pdf":
        meta = sanitize_pdf(src, dst, strict_flatten=args.strict_flatten)
    elif ext in (".png", ".jpg", ".jpeg"):
        meta = sanitize_image(src, dst, max_image_pixels=args.max_image_pixels)
    elif ext in (".docx", ".xlsx", ".pptx"):
        meta = sanitize_office(
            src,
            dst,
            max_compressed=args.zip_max_compressed,
            max_uncompressed=args.zip_max_uncompressed,
            max_depth=args.zip_max_depth,
        )
    else:
        raise ValueError(f"Unsupported CDR extension: {ext}")

    return {
        "status": "ok",
        "stripped_elements": meta["stripped_elements"],
        "mitre_ids": meta["mitre_ids"],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Isolated CDR & Safe-Parser Subprocess Worker")
    parser.add_argument("--mode", choices=("cdr", "inspect_zip"), required=True)
    parser.add_argument("--input", required=True)
    parser.add_argument("--output", required=False)
    parser.add_argument("--strict-flatten", action="store_true")
    parser.add_argument("--max-image-pixels", type=int, default=25_000_000)
    parser.add_argument("--zip-max-compressed", type=int, default=100 * 1024 * 1024)
    parser.add_argument("--zip-max-uncompressed", type=int, default=500 * 1024 * 1024)
    parser.add_argument("--zip-max-depth", type=int, default=3)
    args = parser.parse_args()

    try:
        result = run_worker(args)
        print(json.dumps(result))
        return 0
    except Exception as exc:
        print(json.dumps({"status": "error", "error": f"{type(exc).__name__}: {exc}"}))
        return 1


if __name__ == "__main__":
    sys.exit(main())
