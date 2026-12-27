#!/usr/bin/env python3
"""Validate the stock outer image and extract build/elite.bin.

Checks the pinned outer SHA-256, outer header formulas, gzip stream, and the
pinned inner elite.bin SHA-256/size. Writes only under ignored build/ output by
default.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import fwimage  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", default=str(fwimage.MANIFEST_PATH))
    parser.add_argument(
        "--stock-outer",
        help="stock outer update image (default: build/<zip_member>)")
    parser.add_argument(
        "--output",
        help="output path for extracted inner image (default: build/elite.bin)")
    args = parser.parse_args(argv)

    try:
        manifest = fwimage.load_manifest(args.manifest)
        stock_path = Path(args.stock_outer) if args.stock_outer else (
            fwimage.REPO_ROOT / "build" / manifest["zip_member"])
        out_path = Path(args.output) if args.output else (
            fwimage.REPO_ROOT / "build" / "elite.bin")
        if not stock_path.is_file():
            raise fwimage.FirmwareError(f"stock outer image not found: {stock_path}")
        outer = stock_path.read_bytes()
        inner = fwimage.extract_inner_from_outer(outer, manifest)
        info = fwimage.verify_image_header(outer, "stock outer")
        written = fwimage.write_generated_output(out_path, inner)
        print(
            f"outer verified: version={info['fields']['version']!r} "
            f"product={info['fields']['product_id']!r} "
            f"image_length=0x{info['image_length']:x}")
        print(f"inner SHA-256 verified: {manifest['inner_elite_sha256']}")
        print(f"wrote {written} ({len(inner)} bytes)")
        return 0
    except (fwimage.FirmwareError, OSError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
