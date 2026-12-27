#!/usr/bin/env python3
"""Fetch, verify, and safely extract the official GS116Ev2 V2.6.0.50 image.

Accepts either a local copy of the official ZIP (``--firmware /path.zip``) or a
local already-extracted official outer ``.bin``. Otherwise downloads the ZIP
from the official Netgear URL into ``build/cache/``.

Never writes to tracked repository paths; output defaults to
``build/<zip_member>``.
"""
from __future__ import annotations

import argparse
import io
import os
import sys
import urllib.error
import urllib.request
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import fwimage  # noqa: E402


def _verify_zip(zip_bytes: bytes, manifest: dict) -> bytes:
    zip_sha = fwimage.sha256_bytes(zip_bytes)
    if zip_sha != manifest["zip_sha256"]:
        raise fwimage.FirmwareError(
            f"ZIP SHA-256 mismatch: {zip_sha} != {manifest['zip_sha256']}")
    member = manifest["zip_member"]
    if "/" in member or "\\" in member or member in ("", ".", ".."):
        raise fwimage.FirmwareError(f"unsafe zip member name: {member!r}")
    with zipfile.ZipFile(io.BytesIO(zip_bytes)) as zf:
        try:
            info = zf.getinfo(member)
        except KeyError as exc:
            raise fwimage.FirmwareError(
                f"expected zip member missing: {member}") from exc
        if info.is_dir():
            raise fwimage.FirmwareError(f"zip member is a directory: {member}")
        if info.flag_bits & 0x1:
            raise fwimage.FirmwareError(f"zip member is encrypted: {member}")
        with zf.open(info, "r") as f:
            outer = f.read()
    return outer


def _verify_outer(outer: bytes, manifest: dict) -> None:
    outer_sha = fwimage.sha256_bytes(outer)
    if outer_sha != manifest["outer_bin_sha256"]:
        raise fwimage.FirmwareError(
            f"outer bin SHA-256 mismatch: {outer_sha} != "
            f"{manifest['outer_bin_sha256']}")
    if "outer_bin_size" in manifest and len(outer) != int(manifest["outer_bin_size"]):
        raise fwimage.FirmwareError(
            f"outer bin size mismatch: {len(outer)} != {manifest['outer_bin_size']}")


def _download_to_cache(manifest: dict, cache_dir: Path) -> bytes:
    cache_path = fwimage.assert_safe_output(
        cache_dir / Path(manifest["official_url"]).name)
    cache_path.parent.mkdir(parents=True, exist_ok=True)
    if cache_path.exists():
        cached = cache_path.read_bytes()
        if fwimage.sha256_bytes(cached) == manifest["zip_sha256"]:
            print(f"using cached zip {cache_path}")
            return cached
        print(f"cached zip hash mismatch, re-downloading {cache_path}")
        cache_path.unlink()
    tmp_path = cache_path.with_suffix(cache_path.suffix + ".part")
    print(f"downloading {manifest['official_url']}")
    try:
        with urllib.request.urlopen(manifest["official_url"], timeout=60) as resp:
            with open(tmp_path, "wb") as f:
                while True:
                    chunk = resp.read(1024 * 1024)
                    if not chunk:
                        break
                    f.write(chunk)
        data = tmp_path.read_bytes()
        if fwimage.sha256_bytes(data) != manifest["zip_sha256"]:
            raise fwimage.FirmwareError(
                f"downloaded ZIP SHA-256 mismatch: {fwimage.sha256_bytes(data)} != "
                f"{manifest['zip_sha256']}")
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise
    os.replace(tmp_path, cache_path)
    return data


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", default=str(fwimage.MANIFEST_PATH))
    parser.add_argument(
        "--firmware",
        help="local official ZIP (or extracted outer .bin) instead of downloading")
    parser.add_argument(
        "--output",
        help="output path for extracted outer bin (default: build/<zip_member>)")
    parser.add_argument(
        "--cache-dir",
        default=str(fwimage.REPO_ROOT / "build" / "cache"),
        help="cache directory for downloads (must be under build/)")
    args = parser.parse_args(argv)

    try:
        manifest = fwimage.load_manifest(args.manifest)
        out_path = Path(args.output) if args.output else (
            fwimage.REPO_ROOT / "build" / manifest["zip_member"])

        if args.firmware:
            local = Path(args.firmware)
            if not local.is_file():
                raise fwimage.FirmwareError(f"firmware file not found: {local}")
            data = local.read_bytes()
            if data[:4] == b"PK\x03\x04":
                print(f"verifying local zip {local} (SHA-256 matches manifest)")
                outer = _verify_zip(data, manifest)
            else:
                print("local input is not a ZIP; treating as extracted outer bin")
                _verify_outer(data, manifest)
                outer = data
        else:
            zip_bytes = _download_to_cache(manifest, Path(args.cache_dir))
            print(f"ZIP SHA-256 verified: {manifest['zip_sha256']}")
            outer = _verify_zip(zip_bytes, manifest)

        _verify_outer(outer, manifest)
        written = fwimage.write_generated_output(out_path, outer)
        print(f"outer bin SHA-256 verified: {manifest['outer_bin_sha256']}")
        print(f"wrote {written} ({len(outer)} bytes)")
        return 0
    except (fwimage.FirmwareError, OSError, urllib.error.URLError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
