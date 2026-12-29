#!/usr/bin/env python3
"""Build patched GS116Ev2 V2.6.0.50p6 inner and outer firmware images.

Outputs (default under build/):
  patched_elite.bin
  patched_update-<patched_version>.bin
  patched_update.bin  (copy of the versioned outer image)

All five handlers (FDB get, port-name get, port-name set, auth-v2 guard,
NSDP parser guard) are rebuilt from src/ via scripts/build_handler.sh.
"""
from __future__ import annotations

import argparse
import os
import subprocess
import sys
import zlib
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import fwimage  # noqa: E402

REPO_ROOT = fwimage.REPO_ROOT


def build_patch(
    stock_outer: bytes,
    stock_inner: bytes,
    handler: bytes,
    manifest: dict,
    port_name_handler: bytes | None = None,
    port_name_set_handler: bytes | None = None,
    auth_v2_guard: bytes | None = None,
    nsdp_parser_guard: bytes | None = None,
) -> dict:
    """Apply the patch to stock images and return bytes plus metadata."""
    if fwimage.sha256_bytes(stock_outer) != manifest["outer_bin_sha256"]:
        raise fwimage.FirmwareError("stock outer SHA-256 does not match manifest")
    if fwimage.sha256_bytes(stock_inner) != manifest["inner_elite_sha256"]:
        raise fwimage.FirmwareError("stock inner SHA-256 does not match manifest")
    if len(stock_inner) != int(manifest["inner_elite_size"]):
        raise fwimage.FirmwareError("stock inner size does not match manifest")

    patched_inner, inner_info = fwimage.patch_inner_image(
        stock_inner, handler, manifest, port_name_handler=port_name_handler,
        port_name_set_handler=port_name_set_handler,
        auth_v2_guard=auth_v2_guard,
        nsdp_parser_guard=nsdp_parser_guard)
    patched_outer, outer_info = fwimage.build_outer_image(
        stock_outer, patched_inner, manifest)

    # Verify output hashes against the manifest.
    inner_sha = fwimage.sha256_bytes(patched_inner)
    outer_sha = fwimage.sha256_bytes(patched_outer)
    if inner_sha != manifest["patched_elite_sha256"]:
        raise fwimage.FirmwareError(
            f"patched inner SHA-256 mismatch: {inner_sha} != "
            f"{manifest['patched_elite_sha256']}")
    if outer_sha != manifest["patched_update_sha256"]:
        raise fwimage.FirmwareError(
            f"patched outer SHA-256 mismatch: {outer_sha} != "
            f"{manifest['patched_update_sha256']}")

    # Outer header diff boundary: only version string + recomputed fields.
    allowed_outer_header = (
        set(range(0x10, 0x30))
        | set(range(0x74, 0x79))
        | set(range(0xDE, 0x100))
    )
    unexpected = [
        i for i in range(0x100)
        if stock_outer[i] != patched_outer[i] and i not in allowed_outer_header
    ]
    if unexpected:
        raise fwimage.FirmwareError(
            f"unexpected outer header changes at {[hex(x) for x in unexpected[:8]]}")
    stock_fields = fwimage.header_fields(stock_outer)
    outer_fields = fwimage.header_fields(patched_outer)
    for key in ("magic", "build_time", "oem_id", "product_id"):
        if stock_fields[key] != outer_fields[key]:
            raise fwimage.FirmwareError(f"outer {key} changed unexpectedly")
    if outer_fields["version"] != manifest["patched_version"]:
        raise fwimage.FirmwareError("outer version does not match patched_version")

    # Gzip framing and round trip checks (both 31 and auto-header 47).
    gz = patched_outer[0x100:]
    meta = fwimage.parse_gzip_header(gz)
    if meta["mtime"] != fwimage.mconst(manifest, "gzip_mtime"):
        raise fwimage.FirmwareError("gzip mtime mismatch")
    if meta["filename"] != manifest["gzip_filename"].encode("ascii"):
        raise fwimage.FirmwareError("gzip filename mismatch")
    if meta["xfl"] != int(manifest["gzip_xfl"]) or meta["os"] != int(manifest["gzip_os"]):
        raise fwimage.FirmwareError("gzip XFL/OS mismatch")
    if zlib.decompress(gz, 31) != patched_inner:
        raise fwimage.FirmwareError("patched outer gzip (wbits=31) mismatch")
    if zlib.decompressobj(47).decompress(gz) != patched_inner:
        raise fwimage.FirmwareError("patched outer gzip (wbits=47) mismatch")

    return {
        "patched_inner": patched_inner,
        "patched_outer": patched_outer,
        "inner_sha256": inner_sha,
        "outer_sha256": outer_sha,
        "handler_sha256": fwimage.sha256_bytes(handler),
        "port_name_handler_sha256": (
            fwimage.sha256_bytes(port_name_handler)
            if port_name_handler is not None else None),
        "port_name_set_handler_sha256": (
            fwimage.sha256_bytes(port_name_set_handler)
            if port_name_set_handler is not None else None),
        "auth_v2_guard_sha256": (
            fwimage.sha256_bytes(auth_v2_guard)
            if auth_v2_guard is not None else None),
        "nsdp_parser_guard_sha256": (
            fwimage.sha256_bytes(nsdp_parser_guard)
            if nsdp_parser_guard is not None else None),
        "inner_info": inner_info,
        "outer_info": outer_info,
    }


def build_handler(output_path: Path, source: str, link_script: str,
                   entry: str) -> bytes:
    """Rebuild one handler from tracked source and return its bytes."""
    fwimage.assert_safe_output(output_path)
    env = dict(os.environ)
    env["PYTHON"] = sys.executable
    proc = subprocess.run(
        [
            str(REPO_ROOT / "scripts" / "build_handler.sh"),
            str(output_path),
            str(REPO_ROOT / source),
            str(REPO_ROOT / link_script),
            entry,
        ],
        check=True,
        env=env,
        capture_output=True,
        text=True,
    )
    if proc.stdout:
        print(proc.stdout, end="")
    if proc.stderr:
        print(proc.stderr, end="", file=sys.stderr)
    return output_path.read_bytes()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", default=str(fwimage.MANIFEST_PATH))
    parser.add_argument("--stock-outer", help="stock outer image")
    parser.add_argument("--stock-inner", help="stock inner elite.bin")
    parser.add_argument("--out-dir", default=str(REPO_ROOT / "build"))
    args = parser.parse_args(argv)

    try:
        manifest = fwimage.load_manifest(args.manifest)
        stock_outer_path = Path(args.stock_outer) if args.stock_outer else (
            REPO_ROOT / "build" / manifest["zip_member"])
        stock_inner_path = Path(args.stock_inner) if args.stock_inner else (
            REPO_ROOT / "build" / "elite.bin")
        out_dir = Path(args.out_dir)
        if not stock_outer_path.is_file():
            raise fwimage.FirmwareError(
                f"stock outer not found: {stock_outer_path}")
        if not stock_inner_path.is_file():
            raise fwimage.FirmwareError(
                f"stock inner not found: {stock_inner_path}")

        # Always rebuild all handlers from our tracked sources.
        handler_path = out_dir / "handler" / "fdb_tlv_get.bin"
        handler = build_handler(
            handler_path, "src/fdb_tlv_get.S", "src/link.ld", "fdb_tlv_get")
        port_name_handler_path = out_dir / "handler" / "port_name_tlv.bin"
        port_name_handler = build_handler(
            port_name_handler_path,
            "src/port_name_tlv.S",
            "src/port_name_link.ld",
            "port_name_tlv_get",
        )
        port_name_set_handler_path = (
            out_dir / "handler" / "port_name_set_tlv.bin")
        port_name_set_handler = build_handler(
            port_name_set_handler_path,
            "src/port_name_set_tlv.S",
            "src/port_name_set_link.ld",
            "port_name_tlv_set",
        )
        auth_v2_guard_path = out_dir / "handler" / "nsdp_auth_guard.bin"
        auth_v2_guard = build_handler(
            auth_v2_guard_path,
            "src/nsdp_auth_guard.S",
            "src/nsdp_auth_guard_link.ld",
            "nsdp_auth_v2_set",
        )
        nsdp_parser_guard_path = (
            out_dir / "handler" / "nsdp_parser_guard.bin")
        nsdp_parser_guard = build_handler(
            nsdp_parser_guard_path,
            "src/nsdp_parser_guard.S",
            "src/nsdp_parser_guard_link.ld",
            "nsdp_parser_guard",
        )

        stock_outer = stock_outer_path.read_bytes()
        stock_inner = stock_inner_path.read_bytes()
        result = build_patch(
            stock_outer, stock_inner, handler, manifest,
            port_name_handler=port_name_handler,
            port_name_set_handler=port_name_set_handler,
            auth_v2_guard=auth_v2_guard,
            nsdp_parser_guard=nsdp_parser_guard)

        inner_out = fwimage.write_generated_output(
            out_dir / "patched_elite.bin", result["patched_inner"])
        outer_name = f"patched_update-{manifest['patched_version']}.bin"
        outer_out = fwimage.write_generated_output(
            out_dir / outer_name, result["patched_outer"])
        generic_out = fwimage.write_generated_output(
            out_dir / "patched_update.bin", result["patched_outer"])

        im = result["inner_info"]["metrics"]
        om = result["outer_info"]["metrics"]
        print(
            f"patched_version: {manifest['patched_version']} "
            f"(patch serial {manifest['patch_serial']})")
        print(
            f"handler: {len(handler)} bytes {result['handler_sha256']}")
        print(
            f"port_name_handler: {len(port_name_handler)} bytes "
            f"{result['port_name_handler_sha256']}")
        print(
            f"port_name_set_handler: {len(port_name_set_handler)} bytes "
            f"{result['port_name_set_handler_sha256']}")
        print(
            f"auth_v2_guard: {len(auth_v2_guard)} bytes "
            f"{result['auth_v2_guard_sha256']}")
        print(
            f"nsdp_parser_guard: {len(nsdp_parser_guard)} bytes "
            f"{result['nsdp_parser_guard_sha256']}")
        print(
            f"{inner_out.name}: {len(result['patched_inner'])} bytes "
            f"{result['inner_sha256']}")
        print(
            f"{outer_out.name}: {len(result['patched_outer'])} bytes "
            f"{result['outer_sha256']}")
        print(f"copied to {generic_out}")
        print(
            "inner crc32_payload=0x%08x crc32_hdr80=0x%08x hdr_sum=0x%02x"
            % (im["payload_crc32"], im["hdr80_crc32"], im["header_sum"]))
        print(
            "outer crc32_payload=0x%08x crc32_hdr80=0x%08x hdr_sum=0x%02x"
            % (om["payload_crc32"], om["hdr80_crc32"], om["header_sum"]))
        return 0
    except (fwimage.FirmwareError, OSError, subprocess.CalledProcessError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
