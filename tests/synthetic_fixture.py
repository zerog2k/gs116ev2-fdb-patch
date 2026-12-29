#!/usr/bin/env python3
"""Build synthetic fake images/manifest for tests without real firmware."""
from __future__ import annotations

import copy
import os
import struct
import subprocess
import sys
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent
REPO_ROOT = TESTS_DIR.parent
SCRIPTS_DIR = REPO_ROOT / "scripts"
for _p in (str(SCRIPTS_DIR), str(TESTS_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import fwimage  # noqa: E402
import verify_patch  # noqa: E402


def build_test_handler(out_path: Path) -> tuple[bytes, str]:
    out_path = Path(out_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    env = dict(os.environ)
    env["PYTHON"] = sys.executable
    proc = subprocess.run(
        [str(SCRIPTS_DIR / "build_handler.sh"), str(out_path)],
        check=True, env=env, capture_output=True, text=True)
    return out_path.read_bytes(), proc.stdout


def build_test_port_name_handler(out_path: Path) -> tuple[bytes, str]:
    out_path = Path(out_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    env = dict(os.environ)
    env["PYTHON"] = sys.executable
    proc = subprocess.run(
        [
            str(SCRIPTS_DIR / "build_handler.sh"),
            str(out_path),
            str(REPO_ROOT / "src" / "port_name_tlv.S"),
            str(REPO_ROOT / "src" / "port_name_link.ld"),
            "port_name_tlv_get",
        ],
        check=True, env=env, capture_output=True, text=True)
    return out_path.read_bytes(), proc.stdout


def build_test_port_name_set_handler(out_path: Path) -> tuple[bytes, str]:
    out_path = Path(out_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    env = dict(os.environ)
    env["PYTHON"] = sys.executable
    proc = subprocess.run(
        [
            str(SCRIPTS_DIR / "build_handler.sh"),
            str(out_path),
            str(REPO_ROOT / "src" / "port_name_set_tlv.S"),
            str(REPO_ROOT / "src" / "port_name_set_link.ld"),
            "port_name_tlv_set",
        ],
        check=True, env=env, capture_output=True, text=True)
    return out_path.read_bytes(), proc.stdout


def build_test_auth_guard_handler(out_path: Path) -> tuple[bytes, str]:
    out_path = Path(out_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    env = dict(os.environ)
    env["PYTHON"] = sys.executable
    proc = subprocess.run(
        [
            str(SCRIPTS_DIR / "build_handler.sh"),
            str(out_path),
            str(REPO_ROOT / "src" / "nsdp_auth_guard.S"),
            str(REPO_ROOT / "src" / "nsdp_auth_guard_link.ld"),
            "nsdp_auth_v2_set",
        ],
        check=True, env=env, capture_output=True, text=True)
    return out_path.read_bytes(), proc.stdout


def build_test_parser_guard_handler(out_path: Path) -> tuple[bytes, str]:
    out_path = Path(out_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    env = dict(os.environ)
    env["PYTHON"] = sys.executable
    proc = subprocess.run(
        [
            str(SCRIPTS_DIR / "build_handler.sh"),
            str(out_path),
            str(REPO_ROOT / "src" / "nsdp_parser_guard.S"),
            str(REPO_ROOT / "src" / "nsdp_parser_guard_link.ld"),
            "nsdp_parser_guard",
        ],
        check=True, env=env, capture_output=True, text=True)
    return out_path.read_bytes(), proc.stdout


def _make_header(version: str, oem: str, product: str,
                 build_time: str = "2099.01.01 00:00:00") -> bytearray:
    header = bytearray(0x100)
    header[0x00:0x10] = b"music_elite".ljust(16, b"\x00")
    header[0x10:0x30] = version.encode("ascii").ljust(32, b"\x00")
    header[0x30:0x50] = build_time.encode("ascii").ljust(32, b"\x00")
    header[0x50:0x60] = oem.encode("ascii").ljust(16, b"\x00")
    header[0x60:0x70] = product.encode("ascii").ljust(16, b"\x00")
    header[0x70:0x74] = struct.pack(">I", 0x100)
    return header


def make_synthetic_stock(manifest: dict) -> tuple[bytes, bytes]:
    """Return synthetic (stock_outer, stock_inner) valid for the format."""
    desc_off = fwimage.mconst(manifest, "descriptor_offset")
    pn_desc_off = fwimage.mconst(manifest, "port_name_descriptor_offset")
    auth_desc_off = fwimage.mconst(manifest, "auth_v2_descriptor_offset")
    size = int(manifest["inner_elite_size"])
    block = bytes(((i * 37 + 11) & 0xFF) for i in range(4096))
    inner = bytearray((block * (size // len(block) + 1))[:size])
    inner[0:0x100] = _make_header("0.0.0.0", "QCA", "QFN_DEMO")
    inner[desc_off:desc_off + 16] = fwimage.STOCK_DESC20
    inner[pn_desc_off:pn_desc_off + 16] = fwimage.STOCK_DESC21
    inner[auth_desc_off:auth_desc_off + 16] = fwimage.STOCK_DESC23
    for key, stock_bytes in (
        ("nsdp_parse_header_patch_offset", fwimage.STOCK_PARSER_HEADER),
        ("nsdp_parse_value_patch_offset", fwimage.STOCK_PARSER_VALUE_JUMP),
        ("nsdp_parse_value_delay_patch_offset",
         fwimage.STOCK_PARSER_VALUE_DELAY),
        ("nsdp_dhcp_auth_patch_offset", fwimage.STOCK_DHCP_AUTH_BRANCH),
    ):
        off = fwimage.mconst(manifest, key)
        inner[off:off + 4] = stock_bytes
    dhcp_off = fwimage.mconst(manifest, "nsdp_dhcp_auth_patch_offset")
    inner[dhcp_off + 4:dhcp_off + 8] = fwimage.STOCK_DHCP_AUTH_DELAY
    fwimage.update_image_header(inner)
    stock_inner = bytes(inner)
    fwimage.verify_image_header(stock_inner, "synthetic stock inner")

    outer = bytearray(_make_header(
        manifest["stock_version"], "NETGEAR", "JGS516PE"))
    outer.extend(fwimage.make_gzip(
        stock_inner,
        mtime=fwimage.mconst(manifest, "gzip_mtime"),
        filename=manifest["gzip_filename"].encode("ascii"),
        xfl=int(manifest["gzip_xfl"]),
        os_byte=int(manifest["gzip_os"]),
    ))
    fwimage.update_image_header(
        outer, max_payload_len=fwimage.mconst(manifest, "max_outer_image_length"))
    stock_outer = bytes(outer)
    fwimage.verify_image_header(
        stock_outer, "synthetic stock outer",
        max_payload_len=fwimage.mconst(manifest, "max_outer_image_length"))
    return stock_outer, stock_inner


def make_synthetic_world(tmpdir: Path) -> dict:
    """Build fake stock/patched images, handler, and matching manifest."""
    base_manifest = fwimage.load_manifest()
    stock_outer, stock_inner = make_synthetic_stock(base_manifest)
    manifest = copy.deepcopy(base_manifest)
    manifest["outer_bin_sha256"] = fwimage.sha256_bytes(stock_outer)
    manifest["outer_bin_size"] = len(stock_outer)
    manifest["inner_elite_sha256"] = fwimage.sha256_bytes(stock_inner)
    manifest["inner_elite_size"] = len(stock_inner)
    manifest["stock_inner_size"] = len(stock_inner)

    handler_path = Path(tmpdir) / "handler" / "fdb_tlv_get.bin"
    handler, handler_stdout = build_test_handler(handler_path)
    port_name_handler_path = Path(tmpdir) / "handler" / "port_name_tlv.bin"
    port_name_handler, port_name_handler_stdout = (
        build_test_port_name_handler(port_name_handler_path))
    port_name_set_handler_path = (
        Path(tmpdir) / "handler" / "port_name_set_tlv.bin")
    port_name_set_handler, port_name_set_handler_stdout = (
        build_test_port_name_set_handler(port_name_set_handler_path))
    auth_v2_guard_path = Path(tmpdir) / "handler" / "nsdp_auth_guard.bin"
    auth_v2_guard, auth_v2_guard_stdout = build_test_auth_guard_handler(
        auth_v2_guard_path)
    parser_guard_path = (
        Path(tmpdir) / "handler" / "nsdp_parser_guard.bin")
    nsdp_parser_guard, parser_guard_stdout = (
        build_test_parser_guard_handler(parser_guard_path))
    patched_inner, _ = fwimage.patch_inner_image(
        stock_inner, handler, manifest,
        port_name_handler=port_name_handler,
        port_name_set_handler=port_name_set_handler,
        auth_v2_guard=auth_v2_guard,
        nsdp_parser_guard=nsdp_parser_guard)
    patched_outer, _ = fwimage.build_outer_image(
        stock_outer, patched_inner, manifest)
    manifest["patched_elite_sha256"] = fwimage.sha256_bytes(patched_inner)
    manifest["patched_update_sha256"] = fwimage.sha256_bytes(patched_outer)
    expected = verify_patch.expected_from_manifest(manifest)
    return {
        "manifest": manifest,
        "expected": expected,
        "stock_outer": stock_outer,
        "stock_inner": stock_inner,
        "patched_inner": patched_inner,
        "patched_outer": patched_outer,
        "handler": handler,
        "handler_path": handler_path,
        "handler_stdout": handler_stdout,
        "port_name_handler": port_name_handler,
        "port_name_handler_path": port_name_handler_path,
        "port_name_handler_stdout": port_name_handler_stdout,
        "port_name_set_handler": port_name_set_handler,
        "port_name_set_handler_path": port_name_set_handler_path,
        "port_name_set_handler_stdout": port_name_set_handler_stdout,
        "auth_v2_guard": auth_v2_guard,
        "auth_v2_guard_path": auth_v2_guard_path,
        "auth_v2_guard_stdout": auth_v2_guard_stdout,
        "nsdp_parser_guard": nsdp_parser_guard,
        "nsdp_parser_guard_path": parser_guard_path,
        "nsdp_parser_guard_stdout": parser_guard_stdout,
    }
