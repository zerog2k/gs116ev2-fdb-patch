#!/usr/bin/env python3
"""Shared helpers for the GS116Ev2 image header format and patch layout.

This module is used by the build/fetch/extract scripts. The independent
verifier (verify_patch.py) intentionally reimplements the header formulas
rather than importing them from here.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import struct
import zlib
from pathlib import Path
from typing import Any, Iterable

REPO_ROOT = Path(__file__).resolve().parent.parent
MANIFEST_PATH = REPO_ROOT / "firmware" / "manifest.json"
GENERATED_TOP_DIRS = ("build", "cache", "dist", "out")

IMAGE_HEADER_LENGTH = 0x100
MAGIC = b"music_elite"
STOCK_DESC20 = bytes.fromhex("00150040020000000000000000000000")
STOCK_DESC21 = bytes.fromhex("00160040020000000000000000000000")
STOCK_DESC23 = bytes.fromhex("001a00080200000000000000c0045764")
STOCK_PARSER_HEADER = bytes.fromhex("0234102b")       # sltu v0,s1,s4
STOCK_PARSER_VALUE_JUMP = bytes.fromhex("08010dd7")   # j 0xc004375c
STOCK_PARSER_VALUE_DELAY = bytes.fromhex("0234102b")  # sltu v0,s1,s4
STOCK_DHCP_AUTH_BRANCH = bytes.fromhex("14620027")    # bne v1,v0,0xc0043ddc
PATCH_DHCP_AUTH_BRANCH = bytes.fromhex("10000027")    # beq zero,zero,0xc0043ddc
STOCK_DHCP_AUTH_DELAY = bytes.fromhex("24020006")     # addiu v0,zero,6
NOP = b"\x00\x00\x00\x00"


def encode_mips_j(target: int) -> bytes:
    """Encode a MIPS32 unconditional J instruction to an absolute address."""
    if target & 3:
        raise FirmwareError(f"unaligned jump target 0x{target:x}")
    return struct.pack(">I", 0x08000000 | ((target >> 2) & 0x03FFFFFF))


class FirmwareError(RuntimeError):
    """Raised when an input image does not match the documented format."""


def load_manifest(path: str | Path | None = None) -> dict[str, Any]:
    with open(path or MANIFEST_PATH, "r", encoding="utf-8") as f:
        manifest = json.load(f)
    required = (
        "model", "product", "stock_version", "patched_version", "patch_serial",
        "official_url", "zip_sha256", "zip_member", "outer_bin_sha256",
        "inner_elite_sha256", "inner_elite_size", "patched_elite_sha256",
        "patched_update_sha256", "handler_sha256", "handler_size",
        "gzip_mtime", "gzip_filename", "gzip_xfl", "gzip_os",
        "descriptor_entry", "descriptor_offset", "tlv_id", "handler_offset",
        "handler_vaddr", "fdb_getnext_vaddr", "auth_v2_handler_vaddr",
        "auth_v2_descriptor_entry", "auth_v2_descriptor_offset",
        "auth_v2_guard_offset", "auth_v2_guard_vaddr",
        "auth_v2_guard_sha256", "auth_v2_guard_size",
        "nsdp_parser_guard_offset", "nsdp_parser_guard_vaddr",
        "nsdp_parser_guard_sha256", "nsdp_parser_guard_size",
        "nsdp_header_guard_vaddr", "nsdp_value_guard_vaddr",
        "nsdp_parse_header_patch_offset",
        "nsdp_parse_value_patch_offset",
        "nsdp_parse_value_delay_patch_offset",
        "nsdp_dhcp_auth_patch_offset",
        "port_name_tlv_id", "port_name_descriptor_entry",
        "port_name_descriptor_offset", "port_name_handler_sha256",
        "port_name_handler_size", "port_name_handler_offset",
        "port_name_handler_vaddr", "port_name_set_handler_sha256",
        "port_name_set_handler_size", "port_name_set_handler_offset",
        "port_name_set_handler_vaddr", "port_count_vaddr", "config_read_vaddr",
        "config_write_vaddr",
        "max_outer_image_length", "max_outer_partition_size",
    )
    missing = [k for k in required if k not in manifest]
    if missing:
        raise FirmwareError(f"manifest missing keys: {missing}")
    return manifest


def mconst(manifest: dict[str, Any], key: str) -> int:
    value = manifest[key]
    if isinstance(value, str):
        return int(value, 0)
    return int(value)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: str | Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def key83(seed: int = 0x83) -> bytes:
    """16-byte HMAC key from the firmware's 8-bit LCG output."""
    out = bytearray()
    s = seed & 0xff
    for _ in range(16):
        s = ((s * 0x343FD + 0x269EC3) >> 16) & 0xff
        out.append(s)
    return bytes(out)


KEY83 = key83()


def calc_payload_hmac(payload: bytes) -> bytes:
    crc = zlib.crc32(payload) & 0xFFFFFFFF
    return hmac.new(KEY83, struct.pack(">I", crc), hashlib.md5).digest()


def calc_header_hmac(header: bytes, payload: bytes) -> bytes:
    h = bytearray(header[:IMAGE_HEADER_LENGTH])
    if len(h) != IMAGE_HEADER_LENGTH:
        raise FirmwareError("header shorter than 0x100 bytes")
    h[0xEE:0x100] = b"\x00" * 0x12
    data = bytes(h) + bytes(payload[:0x80])
    crc = zlib.crc32(data) & 0xFFFFFFFF
    return hmac.new(KEY83, struct.pack(">I", crc), hashlib.md5).digest()


def header_fields(buf: bytes | bytearray) -> dict[str, str]:
    def field(off: int, n: int) -> str:
        return bytes(buf[off:off + n]).split(b"\0")[0].decode("ascii", "replace")

    return {
        "magic": field(0x00, 16),
        "version": field(0x10, 32),
        "build_time": field(0x30, 32),
        "oem_id": field(0x50, 16),
        "product_id": field(0x60, 16),
    }


def update_image_header(
    image: bytearray,
    payload_start: int = IMAGE_HEADER_LENGTH,
    max_payload_len: int | None = None,
) -> dict[str, int]:
    """Recompute header 0x74, 0x78, 0xde, 0xee, 0xfe and zero 0xff.

    Mutates ``image`` in place and returns the intermediate checksums.
    """
    if len(image) < IMAGE_HEADER_LENGTH:
        raise FirmwareError("image shorter than 0x100-byte header")
    header = bytearray(image[:IMAGE_HEADER_LENGTH])
    if bytes(header[:13]).rstrip(b"\0") != MAGIC:
        raise FirmwareError(f"bad image magic: {bytes(header[:16])!r}")
    if struct.unpack(">I", header[0x70:0x74])[0] != IMAGE_HEADER_LENGTH:
        raise FirmwareError("header[0x70] != 0x100")
    payload = bytes(image[payload_start:])
    ilen = len(payload)
    if max_payload_len is not None and ilen > max_payload_len:
        raise FirmwareError(
            f"payload length 0x{ilen:x} exceeds max 0x{max_payload_len:x}")

    header[0x74:0x78] = struct.pack(">I", ilen)
    header[0x78] = sum(payload) & 0xFF
    header[0xFF] = 0

    payload_crc = zlib.crc32(payload) & 0xFFFFFFFF
    header[0xDE:0xEE] = calc_payload_hmac(payload)

    h = bytearray(header)
    h[0xEE:0x100] = b"\x00" * 0x12
    hdr80_crc = zlib.crc32(bytes(h) + payload[:0x80]) & 0xFFFFFFFF
    header[0xEE:0xFE] = calc_header_hmac(header, payload)

    hsum = sum(header[:0xFE]) & 0xFF
    header[0xFE] = hsum
    header[0xFF] = 0
    image[:IMAGE_HEADER_LENGTH] = header
    return {
        "image_length": ilen,
        "payload_crc32": payload_crc,
        "hdr80_crc32": hdr80_crc,
        "header_sum": hsum,
    }


def verify_image_header(
    buf: bytes,
    label: str = "image",
    max_payload_len: int | None = None,
) -> dict[str, Any]:
    """Validate an image header using the documented formulas.

    Raises FirmwareError on the first mismatch; returns parsed metadata.
    """
    def check(cond: bool, msg: str) -> None:
        if not cond:
            raise FirmwareError(f"{label}: {msg}")

    check(len(buf) >= IMAGE_HEADER_LENGTH, "shorter than 0x100-byte header")
    check(buf[:13].rstrip(b"\0") == MAGIC, "bad magic")
    check(struct.unpack(">I", buf[0x70:0x74])[0] == IMAGE_HEADER_LENGTH,
          "header[0x70] != 0x100")
    ilen = struct.unpack(">I", buf[0x74:0x78])[0]
    check(0x100 + ilen == len(buf),
          f"0x100 + image_length(0x{ilen:x}) != file length {len(buf)}")
    if max_payload_len is not None:
        check(ilen <= max_payload_len,
              f"image_length 0x{ilen:x} > max 0x{max_payload_len:x}")
    payload = buf[0x100:0x100 + ilen]
    check((sum(payload) & 0xFF) == buf[0x78],
          f"header[0x78]=0x{buf[0x78]:02x} != payload byte sum")
    check(calc_payload_hmac(payload) == buf[0xDE:0xEE],
          "payload HMAC-MD5 mismatch")
    check(calc_header_hmac(buf[:0x100], payload) == buf[0xEE:0xFE],
          "header+80 HMAC-MD5 mismatch")
    check((sum(buf[:0xFE]) & 0xFF) == buf[0xFE] and buf[0xFF] == 0,
          "header checksum/byte 0xff mismatch")
    fields = header_fields(buf)
    return {
        "fields": fields,
        "image_length": ilen,
        "image_checksum": buf[0x78],
        "header_checksum": buf[0xFE],
        "payload_crc32": zlib.crc32(payload) & 0xFFFFFFFF,
    }


def make_gzip(
    data: bytes,
    mtime: int = 0x64522593,
    filename: bytes = b"elite.bin",
    level: int = 9,
    xfl: int = 0,
    os_byte: int = 3,
) -> bytes:
    """Deterministic gzip: raw deflate level 9, FNAME, explicit mtime/XFL/OS."""
    if not 0 <= mtime <= 0xFFFFFFFF:
        raise FirmwareError("gzip mtime out of range")
    co = zlib.compressobj(level, zlib.DEFLATED, -15)
    body = co.compress(data) + co.flush()
    header = (
        b"\x1f\x8b\x08\x08"
        + struct.pack("<I", mtime)
        + bytes((xfl & 0xFF, os_byte & 0xFF))
        + filename
        + b"\x00"
    )
    trailer = struct.pack(
        "<II", zlib.crc32(data) & 0xFFFFFFFF, len(data) & 0xFFFFFFFF)
    return header + body + trailer


def parse_gzip_header(gz: bytes) -> dict[str, Any]:
    if len(gz) < 18 or gz[:3] != b"\x1f\x8b\x08":
        raise FirmwareError("not a gzip stream")
    flags = gz[3]
    if not flags & 0x08:
        raise FirmwareError("gzip FNAME flag not set")
    mtime = struct.unpack("<I", gz[4:8])[0]
    xfl, os_byte = gz[8], gz[9]
    end = gz.index(b"\x00", 10)
    filename = gz[10:end]
    return {
        "flags": flags,
        "mtime": mtime,
        "xfl": xfl,
        "os": os_byte,
        "filename": filename,
    }


def extract_inner_from_outer(
    stock_outer: bytes,
    manifest: dict[str, Any],
) -> bytes:
    """Verify stock outer image and gzip, returning decompressed inner image."""
    outer_sha = sha256_bytes(stock_outer)
    expected_outer = manifest["outer_bin_sha256"]
    if outer_sha != expected_outer:
        raise FirmwareError(
            f"stock outer SHA-256 mismatch: {outer_sha} != {expected_outer}")
    if "outer_bin_size" in manifest and len(stock_outer) != int(manifest["outer_bin_size"]):
        raise FirmwareError(
            f"stock outer size mismatch: {len(stock_outer)} != {manifest['outer_bin_size']}")
    max_len = mconst(manifest, "max_outer_image_length")
    info = verify_image_header(stock_outer, "stock outer", max_payload_len=max_len)
    if info["fields"]["version"] != manifest["stock_version"]:
        raise FirmwareError(
            f"stock outer version {info['fields']['version']!r} != "
            f"{manifest['stock_version']!r}")
    gz = stock_outer[IMAGE_HEADER_LENGTH:]
    meta = parse_gzip_header(gz)
    if meta["filename"] != manifest["gzip_filename"].encode("ascii"):
        raise FirmwareError(
            f"unexpected gzip filename {meta['filename']!r}")
    try:
        inner = zlib.decompress(gz, 47)
    except zlib.error as exc:
        raise FirmwareError(f"failed to decompress outer gzip: {exc}") from exc
    inner_sha = sha256_bytes(inner)
    if inner_sha != manifest["inner_elite_sha256"]:
        raise FirmwareError(
            f"inner elite SHA-256 mismatch: {inner_sha} != "
            f"{manifest['inner_elite_sha256']}")
    if len(inner) != int(manifest["inner_elite_size"]):
        raise FirmwareError(
            f"inner elite size mismatch: {len(inner)} != "
            f"{manifest['inner_elite_size']}")
    return inner


def new_descriptor(
    tlv_id: int,
    get_handler: int,
    *,
    f2: int = 0x0040,
    flags: int = 0x01,
    get_type: int = 0x00,
    set_handler: int = 0,
) -> bytes:
    return struct.pack(
        ">HHBBHII",
        tlv_id,
        f2,
        flags,
        get_type,
        0x0000,
        get_handler,
        set_handler,
    )


def allowed_inner_diff_offsets(manifest: dict[str, Any]) -> set[int]:
    desc_off = mconst(manifest, "descriptor_offset")
    port_name_desc_off = mconst(manifest, "port_name_descriptor_offset")
    auth_desc_off = mconst(manifest, "auth_v2_descriptor_offset")
    header_patch_off = mconst(manifest, "nsdp_parse_header_patch_offset")
    value_patch_off = mconst(manifest, "nsdp_parse_value_patch_offset")
    delay_patch_off = mconst(manifest, "nsdp_parse_value_delay_patch_offset")
    dhcp_auth_patch_off = mconst(
        manifest, "nsdp_dhcp_auth_patch_offset")
    return (
        set(range(0x74, 0x79))       # image_length + image_checksum
        | set(range(0xDE, 0x100))    # both HMACs + header checksum + pad
        | set(range(desc_off, desc_off + 16))
        | set(range(port_name_desc_off, port_name_desc_off + 16))
        | set(range(auth_desc_off, auth_desc_off + 16))
        | set(range(header_patch_off, header_patch_off + 4))
        | set(range(value_patch_off, value_patch_off + 4))
        | set(range(delay_patch_off, delay_patch_off + 4))
        | set(range(dhcp_auth_patch_off, dhcp_auth_patch_off + 4))
    )


def _check_handler(label: str, handler: bytes, manifest: dict[str, Any],
                    size_key: str, hash_key: str) -> None:
    if len(handler) == 0 or len(handler) % 4 != 0:
        raise FirmwareError(f"{label} must be non-empty and 4-byte aligned")
    if size_key in manifest and len(handler) != int(manifest[size_key]):
        raise FirmwareError(
            f"{label} size {len(handler)} != manifest {manifest[size_key]}")
    if sha256_bytes(handler) != manifest[hash_key]:
        raise FirmwareError(f"{label} SHA-256 does not match manifest")


def patch_inner_image(
    stock_inner: bytes,
    handler: bytes,
    manifest: dict[str, Any],
    port_name_handler: bytes | None = None,
    port_name_set_handler: bytes | None = None,
    auth_v2_guard: bytes | None = None,
    nsdp_parser_guard: bytes | None = None,
) -> tuple[bytes, dict[str, Any]]:
    """Return (patched_inner, info), checking the exact inner diff boundary."""
    desc_off = mconst(manifest, "descriptor_offset")
    port_name_desc_off = mconst(manifest, "port_name_descriptor_offset")
    auth_desc_off = mconst(manifest, "auth_v2_descriptor_offset")
    handler_off = mconst(manifest, "handler_offset")
    port_name_handler_off = mconst(manifest, "port_name_handler_offset")
    port_name_set_handler_off = mconst(
        manifest, "port_name_set_handler_offset")
    auth_guard_off = mconst(manifest, "auth_v2_guard_offset")
    parser_guard_off = mconst(manifest, "nsdp_parser_guard_offset")
    header_patch_off = mconst(manifest, "nsdp_parse_header_patch_offset")
    value_patch_off = mconst(manifest, "nsdp_parse_value_patch_offset")
    delay_patch_off = mconst(manifest, "nsdp_parse_value_delay_patch_offset")
    dhcp_auth_patch_off = mconst(
        manifest, "nsdp_dhcp_auth_patch_offset")
    header_guard_vaddr = mconst(manifest, "nsdp_header_guard_vaddr")
    value_guard_vaddr = mconst(manifest, "nsdp_value_guard_vaddr")
    parser_guard_vaddr = mconst(manifest, "nsdp_parser_guard_vaddr")
    auth_guard_vaddr = mconst(manifest, "auth_v2_guard_vaddr")
    stock_inner_size = int(manifest["inner_elite_size"])
    if len(stock_inner) != stock_inner_size:
        raise FirmwareError(
            f"stock inner size {len(stock_inner)} != expected {stock_inner_size}")
    if port_name_handler is None:
        raise FirmwareError("port name handler is required")
    if port_name_set_handler is None:
        raise FirmwareError("port name set handler is required")
    if auth_v2_guard is None:
        raise FirmwareError("auth-v2 guard handler is required")
    if nsdp_parser_guard is None:
        raise FirmwareError("NSDP parser guard handler is required")
    if header_guard_vaddr != parser_guard_vaddr:
        raise FirmwareError(
            "nsdp_header_guard_vaddr must equal nsdp_parser_guard_vaddr")
    _check_handler("handler", handler, manifest, "handler_size", "handler_sha256")
    _check_handler("port name handler", port_name_handler, manifest,
                    "port_name_handler_size", "port_name_handler_sha256")
    _check_handler("port name set handler", port_name_set_handler, manifest,
                    "port_name_set_handler_size",
                    "port_name_set_handler_sha256")
    _check_handler("auth-v2 guard", auth_v2_guard, manifest,
                    "auth_v2_guard_size", "auth_v2_guard_sha256")
    _check_handler("NSDP parser guard", nsdp_parser_guard, manifest,
                    "nsdp_parser_guard_size", "nsdp_parser_guard_sha256")

    inner = bytearray(stock_inner)
    if bytes(inner[desc_off:desc_off + 16]) != STOCK_DESC20:
        raise FirmwareError(
            f"unexpected stock descriptor entry at 0x{desc_off:x}: "
            f"{bytes(inner[desc_off:desc_off + 16]).hex()}")
    if bytes(inner[port_name_desc_off:port_name_desc_off + 16]) != STOCK_DESC21:
        raise FirmwareError(
            f"unexpected stock port-name descriptor entry at "
            f"0x{port_name_desc_off:x}: "
            f"{bytes(inner[port_name_desc_off:port_name_desc_off + 16]).hex()}")
    if bytes(inner[auth_desc_off:auth_desc_off + 16]) != STOCK_DESC23:
        raise FirmwareError(
            f"unexpected stock auth-v2 descriptor entry at "
            f"0x{auth_desc_off:x}: "
            f"{bytes(inner[auth_desc_off:auth_desc_off + 16]).hex()}")

    # Verify exact stock parser sites, then patch them.
    parser_patches = [
        ("header guard", header_patch_off, STOCK_PARSER_HEADER,
         encode_mips_j(header_guard_vaddr)),
        ("value guard", value_patch_off, STOCK_PARSER_VALUE_JUMP,
         encode_mips_j(value_guard_vaddr)),
        ("value guard delay slot", delay_patch_off, STOCK_PARSER_VALUE_DELAY,
         NOP),
    ]
    for label, off, stock_bytes, patched_bytes in parser_patches:
        actual = bytes(inner[off:off + 4])
        if actual != stock_bytes:
            raise FirmwareError(
                f"unexpected stock parser {label} bytes at 0x{off:x}: "
                f"{actual.hex()} != {stock_bytes.hex()}")
        inner[off:off + 4] = patched_bytes
        if bytes(inner[off:off + 4]) != patched_bytes:
            raise FirmwareError(f"failed to patch parser {label} at 0x{off:x}")

    # CVE-2020-35226: force the stock write parser's lone unauthenticated TLV
    # 0x000b (DHCP-mode) branch to the existing rejection path. The delay slot
    # at +4 sets v0=6, so the lone write returns result 0x0600; authenticated
    # TLV 0x001a + 0x000b requests still take the earlier authenticated path.
    actual = bytes(inner[
        dhcp_auth_patch_off:dhcp_auth_patch_off + 4])
    if actual != STOCK_DHCP_AUTH_BRANCH:
        raise FirmwareError(
            f"unexpected stock DHCP-mode auth branch bytes at "
            f"0x{dhcp_auth_patch_off:x}: {actual.hex()} != "
            f"{STOCK_DHCP_AUTH_BRANCH.hex()}")
    inner[dhcp_auth_patch_off:dhcp_auth_patch_off + 4] = (
        PATCH_DHCP_AUTH_BRANCH)
    if bytes(inner[
            dhcp_auth_patch_off:dhcp_auth_patch_off + 4]
            ) != PATCH_DHCP_AUTH_BRANCH:
        raise FirmwareError(
            "failed to patch DHCP-mode auth branch at "
            f"0x{dhcp_auth_patch_off:x}")

    new_desc = new_descriptor(
        mconst(manifest, "tlv_id"),
        mconst(manifest, "handler_vaddr"),
    )
    port_name_desc = new_descriptor(
        mconst(manifest, "port_name_tlv_id"),
        mconst(manifest, "port_name_handler_vaddr"),
        flags=0x03,
        get_type=0x01,
        set_handler=mconst(manifest, "port_name_set_handler_vaddr"),
    )
    auth_desc = STOCK_DESC23[:12] + struct.pack(">I", auth_guard_vaddr)
    auth_desc = bytes(auth_desc)
    inner[desc_off:desc_off + 16] = new_desc
    inner[port_name_desc_off:port_name_desc_off + 16] = port_name_desc
    inner[auth_desc_off:auth_desc_off + 16] = auth_desc
    if len(inner) > handler_off:
        raise FirmwareError(
            f"stock inner extends past handler offset 0x{handler_off:x}")
    inner.extend(b"\x00" * (handler_off - len(inner)))
    inner.extend(handler)
    if len(inner) > port_name_handler_off:
        raise FirmwareError(
            f"handler extends past port-name handler offset "
            f"0x{port_name_handler_off:x}")
    inner.extend(b"\x00" * (port_name_handler_off - len(inner)))
    inner.extend(port_name_handler)
    if len(inner) > port_name_set_handler_off:
        raise FirmwareError(
            f"port-name handler extends past port-name set handler offset "
            f"0x{port_name_set_handler_off:x}")
    inner.extend(b"\x00" * (port_name_set_handler_off - len(inner)))
    inner.extend(port_name_set_handler)
    if len(inner) > auth_guard_off:
        raise FirmwareError(
            f"port-name set handler extends past auth guard offset "
            f"0x{auth_guard_off:x}")
    inner.extend(b"\x00" * (auth_guard_off - len(inner)))
    inner.extend(auth_v2_guard)
    if len(inner) > parser_guard_off:
        raise FirmwareError(
            f"auth guard extends past parser guard offset "
            f"0x{parser_guard_off:x}")
    inner.extend(b"\x00" * (parser_guard_off - len(inner)))
    inner.extend(nsdp_parser_guard)
    metrics = update_image_header(inner)
    inner_bytes = bytes(inner)

    # Check exact diff boundary against stock inner.
    allowed = allowed_inner_diff_offsets(manifest)
    unexpected = [
        i for i in range(stock_inner_size)
        if stock_inner[i] != inner_bytes[i] and i not in allowed
    ]
    if unexpected:
        raise FirmwareError(
            f"unexpected inner changes at offsets {[hex(x) for x in unexpected[:8]]}")
    if inner_bytes[stock_inner_size:handler_off] != b"\x00" * (handler_off - stock_inner_size):
        raise FirmwareError("alignment gap is not zero")
    if inner_bytes[handler_off:handler_off + len(handler)] != handler:
        raise FirmwareError("handler bytes not placed correctly")
    gap_end = port_name_handler_off
    gap_start = handler_off + len(handler)
    if inner_bytes[gap_start:gap_end] != b"\x00" * (gap_end - gap_start):
        raise FirmwareError("gap between handlers is not zero")
    if inner_bytes[port_name_handler_off:
                   port_name_handler_off + len(port_name_handler)] != port_name_handler:
        raise FirmwareError("port name handler bytes not placed correctly")
    set_gap_start = port_name_handler_off + len(port_name_handler)
    set_gap_end = port_name_set_handler_off
    if inner_bytes[set_gap_start:set_gap_end] != b"\x00" * (
            set_gap_end - set_gap_start):
        raise FirmwareError(
            "gap between port name get and set handlers is not zero")
    if inner_bytes[port_name_set_handler_off:
                   port_name_set_handler_off + len(port_name_set_handler)] != (
            port_name_set_handler):
        raise FirmwareError("port name set handler bytes not placed correctly")
    auth_gap_start = port_name_set_handler_off + len(port_name_set_handler)
    if inner_bytes[auth_gap_start:auth_guard_off] != b"\x00" * (
            auth_guard_off - auth_gap_start):
        raise FirmwareError(
            "gap between port name set handler and auth guard is not zero")
    if inner_bytes[auth_guard_off:
                   auth_guard_off + len(auth_v2_guard)] != auth_v2_guard:
        raise FirmwareError("auth-v2 guard bytes not placed correctly")
    parser_gap_start = auth_guard_off + len(auth_v2_guard)
    if inner_bytes[parser_gap_start:parser_guard_off] != b"\x00" * (
            parser_guard_off - parser_gap_start):
        raise FirmwareError(
            "gap between auth guard and parser guard is not zero")
    if inner_bytes[parser_guard_off:
                   parser_guard_off + len(nsdp_parser_guard)] != (
            nsdp_parser_guard):
        raise FirmwareError("NSDP parser guard bytes not placed correctly")
    if len(inner_bytes) != parser_guard_off + len(nsdp_parser_guard):
        raise FirmwareError("unexpected trailing bytes after parser guard")
    for label, off, _, patched_bytes in parser_patches:
        if inner_bytes[off:off + 4] != patched_bytes:
            raise FirmwareError(
                f"parser {label} patch bytes not present at 0x{off:x}")
    if (inner_bytes[
            dhcp_auth_patch_off:dhcp_auth_patch_off + 4]
            != PATCH_DHCP_AUTH_BRANCH):
        raise FirmwareError(
            "DHCP-mode auth branch patch bytes not present at "
            f"0x{dhcp_auth_patch_off:x}")
    verify_image_header(inner_bytes, "patched inner")
    return inner_bytes, {
        "handler_size": len(handler),
        "port_name_handler_size": len(port_name_handler),
        "port_name_set_handler_size": len(port_name_set_handler),
        "auth_v2_guard_size": len(auth_v2_guard),
        "nsdp_parser_guard_size": len(nsdp_parser_guard),
        "patched_inner_size": len(inner_bytes),
        "metrics": metrics,
        "new_descriptor": new_desc,
        "port_name_descriptor": port_name_desc,
        "auth_v2_descriptor": auth_desc,
        "parser_patches": {
            label: {"offset": off, "bytes": patched_bytes.hex()}
            for label, off, _, patched_bytes in parser_patches
        },
        "nsdp_dhcp_auth_patch": {
            "offset": dhcp_auth_patch_off,
            "bytes": PATCH_DHCP_AUTH_BRANCH.hex(),
        },
    }


def build_outer_image(
    stock_outer: bytes,
    patched_inner: bytes,
    manifest: dict[str, Any],
) -> tuple[bytes, dict[str, Any]]:
    """Wrap patched inner in deterministic gzip and rebuild stock outer header."""
    if len(stock_outer) < IMAGE_HEADER_LENGTH:
        raise FirmwareError("stock outer shorter than header")
    header = bytearray(stock_outer[:IMAGE_HEADER_LENGTH])
    version = manifest["patched_version"].encode("ascii")
    if len(version) > 31:
        raise FirmwareError("patched_version must fit 32-byte header field")
    header[0x10:0x30] = version.ljust(0x20, b"\x00")

    gz = make_gzip(
        patched_inner,
        mtime=mconst(manifest, "gzip_mtime"),
        filename=manifest["gzip_filename"].encode("ascii"),
        xfl=int(manifest["gzip_xfl"]),
        os_byte=int(manifest["gzip_os"]),
    )
    if zlib.decompress(gz, 31) != patched_inner:
        raise FirmwareError("gzip round-trip failed (wbits=31)")
    max_len = mconst(manifest, "max_outer_image_length")
    max_part = mconst(manifest, "max_outer_partition_size")
    outer = bytearray(header)
    outer.extend(gz)
    metrics = update_image_header(outer, max_payload_len=max_len)
    outer_bytes = bytes(outer)
    if len(outer_bytes) > max_part:
        raise FirmwareError(
            f"outer image 0x{len(outer_bytes):x} exceeds partition 0x{max_part:x}")
    verify_image_header(outer_bytes, "patched outer", max_payload_len=max_len)
    return outer_bytes, {
        "gzip_size": len(gz),
        "patched_outer_size": len(outer_bytes),
        "metrics": metrics,
    }


def assert_safe_output(
    path: str | Path,
    repo_root: str | Path = REPO_ROOT,
    allowed_dirs: Iterable[str] = GENERATED_TOP_DIRS,
) -> Path:
    """Refuse to write inside tracked repository paths.

    Paths outside the repository (e.g., temporary test directories) are
    allowed. Paths inside the repository must be under an ignored/generated
    top-level directory.
    """
    target = Path(path).expanduser().resolve()
    repo = Path(repo_root).resolve()
    try:
        rel = target.relative_to(repo)
    except ValueError:
        return target
    if not rel.parts or rel.parts[0] not in set(allowed_dirs):
        raise FirmwareError(
            f"refusing to write inside tracked repository path: {target}")
    return target


def write_generated_output(
    path: str | Path,
    data: bytes,
    repo_root: str | Path = REPO_ROOT,
) -> Path:
    target = assert_safe_output(path, repo_root)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(data)
    return target
