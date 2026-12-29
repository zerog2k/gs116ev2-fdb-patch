#!/usr/bin/env python3
"""Independent offline verification of GS116Ev2 patched firmware images.

Path-parameterized; no /tmp paths and no dependency on boot_cfg or a flash
dump. Reimplements the documented header formulas independently from the build
scripts. Runs header/checksum/HMAC checks, exact diff-boundary checks,
descriptor checks, Capstone disassembly checks, and Unicorn protocol
emulation with synthetic FDB, auth, port-count and config-read responses.
"""
from __future__ import annotations

import argparse
import gzip
import hashlib
import hmac
import io
import json
import struct
import sys
import zlib
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_MANIFEST = REPO_ROOT / "firmware" / "manifest.json"
ALIASES = ("GS116Ev2", "JGS524Ev2", "JGS516PE", "JGS524PE")
# Synthetic 8-byte auth-v2 token used only by offline emulation/tests.
AUTH_TOKEN = bytes.fromhex("0123456789abcdef")
AUTH_WRONG_TOKEN = bytes.fromhex("0011223344556677")
DEFAULT_AUTH_V2_HANDLER = 0xC0045764


class VerificationError(AssertionError):
    pass


class Verifier:
    def __init__(self, verbose: bool = True):
        self.verbose = verbose
        self.pass_count = 0

    def emit(self, msg: str) -> None:
        if self.verbose:
            print(msg)

    def ok(self, cond: bool, msg: str) -> None:
        if not cond:
            raise VerificationError(msg)
        self.pass_count += 1
        self.emit("PASS: " + msg)


def sha256(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def key83() -> bytes:
    out = bytearray()
    s = 0x83
    for _ in range(16):
        s = ((s * 0x343FD + 0x269EC3) >> 16) & 0xFF
        out.append(s)
    return bytes(out)


KEY = key83()
KEY_HEX = KEY.hex()


def normalize_expected(raw: dict) -> dict:
    out = dict(raw)
    for k in ("gzip_mtime", "descriptor_offset", "tlv_id", "handler_offset",
              "handler_vaddr", "fdb_getnext_vaddr",
              "auth_v2_handler_vaddr",
              "port_name_tlv_id", "port_name_descriptor_offset",
              "port_name_handler_offset", "port_name_handler_vaddr",
              "port_name_set_handler_offset", "port_name_set_handler_vaddr",
              "port_count_vaddr", "config_read_vaddr", "config_write_vaddr",
              "max_outer_image_length", "max_outer_partition_size"):
        if k in out and isinstance(out[k], str):
            out[k] = int(out[k], 0)
    for k in ("stock_inner_size", "handler_size", "descriptor_entry",
              "port_name_handler_size", "port_name_set_handler_size",
              "port_name_descriptor_entry",
              "gzip_xfl", "gzip_os"):
        if k in out:
            out[k] = int(out[k])
    if isinstance(out.get("gzip_filename"), str):
        out["gzip_filename"] = out["gzip_filename"].encode("ascii")
    return out


def expected_from_manifest(manifest: dict) -> dict:
    return normalize_expected({
        "stock_outer_sha256": manifest["outer_bin_sha256"],
        "stock_inner_sha256": manifest["inner_elite_sha256"],
        "stock_inner_size": manifest["inner_elite_size"],
        "patched_inner_sha256": manifest["patched_elite_sha256"],
        "patched_outer_sha256": manifest["patched_update_sha256"],
        "handler_sha256": manifest["handler_sha256"],
        "handler_size": manifest["handler_size"],
        "stock_version": manifest["stock_version"],
        "patched_version": manifest["patched_version"],
        "descriptor_entry": manifest["descriptor_entry"],
        "descriptor_offset": manifest["descriptor_offset"],
        "tlv_id": manifest["tlv_id"],
        "handler_offset": manifest["handler_offset"],
        "handler_vaddr": manifest["handler_vaddr"],
        "fdb_getnext_vaddr": manifest["fdb_getnext_vaddr"],
        "auth_v2_handler_vaddr": manifest.get(
            "auth_v2_handler_vaddr", f"0x{DEFAULT_AUTH_V2_HANDLER:08x}"),
        "port_name_tlv_id": manifest["port_name_tlv_id"],
        "port_name_descriptor_entry": manifest["port_name_descriptor_entry"],
        "port_name_descriptor_offset": manifest["port_name_descriptor_offset"],
        "port_name_handler_sha256": manifest["port_name_handler_sha256"],
        "port_name_handler_size": manifest["port_name_handler_size"],
        "port_name_handler_offset": manifest["port_name_handler_offset"],
        "port_name_handler_vaddr": manifest["port_name_handler_vaddr"],
        "port_name_set_handler_sha256":
            manifest["port_name_set_handler_sha256"],
        "port_name_set_handler_size": manifest["port_name_set_handler_size"],
        "port_name_set_handler_offset": manifest["port_name_set_handler_offset"],
        "port_name_set_handler_vaddr": manifest["port_name_set_handler_vaddr"],
        "port_count_vaddr": manifest["port_count_vaddr"],
        "config_read_vaddr": manifest["config_read_vaddr"],
        "config_write_vaddr": manifest["config_write_vaddr"],
        "gzip_mtime": manifest["gzip_mtime"],
        "gzip_filename": manifest["gzip_filename"],
        "gzip_xfl": manifest["gzip_xfl"],
        "gzip_os": manifest["gzip_os"],
        "max_outer_image_length": manifest["max_outer_image_length"],
        "max_outer_partition_size": manifest["max_outer_partition_size"],
    })


def verify_image_header(v: Verifier, buf: bytes, label: str,
                        max_payload_len: int | None = None):
    v.emit(f"--- header verification: {label} "
           f"(len={len(buf)} sha256={sha256(buf)})")
    v.ok(len(buf) >= 0x100, f"{label}: has 0x100-byte header")
    v.ok(buf[:13].rstrip(b"\0") == b"music_elite",
         f"{label}: magic music_elite")
    v.ok(buf[0x70:0x74] == struct.pack(">I", 0x100),
         f"{label}: header[0x70] == 0x100")
    ilen = struct.unpack(">I", buf[0x74:0x78])[0]
    v.ok(0x100 + ilen == len(buf),
         f"{label}: 0x100 + image_length(0x{ilen:x}) == file length")
    if max_payload_len is not None:
        v.ok(ilen <= max_payload_len,
             f"{label}: image_length <= 0x{max_payload_len:x}")
    payload = buf[0x100:0x100 + ilen]
    v.ok((sum(payload) & 0xFF) == buf[0x78],
         f"{label}: header[0x78]={buf[0x78]:#x} equals 8-bit payload byte sum")
    crc_payload = zlib.crc32(payload) & 0xFFFFFFFF
    hmac_payload = hmac.new(
        KEY, struct.pack(">I", crc_payload), hashlib.md5).digest()
    v.ok(hmac_payload == buf[0xDE:0xEE],
         f"{label}: payload HMAC-MD5 ok (crc32=0x{crc_payload:08x})")
    h = bytearray(buf[:0x100])
    h[0xEE:0x100] = b"\x00" * 0x12
    data = bytes(h) + payload[:0x80]
    crc_hdr80 = zlib.crc32(data) & 0xFFFFFFFF
    hmac_hdr = hmac.new(
        KEY, struct.pack(">I", crc_hdr80), hashlib.md5).digest()
    v.ok(hmac_hdr == buf[0xEE:0xFE],
         f"{label}: header+80 HMAC-MD5 ok (crc32=0x{crc_hdr80:08x})")
    hsum = sum(buf[:0xFE]) & 0xFF
    v.ok(hsum == buf[0xFE] and buf[0xFF] == 0,
         f"{label}: header[0xFE]={buf[0xFE]:#x} equals 8-bit header sum "
         f"and [0xff]==0")
    fields = (
        buf[0x10:0x30].split(b"\0")[0].decode("ascii", "replace"),
        buf[0x30:0x50].split(b"\0")[0].decode("ascii", "replace"),
        buf[0x50:0x60].split(b"\0")[0].decode("ascii", "replace"),
        buf[0x60:0x70].split(b"\0")[0].decode("ascii", "replace"),
    )
    v.emit(
        f"    version={fields[0]!r} build={fields[1]!r} oem={fields[2]!r} "
        f"product={fields[3]!r} image_length=0x{ilen:x} "
        f"checksum=0x{buf[0x78]:02x} hdr_checksum=0x{buf[0xFE]:02x}")
    return fields, ilen


def check_descriptor(v: Verifier, inner: bytes, e: dict) -> None:
    desc_off = e["descriptor_offset"]
    raw = inner[desc_off:desc_off + 16]
    tid, f2, flags, get_type, reserved, get_h, set_h = struct.unpack(
        ">HHBBHII", raw)
    v.emit(f"--- descriptor entry {e['descriptor_entry']}: {raw.hex()}")
    expected_raw = struct.pack(
        ">HHBBHII", e["tlv_id"], 0x0040, 0x01, 0x00, 0x0000,
        e["handler_vaddr"], 0)
    v.ok(raw == expected_raw, "descriptor raw bytes exact")
    v.ok(tid == e["tlv_id"], f"descriptor id == 0x{e['tlv_id']:04x}")
    v.ok(f2 == 0x0040, "descriptor f2 == 0x0040 (maximum TLV value length metadata)")
    v.ok(flags == 0x01, "descriptor flags == 0x01 (read allowed, write disallowed)")
    v.ok(get_type == 0x00, "descriptor get_type == 0 (__tlv_get_one)")
    v.ok(reserved == 0, "descriptor reserved == 0")
    v.ok(get_h == e["handler_vaddr"],
         f"descriptor get_handler == 0x{e['handler_vaddr']:08x}")
    v.ok(set_h == 0, "descriptor set_handler == 0")


def check_port_name_descriptor(v: Verifier, inner: bytes, e: dict) -> None:
    desc_off = e["port_name_descriptor_offset"]
    raw = inner[desc_off:desc_off + 16]
    tid, f2, flags, get_type, reserved, get_h, set_h = struct.unpack(
        ">HHBBHII", raw)
    v.emit(f"--- port-name descriptor entry "
           f"{e['port_name_descriptor_entry']}: {raw.hex()}")
    expected_raw = struct.pack(
        ">HHBBHII", e["port_name_tlv_id"], 0x0040, 0x03, 0x01, 0x0000,
        e["port_name_handler_vaddr"], e["port_name_set_handler_vaddr"])
    v.ok(raw == expected_raw, "port-name descriptor raw bytes exact")
    v.ok(tid == e["port_name_tlv_id"],
         f"port-name descriptor id == 0x{e['port_name_tlv_id']:04x}")
    v.ok(f2 == 0x0040,
         "port-name descriptor f2 == 0x0040 (maximum TLV value length)")
    v.ok(flags == 0x03,
         "port-name descriptor flags == 0x03 (read and write allowed)")
    v.ok(get_type == 0x01,
         "port-name descriptor get_type == 0x01 (bulk per-port dispatch)")
    v.ok(reserved == 0, "port-name descriptor reserved == 0")
    v.ok(get_h == e["port_name_handler_vaddr"],
         f"port-name descriptor get_handler == "
         f"0x{e['port_name_handler_vaddr']:08x}")
    v.ok(set_h == e["port_name_set_handler_vaddr"],
         f"port-name descriptor set_handler == "
         f"0x{e['port_name_set_handler_vaddr']:08x}")


def check_handler_disassembly(v: Verifier, handler: bytes, e: dict,
                              disasm_output: str | None = None) -> None:
    import capstone

    handler_vaddr = e["handler_vaddr"]
    fdb_getnext = e["fdb_getnext_vaddr"]
    auth_v2_handler = e["auth_v2_handler_vaddr"]
    md = capstone.Cs(
        capstone.CS_ARCH_MIPS,
        capstone.CS_MODE_MIPS32 | capstone.CS_MODE_BIG_ENDIAN)
    md.detail = True
    insns = list(md.disasm(handler, handler_vaddr))
    v.ok(sum(i.size for i in insns) == len(handler),
         f"capstone disassembles all {len(handler)} handler bytes")
    start = handler_vaddr
    end = handler_vaddr + len(handler)
    branches = []
    jals = []
    for ins in insns:
        mn = ins.mnemonic
        if mn == "jr":
            if ins.op_str.strip() != "$ra":
                raise VerificationError(
                    f"jr at {ins.address:#x} only returns via $ra")
        if "$gp" in ins.op_str:
            raise VerificationError(f"{ins.address:#x}: no $gp reference")
        if mn in ("jalr", "syscall", "break"):
            raise VerificationError(
                f"{ins.address:#x}: no jalr/syscall/break")
        if mn in ("j", "jal", "beq", "bne", "beqz", "bnez", "bgez", "bgtz",
                  "blez", "bltz", "bgezal", "bltzal"):
            target = ins.operands[-1].imm
            if mn == "jal":
                if target not in (fdb_getnext, auth_v2_handler):
                    raise VerificationError(
                        f"jal at {ins.address:#x} targets unexpected "
                        f"{target:#x}")
                jals.append((ins.address, target))
            else:
                if not (start <= target < end):
                    raise VerificationError(
                        f"{mn} at {ins.address:#x} -> {target:#x} "
                        f"outside handler")
                branches.append((ins.address, mn, target))
    v.ok(len(jals) == 2 and
         [target for _, target in jals] == [auth_v2_handler, fdb_getnext],
         f"exactly two calls in order: auth handler 0x{auth_v2_handler:08x} "
         f"at {jals[0][0]:#x}, fdb_mac_getnext 0x{fdb_getnext:08x} at "
         f"{jals[1][0]:#x}")
    v.ok(len(branches) > 0,
         f"all {len(branches)} branch/jump targets stay inside handler")
    v.ok(all("$gp" not in i.op_str for i in insns) and
         all(i.mnemonic not in ("jalr", "syscall", "break") for i in insns),
         "no $gp references, jalr, syscall or break instructions")
    v.ok(insns[0].mnemonic == "addiu" and
         insns[0].op_str == "$sp, $sp, -0x90",
         "prologue allocates 0x90-byte aligned stack frame")
    v.ok(insns[-1].mnemonic == "addiu" and
         insns[-1].op_str == "$sp, $sp, 0x90",
         "epilogue deallocates 0x90-byte stack frame")
    v.ok(insns[-2].mnemonic == "jr" and insns[-2].op_str == "$ra",
         "epilogue returns via jr $ra")
    save = {}
    restore = {}
    for ins in insns:
        if ins.mnemonic == "sw" and "($sp)" in ins.op_str:
            parts = ins.op_str.replace(" ", "").split(",")
            reg = parts[0]
            off = int(parts[1].split("(")[0], 0)
            if reg in ("$ra", "$s0", "$s1", "$s2", "$s3", "$s4", "$s5",
                       "$s6", "$s7"):
                save[reg] = off
        if ins.mnemonic == "lw" and "($sp)" in ins.op_str:
            parts = ins.op_str.replace(" ", "").split(",")
            reg = parts[0]
            off = int(parts[1].split("(")[0], 0)
            if reg in ("$ra", "$s0", "$s1", "$s2", "$s3", "$s4", "$s5",
                       "$s6", "$s7"):
                restore[reg] = off
    v.ok(set(save) == {"$ra", "$s0", "$s1", "$s2", "$s3", "$s4", "$s5",
                       "$s6", "$s7"},
         "prologue saves $ra and all $s0-$s7")
    v.ok(save == restore,
         "epilogue restores $ra and $s0-$s7 from the same stack slots")
    v.ok(all(0 <= off <= 0x84 and off % 4 == 0 for off in save.values()),
         "saved-register stack offsets are 4-byte aligned inside the frame")
    mn_op = [(i.mnemonic, i.op_str) for i in insns]
    v.ok(("lhu", "$t0, 0($s0)") in mn_op and
         ("addiu", "$t1, $zero, 0xa") in mn_op,
         "disassembly contains length==10 request validation")
    v.ok(("addiu", "$t0, $zero, 8") in mn_op and
         ("sh", "$t0, 0x88($sp)") in mn_op and
         ("addiu", "$a0, $sp, 0x88") in mn_op and
         ("addiu", "$a1, $s1, 2") in mn_op,
         "disassembly contains auth-v2 ABI: auth_len=8 at sp+0x88, "
         "token pointer request+2")
    v.ok(("ori", "$t0, $zero, 0xffff") in mn_op and
         ("addiu", "$t0, $zero, 6") in mn_op and
         ("addiu", "$t0, $zero, 0x40") in mn_op and
         ("addiu", "$t0, $zero, 4") in mn_op,
         "disassembly contains cursor/page-size/length constants")
    v.ok(("addiu", "$t1, $zero, 1") in mn_op and
         ("addiu", "$t1, $zero, 2") in mn_op and
         ("sltiu", "$t0, $s3, 0x11") in mn_op and
         ("sltiu", "$t0, $s3, 0x1a") in mn_op and
         ("move", "$t2, $s3") in mn_op and
         ("addiu", "$t2, $s3, -0x11") in mn_op and
         ("sw", "$zero, 0x84($sp)") in mn_op and
         ("lw", "$a3, 0x84($sp)") in mn_op,
         "disassembly contains interface-filter loops (ports 0..16, trunks "
         "0..8, masks 1/2) and flag fallback")
    auth_jal_addr, auth_target = jals[0]
    idx_auth = next(i for i, ins in enumerate(insns)
                    if ins.address == auth_jal_addr)
    auth_block = insns[max(0, idx_auth - 6):idx_auth]
    auth_ops = [(i.mnemonic, i.op_str) for i in auth_block]
    v.ok(("addiu", "$t0, $zero, 8") in auth_ops and
         ("sh", "$t0, 0x88($sp)") in auth_ops and
         ("addiu", "$a0, $sp, 0x88") in auth_ops and
         ("addiu", "$a1, $s1, 2") in auth_ops,
         "auth call setup passes a0=&auth_len(8) and a1=request token")
    idx = next(i for i, ins in enumerate(insns) if ins.address == jals[1][0])
    call_block = insns[max(0, idx - 5):idx]
    call_ops = [(i.mnemonic, i.op_str) for i in call_block]
    v.ok(("move", "$a1, $t1") in call_ops and
         ("lw", "$a3, 0x84($sp)") in call_ops and
         ("move", "$a0, $s6") in call_ops and
         ("move", "$a2, $s7") in call_ops,
         "fdb call setup passes state, filter_mask (1/2), filter/raw, flag "
         "from sweep state")
    for ins in insns:
        if "($sp)" in ins.op_str:
            off = int(ins.op_str.replace(" ", "").split(",")[1].split("(")[0], 0)
            v.ok(0 <= off < 0x90,
                 f"{ins.address:#x}: $sp offset {off:#x} within frame")
    for ins in insns:
        if ins.mnemonic in ("sb", "sh") and "($s2)" in ins.op_str:
            off = int(ins.op_str.replace(" ", "").split(",")[1].split("(")[0], 0)
            v.ok(0 <= off <= 3,
                 f"{ins.address:#x}: direct output store offset {off} <= 3")
    v.emit(f"    instructions={len(insns)} branches={len(branches)} "
           f"jals={len(jals)}")
    v.emit("    branch targets: " +
           ", ".join(f"{a:#x}->{t:#x}" for a, _, t in branches))
    if disasm_output:
        with open(disasm_output, "w", encoding="ascii") as f:
            for ins in insns:
                f.write(f"{ins.address:08x}: {ins.bytes.hex()} "
                        f"{ins.mnemonic} {ins.op_str}\n")


def check_port_name_handler_disassembly(v: Verifier, handler: bytes,
                                         e: dict,
                                         disasm_output: str | None = None) -> None:
    import capstone

    handler_vaddr = e["port_name_handler_vaddr"]
    port_count_vaddr = e["port_count_vaddr"]
    config_read_vaddr = e["config_read_vaddr"]
    md = capstone.Cs(
        capstone.CS_ARCH_MIPS,
        capstone.CS_MODE_MIPS32 | capstone.CS_MODE_BIG_ENDIAN)
    md.detail = True
    insns = list(md.disasm(handler, handler_vaddr))
    v.ok(sum(i.size for i in insns) == len(handler),
         f"capstone disassembles all {len(handler)} port-name handler bytes")
    start = handler_vaddr
    end = handler_vaddr + len(handler)
    branches = []
    jals = []
    for ins in insns:
        mn = ins.mnemonic
        if mn == "jr":
            if ins.op_str.strip() != "$ra":
                raise VerificationError(
                    f"jr at {ins.address:#x} only returns via $ra")
        if "$gp" in ins.op_str:
            raise VerificationError(f"{ins.address:#x}: no $gp reference")
        if mn in ("jalr", "syscall", "break"):
            raise VerificationError(
                f"{ins.address:#x}: no jalr/syscall/break")
        if mn in ("j", "jal", "beq", "bne", "beqz", "bnez", "bgez", "bgtz",
                  "blez", "bltz", "bgezal", "bltzal"):
            target = ins.operands[-1].imm
            if mn == "jal":
                if target not in (port_count_vaddr, config_read_vaddr):
                    raise VerificationError(
                        f"jal at {ins.address:#x} targets unexpected "
                        f"{target:#x}")
                jals.append((ins.address, target))
            else:
                if not (start <= target < end):
                    raise VerificationError(
                        f"{mn} at {ins.address:#x} -> {target:#x} "
                        f"outside handler")
                branches.append((ins.address, mn, target))
    v.ok(len(jals) == 2 and
         [target for _, target in jals] == [port_count_vaddr,
                                              config_read_vaddr],
         f"exactly two calls in order: port_count "
         f"0x{port_count_vaddr:08x} at {jals[0][0]:#x}, config read "
         f"0x{config_read_vaddr:08x} at {jals[1][0]:#x}")
    v.ok(len(branches) > 0,
         f"all {len(branches)} port-name branch/jump targets stay inside "
         "handler")
    v.ok(all("$gp" not in i.op_str for i in insns) and
         all(i.mnemonic not in ("jalr", "syscall", "break") for i in insns),
         "port-name handler: no $gp references, jalr, syscall or break")
    v.ok(insns[0].mnemonic == "addiu" and
         insns[0].op_str == "$sp, $sp, -0x430",
         "port-name prologue allocates 0x430-byte aligned stack frame")
    v.ok(insns[-1].mnemonic == "addiu" and
         insns[-1].op_str == "$sp, $sp, 0x430",
         "port-name epilogue deallocates 0x430-byte stack frame")
    v.ok(insns[-2].mnemonic == "jr" and insns[-2].op_str == "$ra",
         "port-name epilogue returns via jr $ra")
    save = {}
    restore = {}
    for ins in insns:
        if ins.mnemonic == "sw" and "($sp)" in ins.op_str:
            parts = ins.op_str.replace(" ", "").split(",")
            reg = parts[0]
            off = int(parts[1].split("(")[0], 0)
            if reg in ("$ra", "$s0", "$s1", "$s2", "$s3"):
                save[reg] = off
        if ins.mnemonic == "lw" and "($sp)" in ins.op_str:
            parts = ins.op_str.replace(" ", "").split(",")
            reg = parts[0]
            off = int(parts[1].split("(")[0], 0)
            if reg in ("$ra", "$s0", "$s1", "$s2", "$s3"):
                restore[reg] = off
    v.ok(set(save) == {"$ra", "$s0", "$s1", "$s2", "$s3"},
         "port-name prologue saves $ra and $s0-$s3")
    v.ok(save == restore,
         "port-name epilogue restores $ra and $s0-$s3 from the same slots")
    v.ok(all(0x410 <= off < 0x430 and off % 4 == 0
             for off in save.values()),
         "port-name saved-register offsets are after the config buffer and "
         "4-byte aligned inside frame")
    mn_op = [(i.mnemonic, i.op_str) for i in insns]
    v.ok(("lhu", "$t0, 0($s0)") in mn_op and
         ("addiu", "$t1, $zero, 1") in mn_op,
         "port-name handler validates request length == 1")
    v.ok(("addiu", "$v0, $zero, 4") in mn_op and
         ("addiu", "$v0, $zero, 5") in mn_op and
         ("addiu", "$v0, $zero, 2") in mn_op,
         "port-name handler returns length error 4, value error 5 and "
         "config failure 2")
    v.ok(("lbu", "$s3, 0($s1)") in mn_op and
         ("sltiu", "$t0, $s3, 0x11") in mn_op,
         "port-name handler reads port byte and bounds it to 16 ports")
    v.ok(("addiu", "$a0, $zero, 0x40f") in mn_op and
         ("addiu", "$a1, $sp, 0x10") in mn_op and
         ("sll", "$a2, $s3, 6") in mn_op and
         ("jal", f"0x{config_read_vaddr:08x}") in mn_op,
         "port-name handler reads config item 1039 into sp+0x10 with "
         "port*64 length")
    v.ok(("addiu", "$t3, $zero, 0x3f") in mn_op and
         ("sb", "$s3, 0($s2)") in mn_op and
         ("sh", "$t0, 0($s0)") in mn_op,
         "port-name handler writes port byte and caps name at 63 bytes")
    for ins in insns:
        if "($sp)" in ins.op_str:
            off = int(ins.op_str.replace(" ", "").split(",")[1].
                      split("(")[0], 0)
            v.ok(0 <= off < 0x430,
                 f"{ins.address:#x}: $sp offset {off:#x} within frame")
    v.emit(f"    port-name instructions={len(insns)} "
           f"branches={len(branches)} jals={len(jals)}")
    if disasm_output:
        with open(disasm_output + ".port_name", "w", encoding="ascii") as f:
            for ins in insns:
                f.write(f"{ins.address:08x}: {ins.bytes.hex()} "
                        f"{ins.mnemonic} {ins.op_str}\n")


def check_port_name_set_handler_disassembly(
        v: Verifier, handler: bytes, e: dict,
        disasm_output: str | None = None) -> None:
    import capstone

    handler_vaddr = e["port_name_set_handler_vaddr"]
    port_count_vaddr = e["port_count_vaddr"]
    config_read_vaddr = e["config_read_vaddr"]
    config_write_vaddr = e["config_write_vaddr"]
    md = capstone.Cs(
        capstone.CS_ARCH_MIPS,
        capstone.CS_MODE_MIPS32 | capstone.CS_MODE_BIG_ENDIAN)
    md.detail = True
    insns = list(md.disasm(handler, handler_vaddr))
    v.ok(sum(i.size for i in insns) == len(handler),
         f"capstone disassembles all {len(handler)} port-name set handler "
         "bytes")
    start = handler_vaddr
    end = handler_vaddr + len(handler)
    branches = []
    jals = []
    for ins in insns:
        mn = ins.mnemonic
        if mn == "jr":
            if ins.op_str.strip() != "$ra":
                raise VerificationError(
                    f"jr at {ins.address:#x} only returns via $ra")
        if "$gp" in ins.op_str:
            raise VerificationError(f"{ins.address:#x}: no $gp reference")
        if mn in ("jalr", "syscall", "break"):
            raise VerificationError(
                f"{ins.address:#x}: no jalr/syscall/break")
        if mn in ("j", "jal", "beq", "bne", "beqz", "bnez", "bgez", "bgtz",
                  "blez", "bltz", "bgezal", "bltzal"):
            target = ins.operands[-1].imm
            if mn == "jal":
                if target not in (port_count_vaddr, config_read_vaddr,
                                  config_write_vaddr):
                    raise VerificationError(
                        f"jal at {ins.address:#x} targets unexpected "
                        f"{target:#x}")
                jals.append((ins.address, target))
            else:
                if not (start <= target < end):
                    raise VerificationError(
                        f"{mn} at {ins.address:#x} -> {target:#x} "
                        f"outside handler")
                branches.append((ins.address, mn, target))
    v.ok(len(jals) == 3 and
         [target for _, target in jals] == [
             port_count_vaddr, config_read_vaddr, config_write_vaddr],
         f"exactly three calls in order: port_count "
         f"0x{port_count_vaddr:08x} at {jals[0][0]:#x}, config read "
         f"0x{config_read_vaddr:08x} at {jals[1][0]:#x}, config write "
         f"0x{config_write_vaddr:08x} at {jals[2][0]:#x}")
    v.ok(len(branches) > 0,
         f"all {len(branches)} port-name set branch/jump targets stay inside "
         "handler")
    v.ok(all("$gp" not in i.op_str for i in insns) and
         all(i.mnemonic not in ("jalr", "syscall", "break") for i in insns),
         "port-name set handler: no $gp references, jalr, syscall or break")
    v.ok(insns[0].mnemonic == "addiu" and
         insns[0].op_str == "$sp, $sp, -0x630",
         "port-name set prologue allocates 0x630-byte aligned stack frame")
    v.ok(insns[-1].mnemonic == "addiu" and
         insns[-1].op_str == "$sp, $sp, 0x630",
         "port-name set epilogue deallocates 0x630-byte stack frame")
    v.ok(insns[-2].mnemonic == "jr" and insns[-2].op_str == "$ra",
         "port-name set epilogue returns via jr $ra")
    save = {}
    restore = {}
    for ins in insns:
        if ins.mnemonic == "sw" and "($sp)" in ins.op_str:
            parts = ins.op_str.replace(" ", "").split(",")
            reg = parts[0]
            off = int(parts[1].split("(")[0], 0)
            if reg in ("$ra", "$s0", "$s1", "$s2", "$s3", "$s4"):
                save[reg] = off
        if ins.mnemonic == "lw" and "($sp)" in ins.op_str:
            parts = ins.op_str.replace(" ", "").split(",")
            reg = parts[0]
            off = int(parts[1].split("(")[0], 0)
            if reg in ("$ra", "$s0", "$s1", "$s2", "$s3", "$s4"):
                restore[reg] = off
    v.ok(set(save) == {"$ra", "$s0", "$s1", "$s3", "$s4"},
         "port-name set prologue saves $ra and $s0, $s1, $s3, $s4")
    v.ok(save == restore,
         "port-name set epilogue restores $ra and $s0, $s1, $s3, $s4 from "
         "the same slots")
    v.ok(all(0x610 <= off < 0x630 and off % 4 == 0
             for off in save.values()),
         "port-name set saved-register offsets are after the config buffer "
         "and 4-byte aligned inside frame")
    mn_op = [(i.mnemonic, i.op_str) for i in insns]
    v.ok(("move", "$s0, $a0") in mn_op and
         ("move", "$s1, $a1") in mn_op and
         ("lhu", "$t0, 0($s0)") in mn_op and
         ("sltiu", "$t0, $t0, 0x41") in mn_op,
         "port-name set ABI and request length 1..64 validation constants")
    v.ok(("lbu", "$s3, 0($s1)") in mn_op and
         ("sltu", "$t0, $v0, $s3") in mn_op and
         ("sltiu", "$t0, $s3, 0x11") in mn_op,
         "port-name set reads port byte and bounds it to port_count and 16")
    v.ok(("addiu", "$t3, $zero, 0x20") in mn_op and
         ("addiu", "$t4, $zero, 0x7f") in mn_op and
         ("lbu", "$t5, 0($t1)") in mn_op and
         ("sltu", "$t6, $t5, $t3") in mn_op and
         ("sltu", "$t6, $t5, $t4") in mn_op,
         "port-name set validates printable ASCII 0x20..0x7e name bytes")
    v.ok(("addiu", "$t0, $sp, 0x10") in mn_op and
         ("addiu", "$t1, $zero, 0x180") in mn_op and
         ("addiu", "$a0, $zero, 0x40f") in mn_op and
         ("addiu", "$a1, $sp, 0x10") in mn_op and
         ("addiu", "$a2, $zero, 0x600") in mn_op and
         ("jal", f"0x{config_read_vaddr:08x}") in mn_op and
         ("jal", f"0x{config_write_vaddr:08x}") in mn_op,
         "port-name set zeroes 1536-byte buffer and reads/writes config 1039 "
         "length 1536")
    v.ok(("sll", "$t0, $t0, 6") in mn_op and
         ("addiu", "$t1, $zero, 0x10") in mn_op and
         ("lbu", "$t4, 0($t3)") in mn_op and
         ("lbu", "$t5, 0($t1)") in mn_op and
         any(m == "bne" and o.startswith("$t4, $t5, ")
             for m, o in mn_op),
         "port-name set compares existing NUL-terminated record bytes and "
         "zeroes 64 target bytes")
    v.ok(("addiu", "$v0, $zero, 4") in mn_op and
         ("addiu", "$v0, $zero, 5") in mn_op and
         ("addiu", "$v0, $zero, 2") in mn_op,
         "port-name set returns length error 4, value error 5 and config "
         "failure 2")
    bad_stores = [ins for ins in insns
                  if ins.mnemonic in ("sb", "sh", "sw") and
                  any(base in ins.op_str for base in ("($s0)", "($a0)",
                                                       "($a2)"))]
    v.ok(not bad_stores,
         "port-name set never stores through out_len/request/scratch pointers")
    for ins in insns:
        if "($sp)" in ins.op_str:
            off = int(ins.op_str.replace(" ", "").split(",")[1].
                      split("(")[0], 0)
            v.ok(0 <= off < 0x630,
                 f"{ins.address:#x}: $sp offset {off:#x} within frame")
    v.emit(f"    port-name set instructions={len(insns)} "
           f"branches={len(branches)} jals={len(jals)}")
    if disasm_output:
        with open(disasm_output + ".port_name_set", "w", encoding="ascii") as f:
            for ins in insns:
                f.write(f"{ins.address:08x}: {ins.bytes.hex()} "
                        f"{ins.mnemonic} {ins.op_str}\n")


class HandlerEmulator:
    """Emulate the handler under Unicorn with synthetic fdb/auth stubs.

    Unicorn's MIPS model cannot map addresses >= 0x80000000, so handler and
    stubs are relocated under the same low 28-bit offsets with top nibble 0.
    MIPS PC-relative branches and j/jal (top nibble from PC+4) remain
    semantically identical, and this proves no absolute data/gp assumptions.
    """

    def __init__(self, handler: bytes, handler_vaddr: int, fdb_getnext: int,
                 auth_v2_handler: int = DEFAULT_AUTH_V2_HANDLER):
        self.handler = handler
        self.handler_vaddr = handler_vaddr
        self.fdb_getnext = fdb_getnext
        self.auth_v2_handler = auth_v2_handler
        self.base = handler_vaddr & 0x0FFFFFFF
        self.stub = fdb_getnext & 0x0FFFFFFF
        self.auth_stub = auth_v2_handler & 0x0FFFFFFF
        self.stack = 0x10000000
        self.data = 0x11000000
        self.sentinel = 0x20000000
        self.interfaces = (
            [(1, i) for i in range(0, 17)]
            + [(2, i) for i in range(0, 9)]
        )

    def flatten(self, table):
        out = []
        for key in self.interfaces:
            out.extend(table.get(key, []))
        return out

    def sweep_trace(self, table, start, flag):
        skip = start
        collected = 0
        found = False
        trace = []
        for kind, fid in self.interfaces:
            arr = table.get((kind, fid), [])
            cur = 0
            while True:
                trace.append((kind, kind, fid, cur, flag))
                if cur >= len(arr):
                    break
                cur += 1
                found = True
                if skip > 0:
                    skip -= 1
                elif collected == 6:
                    return trace, "more"
                else:
                    collected += 1
        return trace, ("found" if found else "empty")

    def expected_trace(self, tables, start):
        if start == 0xFFFF:
            return []
        t1, st1 = self.sweep_trace(tables.get(1, {}), start, 1)
        if st1 in ("more", "found"):
            return t1
        t0, _ = self.sweep_trace(tables.get(0, {}), start, 0)
        return t1 + t0

    def active_entries(self, tables, start):
        if start == 0xFFFF:
            return []
        _, st1 = self.sweep_trace(tables.get(1, {}), start, 1)
        if st1 in ("more", "found"):
            return self.flatten(tables.get(1, {}))
        return self.flatten(tables.get(0, {}))

    @staticmethod
    def pack_page(entries, start):
        total = len(entries)
        if start >= total or start == 0xFFFF:
            count = 0
            nxt = 0xFFFF
        else:
            page = entries[start:start + 6]
            count = len(page)
            nxt = 0xFFFF if start + count >= total else start + count
        out = struct.pack(">HH", nxt, count)
        for iftype, ifid, vid, mac in entries[start:start + count]:
            out += struct.pack(">BBH", iftype, ifid, vid) + mac
        return out, 4 + 10 * count

    def execute(self, req_len: int, start_value: int, tables: dict,
                token: bytes = AUTH_TOKEN, auth_mode: str = "valid") -> dict:
        from unicorn import (Uc, UC_ARCH_MIPS, UC_MODE_MIPS32,
                             UC_MODE_BIG_ENDIAN, UC_HOOK_CODE)
        from unicorn.mips_const import (
            UC_MIPS_REG_V0, UC_MIPS_REG_A0, UC_MIPS_REG_A1,
            UC_MIPS_REG_A2, UC_MIPS_REG_A3, UC_MIPS_REG_SP,
            UC_MIPS_REG_RA, UC_MIPS_REG_PC, UC_MIPS_REG_S0,
            UC_MIPS_REG_S1, UC_MIPS_REG_S2, UC_MIPS_REG_S3,
            UC_MIPS_REG_S4, UC_MIPS_REG_S5, UC_MIPS_REG_S6,
            UC_MIPS_REG_S7)

        if len(token) != 8:
            raise ValueError("synthetic auth token must be exactly 8 bytes")
        uc = Uc(UC_ARCH_MIPS, UC_MODE_MIPS32 | UC_MODE_BIG_ENDIAN)
        uc.mem_map(self.base & ~0xFFF, 0x2000)
        uc.mem_map(self.stub & ~0xFFF, 0x2000)
        uc.mem_map(self.auth_stub & ~0xFFF, 0x2000)
        uc.mem_map(self.stack, 0x10000)
        uc.mem_map(self.data, 0x1000)
        uc.mem_map(self.sentinel, 0x1000)
        uc.mem_write(self.base, self.handler)
        calls = []
        auth_calls = []
        outlen_addr = self.data + 0x100
        req_addr = self.data + 0x200
        out_addr = self.data + 0x300
        req = struct.pack(">H", start_value) + token

        def hook(uc_, addr, size, ud):
            if addr == self.auth_stub:
                a0 = uc_.reg_read(UC_MIPS_REG_A0)
                a1 = uc_.reg_read(UC_MIPS_REG_A1)
                auth_len = struct.unpack(">H", uc_.mem_read(a0, 2))[0]
                token_bytes = bytes(uc_.mem_read(a1, 8))
                ptr_ok = (a1 == req_addr + 2)
                auth_calls.append((auth_len, token_bytes, ptr_ok, a1))
                if auth_len != 8 or not ptr_ok:
                    ret = 0x0D
                elif auth_mode == "valid":
                    ret = 0
                elif auth_mode == "wrong":
                    ret = 0x0D
                elif auth_mode == "lockout":
                    ret = 0x0E
                else:
                    raise ValueError(f"unknown auth_mode {auth_mode!r}")
                uc_.reg_write(UC_MIPS_REG_V0, ret)
                uc_.reg_write(UC_MIPS_REG_PC, uc_.reg_read(UC_MIPS_REG_RA))
            elif addr == self.stub:
                a0 = uc_.reg_read(UC_MIPS_REG_A0)
                a1 = uc_.reg_read(UC_MIPS_REG_A1)
                a2 = uc_.reg_read(UC_MIPS_REG_A2)
                a3 = uc_.reg_read(UC_MIPS_REG_A3)
                first = struct.unpack(">I", uc_.mem_read(a2, 4))[0]
                fid = struct.unpack(">I", uc_.mem_read(a2 + 4, 4))[0]
                cur = struct.unpack(">I", uc_.mem_read(a0, 4))[0]
                calls.append((a1, first, fid, cur, a3))
                kind = a1 if a1 in (1, 2) else None
                table = tables.get(a3, {}) if a3 in (0, 1) else {}
                arr = table.get((kind, fid), []) if kind is not None else []
                if cur >= len(arr):
                    ret = 1
                else:
                    iftype, ifid, vid, mac = arr[cur]
                    uc_.mem_write(
                        a2, struct.pack(">III", iftype, ifid, vid) + mac)
                    uc_.mem_write(a0, struct.pack(">I", cur + 1))
                    ret = 0
                uc_.reg_write(UC_MIPS_REG_V0, ret)
                uc_.reg_write(UC_MIPS_REG_PC, uc_.reg_read(UC_MIPS_REG_RA))

        uc.hook_add(UC_HOOK_CODE, hook)
        sregs = [UC_MIPS_REG_S0, UC_MIPS_REG_S1, UC_MIPS_REG_S2,
                 UC_MIPS_REG_S3, UC_MIPS_REG_S4, UC_MIPS_REG_S5,
                 UC_MIPS_REG_S6, UC_MIPS_REG_S7]
        init_sregs = [0x11111111 + (r << 8) for r in sregs]
        for r, val in zip(sregs, init_sregs):
            uc.reg_write(r, val)
        init_sp = self.stack + 0x8000
        uc.reg_write(UC_MIPS_REG_SP, init_sp)
        uc.reg_write(UC_MIPS_REG_RA, self.sentinel)
        uc.mem_write(outlen_addr, struct.pack(">H", req_len))
        uc.mem_write(req_addr, req)
        uc.mem_write(out_addr, b"\x00" * 0x40 + b"\xaa" * 0x40)
        uc.reg_write(UC_MIPS_REG_A0, outlen_addr)
        uc.reg_write(UC_MIPS_REG_A1, req_addr)
        uc.reg_write(UC_MIPS_REG_A2, out_addr)
        uc.emu_start(self.base, self.sentinel, count=10000000)

        return {
            "v0": uc.reg_read(UC_MIPS_REG_V0),
            "out_len": struct.unpack(
                ">H", uc.mem_read(outlen_addr, 2))[0],
            "outbuf": bytes(uc.mem_read(out_addr, 0x40)),
            "guard": bytes(uc.mem_read(out_addr + 0x40, 0x40)),
            "calls": calls,
            "auth_calls": auth_calls,
            "pc": uc.reg_read(UC_MIPS_REG_PC),
            "sp": uc.reg_read(UC_MIPS_REG_SP),
            "init_sp": init_sp,
            "sregs": [uc.reg_read(r) for r in sregs],
            "init_sregs": init_sregs,
            "ra": uc.reg_read(UC_MIPS_REG_RA),
            "sentinel": self.sentinel,
            "req": bytes(uc.mem_read(req_addr, len(req))),
            "expected_req": req,
        }


def emulate_handler(v: Verifier, handler: bytes, handler_vaddr: int = 0xC0164A00,
                    fdb_getnext: int = 0xC0038C44,
                    auth_v2_handler: int = DEFAULT_AUTH_V2_HANDLER) -> None:
    emu = HandlerEmulator(handler, handler_vaddr, fdb_getnext, auth_v2_handler)

    def run_case(req_len, start_value, tables, token=AUTH_TOKEN,
                 auth_mode="valid"):
        r = emu.execute(req_len, start_value, tables, token=token,
                        auth_mode=auth_mode)
        v.ok(r["pc"] == r["sentinel"],
             f"emulation returns to $ra for len={req_len} "
             f"start={start_value} auth={auth_mode}")
        v.ok(r["sp"] == r["init_sp"], "emulation restores stack pointer")
        v.ok(r["sregs"] == r["init_sregs"], "emulation preserves $s0-$s7")
        v.ok(r["ra"] == r["sentinel"], "emulation preserves $ra")
        v.ok(r["req"] == r["expected_req"], "request value memory unchanged")
        v.ok(r["guard"] == b"\xaa" * 0x40,
             "no writes beyond 0x40-byte output buffer")
        return r

    def check_case(label, tables, start, req_len=10, token=AUTH_TOKEN):
        flat = emu.active_entries(tables, start)
        exp, explen = emu.pack_page(flat, start)
        r = run_case(req_len, start, tables, token=token)
        v0, outlen, outbuf, calls = (
            r["v0"], r["out_len"], r["outbuf"], r["calls"])
        v.ok(v0 == 0, f"{label}: success return 0")
        v.ok(outlen == explen,
             f"{label}: out_len {outlen} == expected {explen}")
        v.ok(outbuf[:outlen] == exp,
             f"{label}: page bytes match expected order")
        v.ok(outbuf[outlen:] == b"\x00" * (64 - outlen),
             f"{label}: bytes after out_len remain zero")
        v.ok(len(r["auth_calls"]) == 1,
             f"{label}: auth handler called exactly once")
        alen, atok, aptr_ok, _ = r["auth_calls"][0]
        v.ok(alen == 8 and aptr_ok and atok == token,
             f"{label}: auth ABI passes a0=&len(8), a1=request+2 token")
        trace = emu.expected_trace(tables, start)
        v.ok(calls == trace,
             f"{label}: getnext call trace matches ports 0..16/trunks 0..8 "
             "+ flag trace")
        v.ok(all(c[0] in (1, 2) and c[1] == c[0] and c[4] in (0, 1)
                 for c in calls),
             f"{label}: every call seeds iftype=mask(1/2), flag=1/0")
        recs = [outbuf[4 + 10 * i:14 + 10 * i]
                for i in range((outlen - 4) // 10)]
        v.ok(len(recs) == len(set(recs)),
             f"{label}: no duplicate records in page")
        return outlen, outbuf, calls

    # Invalid request lengths: return error code 2 (NSDP result 0x0200) and
    # leave out_len/out buffer untouched; neither auth nor getnext is called.
    for bad in (0, 1, 2, 3, 4, 8, 9, 11):
        r = run_case(bad, 0, {})
        v.ok(r["v0"] == 2 and r["out_len"] == bad and
             r["outbuf"] == b"\x00" * 0x40 and r["calls"] == [] and
             r["auth_calls"] == [],
             f"invalid request length {bad}: return 2, no writes, no auth or "
             "enumeration")

    # Auth failures: wrong token -> 0x0d, lockout -> 0x0e.  Must not touch
    # output/out_len or call fdb_mac_getnext, including for start=0xffff.
    auth_tables = {
        1: {(1, 0): [(1, 0, 1, bytes.fromhex("020000000001"))]},
        0: {},
    }
    for mode, code, token, label in (
        ("wrong", 0x0D, AUTH_WRONG_TOKEN, "wrong token"),
        ("lockout", 0x0E, AUTH_TOKEN, "lockout"),
    ):
        for start in (0, 0xFFFF):
            r = run_case(10, start, auth_tables, token=token,
                         auth_mode=mode)
            v.ok(r["v0"] == code,
                 f"auth {label} start={start:#x}: returns {code:#x}")
            v.ok(r["out_len"] == 10 and r["outbuf"] == b"\x00" * 0x40,
                 f"auth {label} start={start:#x}: output/out_len unchanged")
            v.ok(r["calls"] == [],
                 f"auth {label} start={start:#x}: no fdb_mac_getnext calls")
            v.ok(len(r["auth_calls"]) == 1,
                 f"auth {label} start={start:#x}: auth handler called once")
            alen, atok, aptr_ok, _ = r["auth_calls"][0]
            v.ok(alen == 8 and aptr_ok and atok == token,
                 f"auth {label} start={start:#x}: auth ABI len=8 and token "
                 "bytes at request+2")

    # Valid alternate token must be forwarded byte-exactly.
    check_case("valid alternate token", auth_tables, 0,
               token=bytes.fromhex("fedcba9876543210"))

    # Both flag=1 and flag=0 sweeps empty: 26 probes + 26 fallback probes,
    # after one successful auth call.
    _, _, calls = check_case("empty tables", {1: {}, 0: {}}, 0)
    v.ok(sum(1 for c in calls if c[4] == 1) == 26 and
         sum(1 for c in calls if c[4] == 0) == 26,
         "empty tables: flag=1 sweep then flag=0 fallback, 26 probes each")

    mac_a = bytes.fromhex("aabbccddeeff")
    mac_b = bytes.fromhex("001122334455")
    flag1_spread = {
        (1, 0): [(1, 0, 1, mac_a), (1, 0, 2, mac_b)],
        (1, 1): [(1, 1, 100, bytes(range(6)))],
        (1, 5): [(1, 5, 200, bytes.fromhex("deadbeef0102"))],
        (1, 16): [(1, 16, 300, mac_a), (1, 16, 4095, mac_b)],
        (2, 0): [(2, 0, 500, bytes.fromhex("deadbeef0102"))],
        (2, 8): [(2, 8, 600, bytes.fromhex("020000000001")),
                 (2, 8, 700, bytes.fromhex("123456789abc"))],
    }
    flag0_noise = {
        (1, 2): [(1, 2, 999, b"\x99" * 6)],
        (2, 3): [(2, 3, 998, b"\x88" * 6)],
    }
    for start in (0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 100, 0xFFFE, 0xFFFF):
        _, _, calls = check_case(
            f"flag1-spread start={start}",
            {1: flag1_spread, 0: flag0_noise}, start)
        if start != 0xFFFF:
            v.ok(all(c[4] == 1 for c in calls),
                 f"flag1-spread start={start}: flag=0 fallback never used")
    flat_spread = emu.flatten(flag1_spread)
    mac_a_entries = [x for x in flat_spread if x[3] == mac_a]
    v.ok(len(mac_a_entries) == 2 and
         {x[1] for x in mac_a_entries} == {0, 16},
         "same MAC on port ids 0 and 16 yields two distinct raw entries")
    v.ok(any(x[0] == 1 and x[1] == 0 for x in flat_spread) and
         any(x[0] == 1 and x[1] == 1 for x in flat_spread),
         "port id 0 and id 1 coexist without handler-side duplication")

    # Flag=1 sweep empty -> flag=0 fallback runs and pages deterministically.
    for start in (0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 100, 0xFFFE, 0xFFFF):
        _, _, calls = check_case(
            f"fallback-flag0 start={start}",
            {1: {}, 0: flag1_spread}, start)
        if start != 0xFFFF:
            v.ok(all(c[4] == 0 for c in calls[26:]),
                 f"fallback-flag0 start={start}: after 26 flag=1 probes "
                 "all calls flag=0")
            v.ok(all(c[4] == 1 for c in calls[:26]),
                 f"fallback-flag0 start={start}: first 26 probes use flag=1")

    # Boundary across port id 0 -> port id 1 within one page.
    boundary_table = {
        (1, 0): [(1, 0, i + 1, struct.pack(">I", i) + b"\x01\x02")
                 for i in range(5)],
        (1, 1): [(1, 1, i + 101, struct.pack(">I", i + 10) + b"\x03\x04")
                 for i in range(2)],
    }
    for start in (0, 5, 6, 7, 8):
        check_case(f"boundary start={start}", {1: boundary_table, 0: {}}, start)

    # Every interface (ports 0..16, trunks 0..8) has one entry.
    table_all = {}
    for i in range(0, 17):
        table_all[(1, i)] = [
            (1, i, 1000 + i, bytes([i]) + b"\xaa\xbb\xcc\xdd\xee")]
    for i in range(0, 9):
        table_all[(2, i)] = [
            (2, i, 2000 + i,
             bytes([i + 0x40]) + b"\x01\x02\x03\x04\x05")]
    flat_all = emu.flatten(table_all)
    got_all = []
    start = 0
    while True:
        outlen, outbuf, calls = check_case(
            f"all-interfaces start={start}", {1: table_all, 0: {}}, start)
        nxt, count = struct.unpack(">HH", outbuf[:4])
        got_all.extend(
            [outbuf[4 + 10 * i:14 + 10 * i] for i in range(count)])
        v.ok(all(c[4] == 1 for c in calls),
             f"all-interfaces start={start}: flag=0 fallback never used")
        if nxt == 0xFFFF:
            break
        start = nxt
    exp_all = [struct.pack(">BBH", t, fid, vid) + mac
               for t, fid, vid, mac in flat_all]
    v.ok(got_all == exp_all and len(got_all) == 26,
         "all 26 interfaces enumerated exactly once in port0..16/trunk0..8 order")
    v.ok(len(got_all) == len(set(got_all)),
         "all 26 interface entries are unique across full enumeration")

    # Live-count-like 53 entries on one filter: deterministic flag=1 commit
    # even when start is beyond the table.
    bulk53 = {(1, 0): [(1, 0, i + 1, struct.pack(">I", i) + b"\x01\x02")
                       for i in range(53)]}
    fallback_noise = {(1, 1): [(1, 1, 77, b"\x77" * 6)]}
    for start in (0, 6, 48, 52, 53, 100):
        _, _, calls = check_case(
            f"bulk53 start={start}", {1: bulk53, 0: fallback_noise}, start)
        v.ok(all(c[4] == 1 for c in calls),
             f"bulk53 start={start}: commits to flag=1, no flag=0 fallback")
    _, _, calls = check_case(
        "start=0xffff shortcut",
        {1: flag1_spread, 0: fallback_noise}, 0xFFFF)
    v.ok(calls == [],
         "start=0xffff with valid auth: terminal shortcut, zero getnext calls")

    # Exact multiples around page boundaries within one interface.
    for n in (1, 5, 6, 12, 13):
        table_n = {(1, 0): [(1, 0, i + 1,
                             struct.pack(">I", i) + b"\x01\x02")
                            for i in range(n)]}
        start = 0
        while True:
            outlen, outbuf, calls = check_case(
                f"n={n} start={start}", {1: table_n, 0: {}}, start)
            v.ok(all(c[4] == 1 for c in calls),
                 f"n={n} start={start}: no flag=0 fallback")
            nxt, count = struct.unpack(">HH", outbuf[:4])
            if nxt == 0xFFFF:
                break
            start = nxt
    v.emit("    Unicorn protocol emulation: all auth/id/fallback cases passed")


class PortNameEmulator:
    """Emulate the TLV 0xB000 get handler under Unicorn with synthetic stubs."""

    def __init__(self, handler: bytes, handler_vaddr: int,
                 port_count_vaddr: int, config_read_vaddr: int):
        self.handler = handler
        self.handler_vaddr = handler_vaddr
        self.port_count_vaddr = port_count_vaddr
        self.config_read_vaddr = config_read_vaddr
        self.base = handler_vaddr & 0x0FFFFFFF
        self.port_count_stub = port_count_vaddr & 0x0FFFFFFF
        self.config_read_stub = config_read_vaddr & 0x0FFFFFFF
        self.stack = 0x10000000
        self.data = 0x11000000
        self.sentinel = 0x20000000

    @staticmethod
    def pack_config(records: dict[int, bytes]) -> bytes:
        """Build a 1536-byte config-1039 blob: 24 records of 64 bytes."""
        out = bytearray(1536)
        for port, name in records.items():
            if not 1 <= port <= 24:
                raise ValueError("synthetic port out of range")
            rec = (bytes(name) + b"\x00" * 64)[:64]
            out[(port - 1) * 64:port * 64] = rec
        return bytes(out)

    def execute(self, req_value: bytes, *, out_len_init: int | None = None,
                port_count: int = 16, config: bytes | None = None,
                config_present: bool = True) -> dict:
        from unicorn import (Uc, UC_ARCH_MIPS, UC_MODE_MIPS32,
                             UC_MODE_BIG_ENDIAN, UC_HOOK_CODE)
        from unicorn.mips_const import (
            UC_MIPS_REG_V0, UC_MIPS_REG_A0, UC_MIPS_REG_A1,
            UC_MIPS_REG_A2, UC_MIPS_REG_SP, UC_MIPS_REG_RA,
            UC_MIPS_REG_PC, UC_MIPS_REG_S0, UC_MIPS_REG_S1,
            UC_MIPS_REG_S2, UC_MIPS_REG_S3, UC_MIPS_REG_S4,
            UC_MIPS_REG_S5, UC_MIPS_REG_S6, UC_MIPS_REG_S7)

        uc = Uc(UC_ARCH_MIPS, UC_MODE_MIPS32 | UC_MODE_BIG_ENDIAN)
        pages = {
            self.base & ~0xFFF,
            self.port_count_stub & ~0xFFF,
            self.config_read_stub & ~0xFFF,
        }
        for page in pages:
            uc.mem_map(page, 0x2000)
        uc.mem_map(self.stack, 0x10000)
        uc.mem_map(self.data, 0x2000)
        uc.mem_map(self.sentinel, 0x1000)
        uc.mem_write(self.base, self.handler)

        outlen_addr = self.data + 0x100
        req_addr = self.data + 0x200
        out_addr = self.data + 0x400
        config_calls = []
        port_count_calls = []
        config_data = bytes(config) if config is not None else b""
        if out_len_init is None:
            out_len_init = len(req_value)

        def hook(uc_, addr, size, ud):
            if addr == self.port_count_stub:
                port_count_calls.append(True)
                uc_.reg_write(UC_MIPS_REG_V0, port_count)
                uc_.reg_write(UC_MIPS_REG_PC, uc_.reg_read(UC_MIPS_REG_RA))
            elif addr == self.config_read_stub:
                a0 = uc_.reg_read(UC_MIPS_REG_A0)
                a1 = uc_.reg_read(UC_MIPS_REG_A1)
                a2 = uc_.reg_read(UC_MIPS_REG_A2)
                config_calls.append((a0, a2, a1))
                if (a0 != 1039 or not config_present or a2 == 0
                        or not config_data):
                    ret = 4
                else:
                    n = min(a2, len(config_data))
                    uc_.mem_write(a1, config_data[:n])
                    ret = 0
                uc_.reg_write(UC_MIPS_REG_V0, ret)
                uc_.reg_write(UC_MIPS_REG_PC, uc_.reg_read(UC_MIPS_REG_RA))

        uc.hook_add(UC_HOOK_CODE, hook)
        sregs = [UC_MIPS_REG_S0, UC_MIPS_REG_S1, UC_MIPS_REG_S2,
                 UC_MIPS_REG_S3, UC_MIPS_REG_S4, UC_MIPS_REG_S5,
                 UC_MIPS_REG_S6, UC_MIPS_REG_S7]
        init_sregs = [0x11111111 + (r << 8) for r in sregs]
        for r, val in zip(sregs, init_sregs):
            uc.reg_write(r, val)
        init_sp = self.stack + 0x8000
        uc.reg_write(UC_MIPS_REG_SP, init_sp)
        uc.reg_write(UC_MIPS_REG_RA, self.sentinel)
        uc.mem_write(outlen_addr, struct.pack(">H", out_len_init))
        uc.mem_write(req_addr, req_value)
        uc.mem_write(out_addr, b"\x00" * 0x40 + b"\xaa" * 0x40)
        uc.reg_write(UC_MIPS_REG_A0, outlen_addr)
        uc.reg_write(UC_MIPS_REG_A1, req_addr)
        uc.reg_write(UC_MIPS_REG_A2, out_addr)
        uc.emu_start(self.base, self.sentinel, count=1000000)

        return {
            "v0": uc.reg_read(UC_MIPS_REG_V0),
            "out_len": struct.unpack(
                ">H", uc.mem_read(outlen_addr, 2))[0],
            "outbuf": bytes(uc.mem_read(out_addr, 0x40)),
            "guard": bytes(uc.mem_read(out_addr + 0x40, 0x40)),
            "config_calls": config_calls,
            "port_count_calls": port_count_calls,
            "pc": uc.reg_read(UC_MIPS_REG_PC),
            "sp": uc.reg_read(UC_MIPS_REG_SP),
            "init_sp": init_sp,
            "sregs": [uc.reg_read(r) for r in sregs],
            "init_sregs": init_sregs,
            "ra": uc.reg_read(UC_MIPS_REG_RA),
            "sentinel": self.sentinel,
            "req": bytes(uc.mem_read(req_addr, len(req_value))),
            "expected_req": req_value,
        }


def emulate_port_name_handler(v: Verifier, handler: bytes,
                               e: dict | None = None) -> None:
    if e is None:
        e = normalize_expected({})
    port_count_vaddr = e.get("port_count_vaddr", 0xC0031A64)
    config_read_vaddr = e.get("config_read_vaddr", 0xC004C8DC)
    handler_vaddr = e.get("port_name_handler_vaddr", 0xC0164D00)
    emu = PortNameEmulator(
        handler, handler_vaddr, port_count_vaddr, config_read_vaddr)

    names = {
        1: b"uplink",
        2: b"rpi-sdr-kraken",
        3: b"",
        4: b"A" * 63,
        5: b"port5",
        6: b"B" * 64,  # no NUL: handler must clamp to 63 bytes
        16: b"last",
    }
    config = emu.pack_config(names)

    def run_case(port, expected_name, *, config_bytes=config,
                  config_present=True, port_count=16):
        req = bytes([port & 0xFF])
        r = emu.execute(
            req, port_count=port_count, config=config_bytes,
            config_present=config_present)
        v.ok(r["pc"] == r["sentinel"],
             f"port {port}: emulation returns to $ra")
        v.ok(r["sp"] == r["init_sp"],
             f"port {port}: emulation restores stack pointer")
        v.ok(r["sregs"] == r["init_sregs"],
             f"port {port}: emulation preserves $s0-$s7")
        v.ok(r["ra"] == r["sentinel"],
             f"port {port}: emulation preserves $ra")
        v.ok(r["req"] == r["expected_req"],
             f"port {port}: request value memory unchanged")
        v.ok(r["guard"] == b"\xaa" * 0x40,
             f"port {port}: no writes beyond 0x40-byte output buffer")
        v.ok(r["v0"] == 0, f"port {port}: success return 0")
        expected = bytes([port]) + expected_name[:63]
        v.ok(r["out_len"] == len(expected),
             f"port {port}: out_len {r['out_len']} == {len(expected)}")
        v.ok(r["outbuf"][:r["out_len"]] == expected,
             f"port {port}: output is [port][name] without NUL")
        v.ok(r["outbuf"][r["out_len"]:] ==
             b"\x00" * (64 - r["out_len"]),
             f"port {port}: bytes after out_len remain zero")
        v.ok(len(r["config_calls"]) == 1 and
             r["config_calls"][0][0] == 1039 and
             r["config_calls"][0][1] == port * 64,
             f"port {port}: config read id=1039 length={port * 64}")
        v.ok(len(r["port_count_calls"]) == 1,
             f"port {port}: port_count called once")
        return r

    for port in range(1, 17):
        run_case(port, names.get(port, b""))

    r = run_case(4, b"A" * 63)
    v.ok(r["out_len"] == 64, "max-length name fills all 64 output bytes")
    r = run_case(6, b"B" * 63)
    v.ok(r["out_len"] == 64,
         "unterminated 64-byte record is clamped to 63 name bytes")
    r = run_case(3, b"")
    v.ok(r["out_len"] == 1 and r["outbuf"][:1] == b"\x03",
         "empty description returns a 1-byte [port] TLV")

    # Config read failure fails the TLV with handler code 2; out_len/output
    # must remain untouched (no empty-[port] fallback).
    req = bytes([16])
    r = emu.execute(req, port_count=16, config=config,
                    config_present=False)
    v.ok(r["pc"] == r["sentinel"] and r["sp"] == r["init_sp"] and
         r["sregs"] == r["init_sregs"] and r["ra"] == r["sentinel"],
         "config read failure: register/stack preservation")
    v.ok(r["v0"] == 2, "config read failure returns handler error 2")
    v.ok(r["out_len"] == 1 and r["outbuf"] == b"\x00" * 64 and
         r["guard"] == b"\xaa" * 0x40,
         "config read failure: out_len/output untouched")
    v.ok(len(r["config_calls"]) == 1 and r["config_calls"][0][0] == 1039 and
         r["config_calls"][0][1] == 16 * 64,
         "config read failure: config read was attempted for port 16")
    v.ok(len(r["port_count_calls"]) == 1,
         "config read failure: port_count called once")

    # Short config: request for port 16 reads past stored bytes; the handler's
    # pre-zeroed record still produces an empty name.
    run_case(16, b"", config_bytes=b"\x00" * 100)

    for bad_len in (0, 2, 10):
        req = bytes([1]) + b"\x00" * max(0, bad_len - 1)
        r = emu.execute(req, out_len_init=bad_len, config=config)
        v.ok(r["v0"] == 4,
             f"invalid request length {bad_len}: return 4")
        v.ok(r["out_len"] == bad_len,
             f"invalid request length {bad_len}: out_len unchanged")
        v.ok(r["outbuf"] == b"\x00" * 64,
             f"invalid request length {bad_len}: output untouched")
        v.ok(r["config_calls"] == [] and r["port_count_calls"] == [],
             f"invalid request length {bad_len}: no firmware calls")

    for bad_port, count in ((0, 16), (17, 16), (9, 8)):
        r = emu.execute(bytes([bad_port]), port_count=count, config=config)
        v.ok(r["v0"] == 5,
             f"invalid port {bad_port} (port_count={count}): return 5")
        v.ok(r["out_len"] == 1,
             f"invalid port {bad_port}: out_len unchanged")
        v.ok(r["outbuf"] == b"\x00" * 64,
             f"invalid port {bad_port}: output untouched")
        v.ok(r["config_calls"] == [],
             f"invalid port {bad_port}: no config read")

    v.emit("    Unicorn port-name emulation: all cases passed")


class PortNameSetEmulator:
    """Emulate the TLV 0xB000 set handler under Unicorn with synthetic stubs."""

    def __init__(self, handler: bytes, handler_vaddr: int,
                 port_count_vaddr: int, config_read_vaddr: int,
                 config_write_vaddr: int):
        self.handler = handler
        self.handler_vaddr = handler_vaddr
        self.port_count_vaddr = port_count_vaddr
        self.config_read_vaddr = config_read_vaddr
        self.config_write_vaddr = config_write_vaddr
        self.base = handler_vaddr & 0x0FFFFFFF
        self.port_count_stub = port_count_vaddr & 0x0FFFFFFF
        self.config_read_stub = config_read_vaddr & 0x0FFFFFFF
        self.config_write_stub = config_write_vaddr & 0x0FFFFFFF
        self.stack = 0x10000000
        self.data = 0x11000000
        self.sentinel = 0x20000000

    @staticmethod
    def pack_config(records: dict[int, bytes]) -> bytes:
        """Build a 1536-byte config-1039 blob: 24 records of 64 bytes."""
        out = bytearray(1536)
        for port, name in records.items():
            if not 1 <= port <= 24:
                raise ValueError("synthetic port out of range")
            rec = (bytes(name) + b"\x00" * 64)[:64]
            out[(port - 1) * 64:port * 64] = rec
        return bytes(out)

    def execute(self, req_value: bytes, *, out_len_init: int | None = None,
                port_count: int = 16, config: bytes | None = None,
                config_present: bool = True,
                config_write_ok: bool = True) -> dict:
        from unicorn import (Uc, UC_ARCH_MIPS, UC_MODE_MIPS32,
                             UC_MODE_BIG_ENDIAN, UC_HOOK_CODE)
        from unicorn.mips_const import (
            UC_MIPS_REG_V0, UC_MIPS_REG_A0, UC_MIPS_REG_A1,
            UC_MIPS_REG_A2, UC_MIPS_REG_SP, UC_MIPS_REG_RA,
            UC_MIPS_REG_PC, UC_MIPS_REG_S0, UC_MIPS_REG_S1,
            UC_MIPS_REG_S2, UC_MIPS_REG_S3, UC_MIPS_REG_S4,
            UC_MIPS_REG_S5, UC_MIPS_REG_S6, UC_MIPS_REG_S7)

        uc = Uc(UC_ARCH_MIPS, UC_MODE_MIPS32 | UC_MODE_BIG_ENDIAN)
        pages = {
            self.base & ~0xFFF,
            self.port_count_stub & ~0xFFF,
            self.config_read_stub & ~0xFFF,
            self.config_write_stub & ~0xFFF,
        }
        for page in pages:
            uc.mem_map(page, 0x2000)
        uc.mem_map(self.stack, 0x10000)
        uc.mem_map(self.data, 0x2000)
        uc.mem_map(self.sentinel, 0x1000)
        uc.mem_write(self.base, self.handler)

        len_addr = self.data + 0x100
        req_addr = self.data + 0x200
        scratch_addr = self.data + 0x400
        config_read_calls = []
        config_write_calls = []
        write_payloads = []
        port_count_calls = []
        config_data = bytes(config) if config is not None else b""
        config_current = bytearray(config_data)
        if out_len_init is None:
            out_len_init = len(req_value)

        def hook(uc_, addr, size, ud):
            if addr == self.port_count_stub:
                port_count_calls.append(True)
                uc_.reg_write(UC_MIPS_REG_V0, port_count)
                uc_.reg_write(UC_MIPS_REG_PC, uc_.reg_read(UC_MIPS_REG_RA))
            elif addr == self.config_read_stub:
                a0 = uc_.reg_read(UC_MIPS_REG_A0)
                a1 = uc_.reg_read(UC_MIPS_REG_A1)
                a2 = uc_.reg_read(UC_MIPS_REG_A2)
                config_read_calls.append((a0, a2, a1))
                if (a0 != 1039 or not config_present or a2 == 0
                        or not config_data):
                    ret = 4
                else:
                    n = min(a2, len(config_data))
                    uc_.mem_write(a1, config_data[:n])
                    ret = 0
                uc_.reg_write(UC_MIPS_REG_V0, ret)
                uc_.reg_write(UC_MIPS_REG_PC, uc_.reg_read(UC_MIPS_REG_RA))
            elif addr == self.config_write_stub:
                a0 = uc_.reg_read(UC_MIPS_REG_A0)
                a1 = uc_.reg_read(UC_MIPS_REG_A1)
                a2 = uc_.reg_read(UC_MIPS_REG_A2)
                payload = (bytes(uc_.mem_read(a1, a2))
                           if a1 and a2 and a2 <= 0x10000 else b"")
                config_write_calls.append((a0, a2, a1))
                write_payloads.append(payload)
                if a0 != 1039 or not config_write_ok or a2 == 0 or a1 == 0:
                    ret = 4
                else:
                    if len(payload) == 1536:
                        config_current[:] = payload
                    ret = 0
                uc_.reg_write(UC_MIPS_REG_V0, ret)
                uc_.reg_write(UC_MIPS_REG_PC, uc_.reg_read(UC_MIPS_REG_RA))

        uc.hook_add(UC_HOOK_CODE, hook)
        sregs = [UC_MIPS_REG_S0, UC_MIPS_REG_S1, UC_MIPS_REG_S2,
                 UC_MIPS_REG_S3, UC_MIPS_REG_S4, UC_MIPS_REG_S5,
                 UC_MIPS_REG_S6, UC_MIPS_REG_S7]
        init_sregs = [0x11111111 + (r << 8) for r in sregs]
        for r, val in zip(sregs, init_sregs):
            uc.reg_write(r, val)
        init_sp = self.stack + 0x8000
        uc.reg_write(UC_MIPS_REG_SP, init_sp)
        uc.reg_write(UC_MIPS_REG_RA, self.sentinel)
        uc.mem_write(len_addr, struct.pack(">H", out_len_init))
        uc.mem_write(req_addr, req_value)
        uc.mem_write(scratch_addr, b"\x00" * 0x40 + b"\xaa" * 0x40)
        uc.reg_write(UC_MIPS_REG_A0, len_addr)
        uc.reg_write(UC_MIPS_REG_A1, req_addr)
        uc.reg_write(UC_MIPS_REG_A2, scratch_addr)
        uc.emu_start(self.base, self.sentinel, count=2000000)

        return {
            "v0": uc.reg_read(UC_MIPS_REG_V0),
            "out_len": struct.unpack(
                ">H", uc.mem_read(len_addr, 2))[0],
            "outbuf": bytes(uc.mem_read(scratch_addr, 0x40)),
            "guard": bytes(uc.mem_read(scratch_addr + 0x40, 0x40)),
            "config_read_calls": config_read_calls,
            "config_write_calls": config_write_calls,
            "write_payloads": write_payloads,
            "config_after": bytes(config_current),
            "port_count_calls": port_count_calls,
            "pc": uc.reg_read(UC_MIPS_REG_PC),
            "sp": uc.reg_read(UC_MIPS_REG_SP),
            "init_sp": init_sp,
            "sregs": [uc.reg_read(r) for r in sregs],
            "init_sregs": init_sregs,
            "ra": uc.reg_read(UC_MIPS_REG_RA),
            "sentinel": self.sentinel,
            "req": bytes(uc.mem_read(req_addr, len(req_value))),
            "expected_req": req_value,
        }


def emulate_port_name_set_handler(v: Verifier, handler: bytes,
                                  e: dict | None = None) -> None:
    if e is None:
        e = normalize_expected({})
    port_count_vaddr = e.get("port_count_vaddr", 0xC0031A64)
    config_read_vaddr = e.get("config_read_vaddr", 0xC004C8DC)
    config_write_vaddr = e.get("config_write_vaddr", 0xC004CA0C)
    handler_vaddr = e.get("port_name_set_handler_vaddr", 0xC0164E30)
    emu = PortNameSetEmulator(
        handler, handler_vaddr, port_count_vaddr, config_read_vaddr,
        config_write_vaddr)

    base_names = {
        1: b"uplink",
        2: b"rpi-sdr",
        3: b"keep-me",
        5: b"port5",
        16: b"last",
        17: b"inactive17",
        24: b"inactive24",
    }
    base_config = emu.pack_config(base_names)

    def run_case(req, *, config_bytes=base_config, port_count=16,
                 out_len_init=None, config_present=True,
                 config_write_ok=True):
        r = emu.execute(
            req, out_len_init=out_len_init, port_count=port_count,
            config=config_bytes, config_present=config_present,
            config_write_ok=config_write_ok)
        expected_len = len(req) if out_len_init is None else out_len_init
        v.ok(r["pc"] == r["sentinel"],
             f"port-name set {req.hex()}: emulation returns to $ra")
        v.ok(r["sp"] == r["init_sp"],
             f"port-name set {req.hex()}: emulation restores stack pointer")
        v.ok(r["sregs"] == r["init_sregs"],
             f"port-name set {req.hex()}: emulation preserves $s0-$s7")
        v.ok(r["ra"] == r["sentinel"],
             f"port-name set {req.hex()}: emulation preserves $ra")
        v.ok(r["req"] == req,
             f"port-name set {req.hex()}: request value memory unchanged")
        v.ok(r["out_len"] == expected_len,
             f"port-name set {req.hex()}: request_len/out_len memory "
             "unchanged")
        v.ok(r["outbuf"] == b"\x00" * 0x40 and
             r["guard"] == b"\xaa" * 0x40,
             f"port-name set {req.hex()}: scratch/output buffer untouched")
        return r

    # Valid set updates only the target record and writes all 1536 bytes.
    req = bytes([2]) + b"new-name"
    expected_names = dict(base_names)
    expected_names[2] = b"new-name"
    expected_config = emu.pack_config(expected_names)
    r = run_case(req)
    v.ok(r["v0"] == 0, "valid set returns 0")
    v.ok(r["config_after"] == expected_config,
         "valid set writes expected 1536-byte config blob")
    v.ok(r["config_after"][64:128] ==
         b"new-name" + b"\x00" * (64 - 8),
         "valid set updates only target port 2 record")
    for port in (1, 3, 5, 16, 17, 24):
        v.ok(r["config_after"][(port - 1) * 64:port * 64] ==
             base_config[(port - 1) * 64:port * 64],
             f"valid set preserves neighbor/inactive port {port} record")
    v.ok(len(r["config_read_calls"]) == 1 and
         r["config_read_calls"][0][0] == 1039 and
         r["config_read_calls"][0][1] == 1536,
         "valid set reads config 1039 length 1536 once")
    v.ok(len(r["config_write_calls"]) == 1 and
         r["config_write_calls"][0][0] == 1039 and
         r["config_write_calls"][0][1] == 1536,
         "valid set writes config 1039 length 1536 once")
    v.ok(r["write_payloads"] == [expected_config],
         "valid set write payload is the full 1536-byte config blob")
    v.ok(len(r["port_count_calls"]) == 1,
         "valid set calls port_count once")

    # Clear (len 1) zeroes the record.
    clear_config = emu.pack_config({**base_names, 1: b""})
    r = run_case(bytes([1]))
    v.ok(r["v0"] == 0, "clear request returns 0")
    v.ok(r["config_after"] == clear_config and
         r["config_after"][:64] == b"\x00" * 64,
         "clear request zeros the target 64-byte record")
    v.ok(len(r["config_write_calls"]) == 1 and
         r["config_write_calls"][0][1] == 1536,
         "clear request writes 1536 bytes")

    # Maximum 63-byte name (request length 64) accepted.
    max_name = (b" ~" * 32)[:63]
    max_config = emu.pack_config({**base_names, 4: max_name})
    req = bytes([4]) + max_name
    v.ok(len(req) == 64, "max name request value length is 64")
    r = run_case(req)
    v.ok(r["v0"] == 0, "max 63-byte name accepted")
    v.ok(r["config_after"] == max_config,
         "max 63-byte name stored with trailing NUL")
    v.ok(len(r["config_write_calls"]) == 1,
         "max name triggers one config write")

    # Unchanged record: no config write, return 0.
    req = bytes([2]) + b"rpi-sdr"
    r = run_case(req)
    v.ok(r["v0"] == 0, "unchanged record returns 0")
    v.ok(len(r["config_read_calls"]) == 1 and
         len(r["port_count_calls"]) == 1,
         "unchanged record still reads config 1039 once")
    v.ok(r["config_write_calls"] == [] and r["write_payloads"] == [],
         "unchanged record skips config write")
    v.ok(r["config_after"] == base_config,
         "unchanged record leaves config blob untouched")

    # Invalid request lengths 0 and 65 -> error 4, no config calls.
    for bad_len, req in ((0, b""), (65, bytes([1]) + b"A" * 64)):
        r = run_case(req, out_len_init=bad_len)
        v.ok(r["v0"] == 4,
             f"invalid set request length {bad_len}: return 4")
        v.ok(r["config_read_calls"] == [] and
             r["config_write_calls"] == [] and
             r["port_count_calls"] == [],
             f"invalid set request length {bad_len}: no firmware calls")

    # Invalid ports 0, 17, and > port_count -> error 5, no config calls.
    for port, count in ((0, 16), (17, 16), (9, 8)):
        req = bytes([port]) + b"x"
        r = run_case(req, port_count=count)
        v.ok(r["v0"] == 5,
             f"invalid set port {port} (port_count={count}): return 5")
        v.ok(r["config_read_calls"] == [] and
             r["config_write_calls"] == [],
             f"invalid set port {port}: no config calls")

    # Invalid name bytes 0x1f, 0x7f, 0xff -> error 5, no config calls.
    for bad in (0x1F, 0x7F, 0xFF):
        req = bytes([1]) + b"A" + bytes([bad]) + b"B"
        r = run_case(req)
        v.ok(r["v0"] == 5,
             f"invalid name byte 0x{bad:02x}: return 5")
        v.ok(r["config_read_calls"] == [] and
             r["config_write_calls"] == [],
             f"invalid name byte 0x{bad:02x}: no config calls")

    # Space (0x20) and '~' (0x7e) are accepted printable ASCII.
    for idx, name in enumerate((b" ", b"~", b" ~")):
        port = 6 + idx
        expected = emu.pack_config({**base_names, port: name})
        req = bytes([port]) + name
        r = run_case(req)
        v.ok(r["v0"] == 0 and r["config_after"] == expected,
             f"printable name {name!r} accepted and stored")

    # Config read failure -> error 2, no config write.
    req = bytes([1]) + b"a"
    r = run_case(req, config_present=False)
    v.ok(r["v0"] == 2, "set config read failure returns 2")
    v.ok(len(r["config_read_calls"]) == 1 and
         len(r["port_count_calls"]) == 1,
         "set config read failure attempted one config read")
    v.ok(r["config_write_calls"] == [],
         "set config read failure performs no config write")
    v.ok(r["config_after"] == base_config,
         "set config read failure leaves config unchanged")

    # Config write failure -> error 2, write was called.
    expected_names = dict(base_names)
    expected_names[1] = b"a"
    expected_config = emu.pack_config(expected_names)
    r = run_case(req, config_write_ok=False)
    v.ok(r["v0"] == 2, "set config write failure returns 2")
    v.ok(len(r["config_read_calls"]) == 1 and
         len(r["config_write_calls"]) == 1 and
         r["config_write_calls"][0][0] == 1039 and
         r["config_write_calls"][0][1] == 1536,
         "set config write failure attempted one config write length 1536")
    v.ok(r["write_payloads"] == [expected_config],
         "set config write failure passed the full updated config blob")
    v.ok(r["config_after"] == base_config,
         "set config write failure leaves emulated stored config unchanged")

    v.emit("    Unicorn port-name set emulation: all cases passed")


def verify_all(stock_outer: bytes, stock_inner: bytes, patched_inner: bytes,
               patched_outer: bytes, handler: bytes, expected: dict,
               v: Verifier | None = None,
               disasm_output: str | None = None,
               run_emulation: bool = True,
               port_name_handler: bytes | None = None,
               port_name_set_handler: bytes | None = None) -> Verifier:
    if v is None:
        v = Verifier(verbose=True)
    e = normalize_expected(expected)
    if port_name_handler is None:
        pn_off = e["port_name_handler_offset"]
        pn_size = e["port_name_handler_size"]
        port_name_handler = patched_inner[pn_off:pn_off + pn_size]
    if port_name_set_handler is None:
        pns_off = e["port_name_set_handler_offset"]
        pns_size = e["port_name_set_handler_size"]
        port_name_set_handler = patched_inner[pns_off:pns_off + pns_size]

    v.ok(sha256(stock_outer) == e["stock_outer_sha256"],
         "stock outer SHA-256 matches expected stock image")
    v.ok(sha256(stock_inner) == e["stock_inner_sha256"],
         "stock inner SHA-256 matches expected elite.bin")
    v.ok(sha256(patched_inner) == e["patched_inner_sha256"],
         "patched inner SHA-256 matches pinned value")
    v.ok(sha256(patched_outer) == e["patched_outer_sha256"],
         "patched outer SHA-256 matches pinned value")
    v.ok(len(stock_inner) == e["stock_inner_size"],
         f"stock inner length 0x{e['stock_inner_size']:x}")
    v.ok(KEY_HEX == "d2d4daee2fc0991a7bb87fc5a94e259f",
         "HMAC key derived from LCG seed 0x83 matches documented key")

    max_len = e["max_outer_image_length"]
    stock_outer_fields, _ = verify_image_header(
        v, stock_outer, "stock outer", max_payload_len=max_len)
    stock_inner_fields, _ = verify_image_header(v, stock_inner, "stock inner")
    patched_inner_fields, _ = verify_image_header(
        v, patched_inner, "patched inner")
    patched_outer_fields, p_outer_ilen = verify_image_header(
        v, patched_outer, "patched outer", max_payload_len=max_len)

    v.ok(stock_outer_fields[0] == e["stock_version"],
         f"stock outer version is {e['stock_version']}")
    v.ok(patched_outer_fields[0] == e["patched_version"],
         f"patched outer version is {e['patched_version']}")
    v.ok(stock_outer_fields[1:] == patched_outer_fields[1:],
         "patched outer build/oem/product fields unchanged from stock")
    v.ok(stock_inner_fields == patched_inner_fields,
         "patched inner version/build/oem/product fields unchanged from stock")
    v.ok(patched_outer_fields[2] == "NETGEAR" and
         patched_outer_fields[3] == "JGS516PE",
         "outer oem/product id remain NETGEAR/JGS516PE")
    v.ok(patched_outer_fields[3] in ALIASES and "GS116Ev2" in ALIASES,
         "outer product id JGS516PE is in the documented model alias table")

    # Outer partition fit / length consistency and exact header diff boundary.
    v.ok(len(patched_outer) <= e["max_outer_partition_size"],
         f"patched outer fits 0x{e['max_outer_partition_size']:x} partition "
         f"(len={len(patched_outer):#x})")
    v.ok(len(patched_outer) == 0x100 + p_outer_ilen,
         "outer total length == 0x100 + header image_length")
    version_bytes = e["patched_version"].encode("ascii").ljust(0x20, b"\0")
    v.ok(patched_outer[0x10:0x30] == version_bytes,
         "outer version field equals pinned patched_version zero-padded")
    v.ok(patched_outer[:0x10] == stock_outer[:0x10],
         "outer header bytes 0x00..0x0f unchanged")
    v.ok(patched_outer[0x30:0x74] == stock_outer[0x30:0x74],
         "outer header bytes 0x30..0x73 unchanged (build/oem/product)")
    v.ok(patched_outer[0x79:0xDE] == stock_outer[0x79:0xDE] ==
         b"\x00" * 0x65,
         "outer header padding 0x79..0xdd unchanged and zero")
    allowed_outer = (
        set(range(0x10, 0x30)) | set(range(0x74, 0x79))
        | set(range(0xDE, 0x100))
    )
    outer_diffs = [i for i in range(0x100)
                   if stock_outer[i] != patched_outer[i]]
    v.ok(not [i for i in outer_diffs if i not in allowed_outer],
         f"outer header differs only in version/recomputed fields "
         f"({len(outer_diffs)} differing bytes, 0 unexpected)")

    # Gzip framing / round trip.
    gz = patched_outer[0x100:]
    v.ok(gz[:4] == b"\x1f\x8b\x08\x08",
         "outer payload is gzip with FNAME flag")
    mtime = struct.unpack("<I", gz[4:8])[0]
    xfl, osb = gz[8], gz[9]
    v.ok(mtime == e["gzip_mtime"] and xfl == e["gzip_xfl"] and
         osb == e["gzip_os"],
         f"gzip header uses documented mtime=0x{mtime:08x}, "
         f"XFL={e['gzip_xfl']}, OS={e['gzip_os']}")
    name_end = gz.index(b"\x00", 10)
    v.ok(gz[10:name_end] == e["gzip_filename"],
         f"gzip original filename is {e['gzip_filename'].decode()}")
    v.ok(zlib.decompress(gz, 31) == patched_inner,
         "zlib (wbits=31) decompresses outer payload to patched inner")
    v.ok(zlib.decompressobj(47).decompress(gz) == patched_inner,
         "zlib auto-header (wbits=47, loader windowbits 0x2f) matches")
    v.ok(gzip.GzipFile(fileobj=io.BytesIO(gz)).read() == patched_inner,
         "Python gzip module round-trips patched inner")
    t_crc, t_isize = struct.unpack("<II", gz[-8:])
    v.ok(t_crc == (zlib.crc32(patched_inner) & 0xFFFFFFFF) and
         t_isize == (len(patched_inner) & 0xFFFFFFFF),
         "gzip trailer CRC32/ISIZE correct")

    # Inner diff proof / boundaries.
    desc_off = e["descriptor_offset"]
    pn_desc_off = e["port_name_descriptor_offset"]
    handler_off = e["handler_offset"]
    pn_handler_off = e["port_name_handler_offset"]
    pns_handler_off = e["port_name_set_handler_offset"]
    stock_len = e["stock_inner_size"]
    v.ok(handler_off >= stock_len, "handler offset at or after stock end")
    v.ok(pn_handler_off >= handler_off + len(handler),
         "port-name handler offset at or after FDB handler")
    v.ok(pns_handler_off >= pn_handler_off + len(port_name_handler),
         "port-name set handler offset at or after port-name get handler")
    v.ok(len(patched_inner) ==
         pns_handler_off + len(port_name_set_handler),
         "patched inner length == port-name set handler offset + handler "
         "length")
    v.ok(patched_inner[handler_off:handler_off + len(handler)] == handler,
         "handler appended at inner handler offset")
    v.ok(patched_inner[handler_off + len(handler):pn_handler_off] ==
         b"\x00" * (pn_handler_off - handler_off - len(handler)),
         "alignment gap between FDB handler and port-name handler is zero")
    v.ok(patched_inner[pn_handler_off:
                        pn_handler_off + len(port_name_handler)] ==
         port_name_handler,
         "port-name handler appended at inner port-name handler offset")
    set_gap_start = pn_handler_off + len(port_name_handler)
    v.ok(patched_inner[set_gap_start:pns_handler_off] ==
         b"\x00" * (pns_handler_off - set_gap_start),
         "alignment gap between port-name get and set handlers is zero")
    v.ok(patched_inner[pns_handler_off:
                        pns_handler_off + len(port_name_set_handler)] ==
         port_name_set_handler,
         "port-name set handler appended at inner port-name set handler "
         "offset")
    v.ok(patched_inner[stock_len:handler_off] ==
         b"\x00" * (handler_off - stock_len),
         "alignment gap between stock end and handler offset is zero")
    allowed_inner = (
        set(range(0x74, 0x79)) | set(range(0xDE, 0x100))
        | set(range(desc_off, desc_off + 16))
        | set(range(pn_desc_off, pn_desc_off + 16))
    )
    diffs = [i for i in range(stock_len)
             if stock_inner[i] != patched_inner[i]]
    unexpected = [i for i in diffs if i not in allowed_inner]
    v.ok(not unexpected,
         f"inner prefix differs only in header fields/descriptors "
         f"({len(diffs)} differing bytes, 0 unexpected)")
    desc_changed = [i for i in diffs if desc_off <= i < desc_off + 16]
    v.ok(bool(desc_changed),
         "descriptor entry bytes were modified at descriptor offset")
    pn_desc_changed = [i for i in diffs
                        if pn_desc_off <= i < pn_desc_off + 16]
    v.ok(bool(pn_desc_changed),
         "port-name descriptor entry bytes were modified at its offset")
    v.emit("    descriptor changed offsets: " +
           ", ".join(hex(i) for i in desc_changed))
    v.emit("    port-name descriptor changed offsets: " +
           ", ".join(hex(i) for i in pn_desc_changed))
    v.ok(patched_inner[0x49438:0x49470] == stock_inner[0x49438:0x49470]
         if len(stock_inner) >= 0x49470 else True,
         "NSDP descriptor lookup function incl. 62-entry limit unchanged")
    for name, off, n in [
        ("image_length", 0x74, 4), ("image_checksum", 0x78, 1),
        ("payload_hmac", 0xDE, 16), ("header_hmac", 0xEE, 16),
        ("header_checksum", 0xFE, 1),
    ]:
        v.emit(f"    inner {name}: stock={stock_inner[off:off+n].hex()} "
               f"patched={patched_inner[off:off+n].hex()}")
    for name, off, n in [
        ("image_length", 0x74, 4), ("image_checksum", 0x78, 1),
        ("payload_hmac", 0xDE, 16), ("header_hmac", 0xEE, 16),
        ("header_checksum", 0xFE, 1),
    ]:
        v.emit(f"    outer {name}: stock={stock_outer[off:off+n].hex()} "
               f"patched={patched_outer[off:off+n].hex()}")

    # Descriptors and handlers.
    check_descriptor(v, patched_inner, e)
    check_port_name_descriptor(v, patched_inner, e)
    v.ok(sha256(handler) == e["handler_sha256"],
         "handler SHA-256 matches expected handler")
    v.ok(len(handler) == e["handler_size"],
         f"handler size matches expected {e['handler_size']} bytes")
    v.ok(handler == patched_inner[handler_off:handler_off + len(handler)],
         "handler bytes match those embedded in patched inner")
    v.ok(sha256(port_name_handler) == e["port_name_handler_sha256"],
         "port-name handler SHA-256 matches expected handler")
    v.ok(len(port_name_handler) == e["port_name_handler_size"],
         f"port-name handler size matches expected "
         f"{e['port_name_handler_size']} bytes")
    v.ok(port_name_handler ==
         patched_inner[pn_handler_off:pn_handler_off +
                        len(port_name_handler)],
         "port-name handler bytes match those embedded in patched inner")
    v.ok(sha256(port_name_set_handler) ==
         e["port_name_set_handler_sha256"],
         "port-name set handler SHA-256 matches expected handler")
    v.ok(len(port_name_set_handler) == e["port_name_set_handler_size"],
         f"port-name set handler size matches expected "
         f"{e['port_name_set_handler_size']} bytes")
    v.ok(port_name_set_handler ==
         patched_inner[pns_handler_off:pns_handler_off +
                        len(port_name_set_handler)],
         "port-name set handler bytes match those embedded in patched inner")
    check_handler_disassembly(v, handler, e, disasm_output)
    check_port_name_handler_disassembly(
        v, port_name_handler, e, disasm_output)
    check_port_name_set_handler_disassembly(
        v, port_name_set_handler, e, disasm_output)
    if run_emulation:
        emulate_handler(v, handler, e["handler_vaddr"], e["fdb_getnext_vaddr"],
                        e["auth_v2_handler_vaddr"])
        emulate_port_name_handler(v, port_name_handler, e)
        emulate_port_name_set_handler(v, port_name_set_handler, e)

    v.emit(f"\nALL {v.pass_count} CHECKS PASSED")
    v.emit(f"patched inner: {len(patched_inner)} bytes {sha256(patched_inner)}")
    v.emit(f"patched outer: {len(patched_outer)} bytes {sha256(patched_outer)}")
    v.emit(f"handler: {len(handler)} bytes {sha256(handler)}")
    v.emit(f"port-name handler: {len(port_name_handler)} bytes "
           f"{sha256(port_name_handler)}")
    v.emit(f"port-name set handler: {len(port_name_set_handler)} bytes "
           f"{sha256(port_name_set_handler)}")
    return v


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", default=str(DEFAULT_MANIFEST))
    parser.add_argument("--stock-outer", help="stock outer image")
    parser.add_argument("--stock-inner", help="stock inner elite.bin")
    parser.add_argument("--patched-inner", help="patched inner image")
    parser.add_argument("--patched-outer", help="patched outer image")
    parser.add_argument(
        "--handler",
        help="flat handler binary (default: build/handler/fdb_tlv_get.bin if "
             "present, otherwise derived from patched inner)")
    parser.add_argument(
        "--port-name-handler",
        help="flat port-name handler binary (default: "
             "build/handler/port_name_tlv.bin if present, otherwise derived "
             "from patched inner)")
    parser.add_argument(
        "--port-name-set-handler",
        help="flat port-name set handler binary (default: "
             "build/handler/port_name_set_tlv.bin if present, otherwise "
             "derived from patched inner)")
    parser.add_argument("--disasm-output", help="optional disassembly dump path")
    parser.add_argument("--quiet", action="store_true")
    args = parser.parse_args(argv)

    v = Verifier(verbose=not args.quiet)
    try:
        with open(args.manifest, "r", encoding="utf-8") as f:
            manifest = json.load(f)
        expected = expected_from_manifest(manifest)
        stock_outer_path = Path(args.stock_outer) if args.stock_outer else (
            REPO_ROOT / "build" / manifest["zip_member"])
        stock_inner_path = Path(args.stock_inner) if args.stock_inner else (
            REPO_ROOT / "build" / "elite.bin")
        patched_inner_path = Path(args.patched_inner) if args.patched_inner else (
            REPO_ROOT / "build" / "patched_elite.bin")
        patched_outer_path = Path(args.patched_outer) if args.patched_outer else (
            REPO_ROOT / "build" /
            f"patched_update-{manifest['patched_version']}.bin")
        handler_path = (Path(args.handler) if args.handler else
                        REPO_ROOT / "build" / "handler" / "fdb_tlv_get.bin")
        port_name_handler_path = (
            Path(args.port_name_handler) if args.port_name_handler else
            REPO_ROOT / "build" / "handler" / "port_name_tlv.bin")
        port_name_set_handler_path = (
            Path(args.port_name_set_handler) if args.port_name_set_handler
            else REPO_ROOT / "build" / "handler" / "port_name_set_tlv.bin")
        for label, p in [
            ("stock outer", stock_outer_path),
            ("stock inner", stock_inner_path),
            ("patched inner", patched_inner_path),
            ("patched outer", patched_outer_path),
        ]:
            if not p.is_file():
                raise VerificationError(f"{label} not found: {p}")
        stock_outer = stock_outer_path.read_bytes()
        stock_inner = stock_inner_path.read_bytes()
        patched_inner = patched_inner_path.read_bytes()
        patched_outer = patched_outer_path.read_bytes()
        if handler_path.is_file():
            handler = handler_path.read_bytes()
        elif args.handler:
            raise VerificationError(f"handler not found: {handler_path}")
        else:
            handler_off = expected["handler_offset"]
            handler_size = expected["handler_size"]
            handler = patched_inner[handler_off:handler_off + handler_size]
            v.emit(f"note: handler file not found at {handler_path}; "
                   "deriving handler bytes from patched inner")
        if port_name_handler_path.is_file():
            port_name_handler = port_name_handler_path.read_bytes()
        elif args.port_name_handler:
            raise VerificationError(
                f"port-name handler not found: {port_name_handler_path}")
        else:
            pn_off = expected["port_name_handler_offset"]
            pn_size = expected["port_name_handler_size"]
            port_name_handler = patched_inner[pn_off:pn_off + pn_size]
            v.emit(f"note: port-name handler file not found at "
                   f"{port_name_handler_path}; deriving handler bytes from "
                   "patched inner")
        if port_name_set_handler_path.is_file():
            port_name_set_handler = port_name_set_handler_path.read_bytes()
        elif args.port_name_set_handler:
            raise VerificationError(
                f"port-name set handler not found: "
                f"{port_name_set_handler_path}")
        else:
            pns_off = expected["port_name_set_handler_offset"]
            pns_size = expected["port_name_set_handler_size"]
            port_name_set_handler = patched_inner[
                pns_off:pns_off + pns_size]
            v.emit(f"note: port-name set handler file not found at "
                   f"{port_name_set_handler_path}; deriving handler bytes "
                   "from patched inner")
        verify_all(
            stock_outer, stock_inner, patched_inner, patched_outer, handler,
            expected, v=v, disasm_output=args.disasm_output,
            port_name_handler=port_name_handler,
            port_name_set_handler=port_name_set_handler)
        return 0
    except VerificationError as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        return 1
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
