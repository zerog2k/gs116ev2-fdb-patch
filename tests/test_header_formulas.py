#!/usr/bin/env python3
"""Synthetic tests for image header formulas, checksums, HMACs, and gzip."""
from __future__ import annotations

import copy
import gzip
import io
import struct
import tempfile
import unittest
import zlib
from pathlib import Path

import synthetic_fixture as sf

fwimage = sf.fwimage


class HeaderFormulaTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.manifest = fwimage.load_manifest()
        cls.stock_outer, cls.stock_inner = sf.make_synthetic_stock(cls.manifest)

    def test_manifest_pins(self):
        m = self.manifest
        self.assertEqual(m["model"], "GS116Ev2")
        self.assertEqual(m["product"], "JGS516PE")
        self.assertEqual(m["stock_version"], "2.6.0.50")
        self.assertEqual(m["patched_version"], "2.6.0.50p6")
        self.assertEqual(m["patch_serial"], 6)
        self.assertEqual(
            m["official_url"],
            "https://www.downloads.netgear.com/files/GDC/GS116EV2/"
            "JGS516PE_GS116Ev2_V2.6.0.50.zip")
        self.assertEqual(
            m["zip_member"], "JGS516PE_GS116Ev2_V2.6.0.50.bin")
        self.assertEqual(
            m["zip_sha256"],
            "ef7d7a57f402571ec88e0bcd651ab642e7439117270202dffac546d09d5e17b8")
        self.assertEqual(
            m["outer_bin_sha256"],
            "e319b4cb71be2a5abb808c5e553eac300939a3ea49b4f94a71279bda108bf592")
        self.assertEqual(
            m["inner_elite_sha256"],
            "a16c24c7f7ac6f3ee290d8f949d3aa301de253cd10b232cf35b73ac9b75a2c10")
        self.assertEqual(m["inner_elite_size"], 1460732)
        self.assertEqual(
            m["patched_update_sha256"],
            "916f720b304e25856a90e012de3b6a16534d82add93559fba03cb1f53487dd6a")
        self.assertEqual(
            m["patched_elite_sha256"],
            "164a630abea516d4c59b8730df2525a58370df751d3b51ed29c2ef7a51848289")
        self.assertEqual(
            m["handler_sha256"],
            "9a80d8b91bf46905b00086a9e87ef7aa071491d4f9679e88124b857dcd6b6ea6")
        self.assertEqual(m["handler_size"], 760)
        self.assertEqual(
            m["port_name_handler_sha256"],
            "7b7e535abaa1c5d89b21cb670981865f8e4abf55198c60369367674942f8e564")
        self.assertEqual(m["port_name_handler_size"], 304)
        self.assertEqual(
            m["port_name_set_handler_sha256"],
            "77ca53a1f9fefcf25cdde495ba680af998f0d1ec8a0505943f0dbad55a292ae2")
        self.assertEqual(m["port_name_set_handler_size"], 500)
        self.assertEqual(
            fwimage.mconst(m, "auth_v2_handler_vaddr"), 0xc0045764)
        self.assertEqual(m["auth_v2_descriptor_entry"], 23)
        self.assertEqual(
            fwimage.mconst(m, "auth_v2_descriptor_offset"), 0xa4b90)
        self.assertEqual(
            fwimage.mconst(m, "auth_v2_guard_offset"), 0x165030)
        self.assertEqual(
            fwimage.mconst(m, "auth_v2_guard_vaddr"), 0xc0165030)
        self.assertEqual(
            m["auth_v2_guard_sha256"],
            "3727d7960c7a219f9046167f0a42b380571aa93605c16517e949e0da59fecfae")
        self.assertEqual(m["auth_v2_guard_size"], 120)
        self.assertEqual(
            fwimage.mconst(m, "nsdp_parser_guard_offset"), 0x1650b0)
        self.assertEqual(
            fwimage.mconst(m, "nsdp_parser_guard_vaddr"), 0xc01650b0)
        self.assertEqual(
            m["nsdp_parser_guard_sha256"],
            "d436f1b59206a7ec8e3fdb9e65dfe125b42684b59cd8b3bcabc9fc72079523b6")
        self.assertEqual(m["nsdp_parser_guard_size"], 72)
        self.assertEqual(
            fwimage.mconst(m, "nsdp_header_guard_vaddr"), 0xc01650b0)
        self.assertEqual(
            fwimage.mconst(m, "nsdp_value_guard_vaddr"), 0xc01650c4)
        self.assertEqual(
            fwimage.mconst(m, "nsdp_parse_header_patch_offset"), 0x43754)
        self.assertEqual(
            fwimage.mconst(m, "nsdp_parse_value_patch_offset"), 0x43848)
        self.assertEqual(
            fwimage.mconst(m, "nsdp_parse_value_delay_patch_offset"), 0x4384c)
        self.assertEqual(
            fwimage.mconst(m, "nsdp_dhcp_auth_patch_offset"), 0x43d3c)
        self.assertEqual(fwimage.mconst(m, "gzip_mtime"), 0x64522593)
        self.assertEqual(fwimage.mconst(m, "handler_offset"), 0x164a00)
        self.assertEqual(fwimage.mconst(m, "descriptor_offset"), 0xa4b60)
        self.assertEqual(fwimage.mconst(m, "port_name_tlv_id"), 0xb000)
        self.assertEqual(m["port_name_descriptor_entry"], 21)
        self.assertEqual(
            fwimage.mconst(m, "port_name_descriptor_offset"), 0xa4b70)
        self.assertEqual(
            fwimage.mconst(m, "port_name_handler_offset"), 0x164d00)
        self.assertEqual(
            fwimage.mconst(m, "port_name_handler_vaddr"), 0xc0164d00)
        self.assertEqual(
            fwimage.mconst(m, "port_name_set_handler_offset"), 0x164e30)
        self.assertEqual(
            fwimage.mconst(m, "port_name_set_handler_vaddr"), 0xc0164e30)
        self.assertEqual(
            fwimage.mconst(m, "port_count_vaddr"), 0xc0031a64)
        self.assertEqual(
            fwimage.mconst(m, "config_read_vaddr"), 0xc004c8dc)
        self.assertEqual(
            fwimage.mconst(m, "config_write_vaddr"), 0xc004ca0c)

    def test_lcg_hmac_key(self):
        self.assertEqual(
            fwimage.key83().hex(),
            "d2d4daee2fc0991a7bb87fc5a94e259f")

    def test_synthetic_headers_valid(self):
        max_len = fwimage.mconst(self.manifest, "max_outer_image_length")
        outer_info = fwimage.verify_image_header(
            self.stock_outer, "outer", max_payload_len=max_len)
        inner_info = fwimage.verify_image_header(self.stock_inner, "inner")
        self.assertEqual(outer_info["fields"]["version"], "2.6.0.50")
        self.assertEqual(outer_info["fields"]["magic"], "music_elite")
        self.assertEqual(inner_info["fields"]["version"], "0.0.0.0")
        self.assertEqual(
            outer_info["image_length"], len(self.stock_outer) - 0x100)
        self.assertEqual(
            inner_info["image_length"], len(self.stock_inner) - 0x100)
        self.assertEqual(
            outer_info["payload_crc32"],
            zlib.crc32(self.stock_outer[0x100:]) & 0xFFFFFFFF)

    def test_header_tampering_rejected(self):
        cases = [
            ("payload_checksum", 0x78, lambda b: b.__setitem__(0x78, b[0x78] ^ 1)),
            ("payload_hmac", 0xDE, lambda b: b.__setitem__(0xDE, b[0xDE] ^ 1)),
            ("header_hmac", 0xEE, lambda b: b.__setitem__(0xEE, b[0xEE] ^ 1)),
            ("header_checksum", 0xFE, lambda b: b.__setitem__(0xFE, b[0xFE] ^ 1)),
            ("header_length", 0x70,
             lambda b: b.__setitem__(slice(0x70, 0x74), struct.pack(">I", 0x80))),
        ]
        for name, _, mutate in cases:
            with self.subTest(name=name):
                buf = bytearray(self.stock_inner)
                mutate(buf)
                with self.assertRaises(fwimage.FirmwareError):
                    fwimage.verify_image_header(bytes(buf), name)
        for name, offset, value in [
            ("payload_sum", 0x100, 0xAA),
            ("hmac_payload_body", 0x100 + 0x40, 0x55),
        ]:
            buf = bytearray(self.stock_inner)
            buf[offset] = value if buf[offset] != value else value ^ 0xFF
            with self.assertRaises(fwimage.FirmwareError):
                fwimage.verify_image_header(bytes(buf), name)
        with self.assertRaises(fwimage.FirmwareError):
            fwimage.verify_image_header(self.stock_inner + b"\0", "extra")
        with self.assertRaises(fwimage.FirmwareError):
            fwimage.verify_image_header(b"not_magic" + self.stock_inner[9:], "magic")

    def test_update_header_recomputes_all_fields(self):
        buf = bytearray(self.stock_inner)
        buf[0x200] ^= 0x5A
        old = bytes(buf[:0x100])
        metrics = fwimage.update_image_header(buf)
        fwimage.verify_image_header(bytes(buf), "updated")
        self.assertNotEqual(bytes(buf[:0x100]), old)
        self.assertEqual(
            metrics["payload_crc32"],
            zlib.crc32(bytes(buf[0x100:])) & 0xFFFFFFFF)
        self.assertEqual(
            struct.unpack(">I", buf[0x74:0x78])[0], len(buf) - 0x100)

    def test_deterministic_gzip(self):
        payload = self.stock_inner
        gz1 = fwimage.make_gzip(
            payload, mtime=0x64522593, filename=b"elite.bin")
        gz2 = fwimage.make_gzip(
            payload, mtime=0x64522593, filename=b"elite.bin")
        self.assertEqual(gz1, gz2)
        meta = fwimage.parse_gzip_header(gz1)
        self.assertEqual(meta["mtime"], 0x64522593)
        self.assertEqual(meta["filename"], b"elite.bin")
        self.assertEqual(meta["xfl"], 0)
        self.assertEqual(meta["os"], 3)
        self.assertEqual(zlib.decompress(gz1, 31), payload)
        self.assertEqual(zlib.decompressobj(47).decompress(gz1), payload)
        self.assertEqual(gzip.GzipFile(fileobj=io.BytesIO(gz1)).read(), payload)
        self.assertEqual(
            struct.unpack("<II", gz1[-8:]),
            (zlib.crc32(payload) & 0xFFFFFFFF, len(payload)))
        with self.assertRaises(fwimage.FirmwareError):
            fwimage.parse_gzip_header(b"not gzip")

    def test_extract_inner_from_outer(self):
        manifest = copy.deepcopy(self.manifest)
        manifest["outer_bin_sha256"] = fwimage.sha256_bytes(self.stock_outer)
        manifest["outer_bin_size"] = len(self.stock_outer)
        manifest["inner_elite_sha256"] = fwimage.sha256_bytes(self.stock_inner)
        manifest["inner_elite_size"] = len(self.stock_inner)
        inner = fwimage.extract_inner_from_outer(self.stock_outer, manifest)
        self.assertEqual(inner, self.stock_inner)

        bad = copy.deepcopy(manifest)
        bad["inner_elite_sha256"] = "0" * 64
        with self.assertRaises(fwimage.FirmwareError):
            fwimage.extract_inner_from_outer(self.stock_outer, bad)
        bad = copy.deepcopy(manifest)
        bad["outer_bin_sha256"] = "0" * 64
        with self.assertRaises(fwimage.FirmwareError):
            fwimage.extract_inner_from_outer(self.stock_outer, bad)

    def test_output_paths_cannot_target_tracked_files(self):
        with self.assertRaises(fwimage.FirmwareError):
            fwimage.assert_safe_output(sf.REPO_ROOT / "src" / "evil.bin")
        self.assertEqual(
            fwimage.assert_safe_output(sf.REPO_ROOT / "build" / "ok.bin"),
            (sf.REPO_ROOT / "build" / "ok.bin").resolve())
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "out.bin"
            written = fwimage.write_generated_output(p, b"abc")
            self.assertEqual(written.read_bytes(), b"abc")


if __name__ == "__main__":
    unittest.main()
