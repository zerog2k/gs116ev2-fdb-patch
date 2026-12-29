#!/usr/bin/env python3
"""Synthetic tests for handler build, descriptor patch, and verifier."""
from __future__ import annotations

import contextlib
import copy
import io
import json
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import synthetic_fixture as sf

fwimage = sf.fwimage
import build_patch  # noqa: E402
import verify_patch  # noqa: E402


class PatchSyntheticTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._td = tempfile.TemporaryDirectory(prefix="gs116-synth-")
        cls.tmp = Path(cls._td.name)
        cls.world = sf.make_synthetic_world(cls.tmp)
        cls.manifest = cls.world["manifest"]

    @classmethod
    def tearDownClass(cls):
        cls._td.cleanup()

    def test_handler_build_deterministic(self):
        w = self.world
        self.assertIn("handler exact size = 0x2f8 (760 bytes)",
                      w["handler_stdout"])
        self.assertEqual(len(w["handler"]), 760)
        self.assertEqual(len(w["handler"]) % 4, 0)
        self.assertEqual(
            fwimage.sha256_bytes(w["handler"]),
            self.manifest["handler_sha256"])
        second, _ = sf.build_test_handler(self.tmp / "handler2" /
                                          "fdb_tlv_get.bin")
        self.assertEqual(second, w["handler"])
        od = (self.tmp / "handler" / "fdb_tlv_get.objdump.txt").read_text()
        self.assertIn("c0164a00 <fdb_tlv_get>:", od)
        self.assertIn("jal", od)

        pn = w["port_name_handler"]
        self.assertIn("handler exact size = 0x130 (304 bytes)",
                      w["port_name_handler_stdout"])
        self.assertEqual(len(pn), 304)
        self.assertEqual(len(pn) % 4, 0)
        self.assertEqual(
            fwimage.sha256_bytes(pn),
            self.manifest["port_name_handler_sha256"])
        second_pn, _ = sf.build_test_port_name_handler(
            self.tmp / "handler2" / "port_name_tlv.bin")
        self.assertEqual(second_pn, pn)
        pn_od = (self.tmp / "handler" /
                 "port_name_tlv_get.objdump.txt").read_text()
        self.assertIn("c0164d00 <port_name_tlv_get>:", pn_od)
        self.assertIn("jal", pn_od)

        pns = w["port_name_set_handler"]
        self.assertIn("handler exact size = 0x1f4 (500 bytes)",
                      w["port_name_set_handler_stdout"])
        self.assertEqual(len(pns), 500)
        self.assertEqual(len(pns) % 4, 0)
        self.assertEqual(
            fwimage.sha256_bytes(pns),
            self.manifest["port_name_set_handler_sha256"])
        second_pns, _ = sf.build_test_port_name_set_handler(
            self.tmp / "handler2" / "port_name_set_tlv.bin")
        self.assertEqual(second_pns, pns)
        pns_od = (self.tmp / "handler" /
                  "port_name_tlv_set.objdump.txt").read_text()
        self.assertIn("c0164e30 <port_name_tlv_set>:", pns_od)
        self.assertIn("jal", pns_od)

        ag = w["auth_v2_guard"]
        self.assertIn("handler exact size = 0x78 (120 bytes)",
                      w["auth_v2_guard_stdout"])
        self.assertEqual(len(ag), 120)
        self.assertEqual(len(ag) % 4, 0)
        self.assertEqual(
            fwimage.sha256_bytes(ag),
            self.manifest["auth_v2_guard_sha256"])
        second_ag, _ = sf.build_test_auth_guard_handler(
            self.tmp / "handler2" / "nsdp_auth_guard.bin")
        self.assertEqual(second_ag, ag)
        ag_od = (self.tmp / "handler" /
                 "nsdp_auth_v2_set.objdump.txt").read_text()
        self.assertIn("c0165030 <nsdp_auth_v2_set>:", ag_od)
        self.assertIn("c0045764", ag_od)

        pg = w["nsdp_parser_guard"]
        self.assertIn("handler exact size = 0x48 (72 bytes)",
                      w["nsdp_parser_guard_stdout"])
        self.assertEqual(len(pg), 72)
        self.assertEqual(len(pg) % 4, 0)
        self.assertEqual(
            fwimage.sha256_bytes(pg),
            self.manifest["nsdp_parser_guard_sha256"])
        second_pg, _ = sf.build_test_parser_guard_handler(
            self.tmp / "handler2" / "nsdp_parser_guard.bin")
        self.assertEqual(second_pg, pg)
        pg_od = (self.tmp / "handler" /
                 "nsdp_parser_guard.objdump.txt").read_text()
        self.assertIn("c01650b0 <nsdp_parser_guard>:", pg_od)
        self.assertIn("c01650c4 <nsdp_value_guard>:", pg_od)
        self.assertIn("c004375c", pg_od)

    def test_build_patch_end_to_end(self):
        w = self.world
        result = build_patch.build_patch(
            w["stock_outer"], w["stock_inner"], w["handler"],
            self.manifest,
            port_name_handler=w["port_name_handler"],
            port_name_set_handler=w["port_name_set_handler"],
            auth_v2_guard=w["auth_v2_guard"],
            nsdp_parser_guard=w["nsdp_parser_guard"])
        self.assertEqual(result["patched_inner"], w["patched_inner"])
        self.assertEqual(result["patched_outer"], w["patched_outer"])

        desc_off = fwimage.mconst(self.manifest, "descriptor_offset")
        self.assertEqual(
            w["patched_inner"][desc_off:desc_off + 16].hex(),
            "0015004001000000c0164a0000000000")
        pn_desc_off = fwimage.mconst(
            self.manifest, "port_name_descriptor_offset")
        self.assertEqual(
            w["patched_inner"][pn_desc_off:pn_desc_off + 16].hex(),
            "b000004003010000c0164d00c0164e30")
        auth_desc_off = fwimage.mconst(
            self.manifest, "auth_v2_descriptor_offset")
        self.assertEqual(
            w["patched_inner"][auth_desc_off:auth_desc_off + 16].hex(),
            "001a00080200000000000000c0165030")
        for key, expected_hex in (
            ("nsdp_parse_header_patch_offset", "0805942c"),
            ("nsdp_parse_value_patch_offset", "08059431"),
            ("nsdp_parse_value_delay_patch_offset", "00000000"),
            ("nsdp_dhcp_auth_patch_offset", "10000027"),
        ):
            off = fwimage.mconst(self.manifest, key)
            self.assertEqual(
                w["patched_inner"][off:off + 4].hex(), expected_hex)
        handler_off = fwimage.mconst(self.manifest, "handler_offset")
        pn_handler_off = fwimage.mconst(
            self.manifest, "port_name_handler_offset")
        pns_handler_off = fwimage.mconst(
            self.manifest, "port_name_set_handler_offset")
        ag_handler_off = fwimage.mconst(
            self.manifest, "auth_v2_guard_offset")
        pg_handler_off = fwimage.mconst(
            self.manifest, "nsdp_parser_guard_offset")
        stock_len = len(w["stock_inner"])
        self.assertEqual(
            w["patched_inner"][stock_len:handler_off],
            b"\x00" * (handler_off - stock_len))
        self.assertEqual(
            w["patched_inner"][handler_off:handler_off + len(w["handler"])],
            w["handler"])
        self.assertEqual(
            w["patched_inner"][handler_off + len(w["handler"]):pn_handler_off],
            b"\x00" * (pn_handler_off - handler_off - len(w["handler"])))
        self.assertEqual(
            w["patched_inner"][pn_handler_off:
                                pn_handler_off + len(w["port_name_handler"])],
            w["port_name_handler"])
        self.assertEqual(
            w["patched_inner"][pn_handler_off + len(w["port_name_handler"]):
                                pns_handler_off],
            b"\x00" * (pns_handler_off - pn_handler_off -
                        len(w["port_name_handler"])))
        self.assertEqual(
            w["patched_inner"][pns_handler_off:
                                pns_handler_off +
                                len(w["port_name_set_handler"])],
            w["port_name_set_handler"])
        self.assertEqual(
            w["patched_inner"][pns_handler_off + len(
                w["port_name_set_handler"]):ag_handler_off],
            b"\x00" * (ag_handler_off - pns_handler_off -
                        len(w["port_name_set_handler"])))
        self.assertEqual(
            w["patched_inner"][ag_handler_off:
                                ag_handler_off + len(w["auth_v2_guard"])],
            w["auth_v2_guard"])
        self.assertEqual(
            w["patched_inner"][ag_handler_off + len(w["auth_v2_guard"]):
                                pg_handler_off],
            b"\x00" * (pg_handler_off - ag_handler_off -
                        len(w["auth_v2_guard"])))
        self.assertEqual(
            w["patched_inner"][pg_handler_off:
                                pg_handler_off +
                                len(w["nsdp_parser_guard"])],
            w["nsdp_parser_guard"])
        self.assertEqual(
            len(w["patched_inner"]),
            pg_handler_off + len(w["nsdp_parser_guard"]))

        info = fwimage.verify_image_header(
            w["patched_inner"], "patched inner")
        self.assertEqual(info["image_length"], len(w["patched_inner"]) - 0x100)
        outer_info = fwimage.verify_image_header(
            w["patched_outer"], "patched outer",
            max_payload_len=fwimage.mconst(
                self.manifest, "max_outer_image_length"))
        self.assertEqual(outer_info["fields"]["version"], "2.6.0.50p6")
        meta = fwimage.parse_gzip_header(w["patched_outer"][0x100:])
        self.assertEqual(meta["mtime"], 0x64522593)
        self.assertEqual(meta["filename"], b"elite.bin")

        # Exact inner/outer diff boundaries.
        allowed_inner = (
            set(range(0x74, 0x79)) | set(range(0xDE, 0x100))
            | set(range(desc_off, desc_off + 16))
            | set(range(pn_desc_off, pn_desc_off + 16))
            | set(range(auth_desc_off, auth_desc_off + 16)))
        for key in ("nsdp_parse_header_patch_offset",
                    "nsdp_parse_value_patch_offset",
                    "nsdp_parse_value_delay_patch_offset",
                    "nsdp_dhcp_auth_patch_offset"):
            off = fwimage.mconst(self.manifest, key)
            allowed_inner |= set(range(off, off + 4))
        diffs = [i for i in range(stock_len)
                 if w["stock_inner"][i] != w["patched_inner"][i]]
        self.assertTrue(diffs)
        self.assertEqual([i for i in diffs if i not in allowed_inner], [])
        allowed_outer = (
            set(range(0x10, 0x30)) | set(range(0x74, 0x79))
            | set(range(0xDE, 0x100)))
        odiffs = [i for i in range(0x100)
                  if w["stock_outer"][i] != w["patched_outer"][i]]
        self.assertTrue(odiffs)
        self.assertEqual([i for i in odiffs if i not in allowed_outer], [])

    def test_build_patch_cli_outputs(self):
        w = self.world
        manifest_path = self.tmp / "synthetic_manifest.json"
        manifest_path.write_text(json.dumps(self.manifest), encoding="utf-8")
        out_dir = self.tmp / "cli_out"
        (self.tmp / "stock_outer.bin").write_bytes(w["stock_outer"])
        (self.tmp / "stock_inner.bin").write_bytes(w["stock_inner"])
        with contextlib.redirect_stdout(io.StringIO()):
            rc = build_patch.main([
                "--manifest", str(manifest_path),
                "--stock-outer", str(self.tmp / "stock_outer.bin"),
                "--stock-inner", str(self.tmp / "stock_inner.bin"),
                "--out-dir", str(out_dir),
            ])
        self.assertEqual(rc, 0)
        self.assertEqual(
            (out_dir / "patched_elite.bin").read_bytes(), w["patched_inner"])
        self.assertEqual(
            (out_dir / "patched_update-2.6.0.50p6.bin").read_bytes(),
            w["patched_outer"])
        self.assertEqual(
            (out_dir / "patched_update.bin").read_bytes(), w["patched_outer"])
        self.assertTrue((out_dir / "handler" / "fdb_tlv_get.bin").is_file())
        self.assertTrue((out_dir / "handler" / "port_name_tlv.bin").is_file())
        self.assertTrue(
            (out_dir / "handler" / "port_name_set_tlv.bin").is_file())
        self.assertTrue(
            (out_dir / "handler" / "nsdp_auth_guard.bin").is_file())
        self.assertTrue(
            (out_dir / "handler" / "nsdp_parser_guard.bin").is_file())

    def test_build_patch_rejects_bad_inputs(self):
        w = self.world
        bad = bytearray(w["stock_outer"])
        bad[-1] ^= 1
        with self.assertRaises(fwimage.FirmwareError):
            build_patch.build_patch(
                bytes(bad), w["stock_inner"], w["handler"], self.manifest,
                port_name_handler=w["port_name_handler"],
                port_name_set_handler=w["port_name_set_handler"],
                auth_v2_guard=w["auth_v2_guard"],
                nsdp_parser_guard=w["nsdp_parser_guard"])
        bad_inner = bytearray(w["stock_inner"])
        bad_inner[0x200] ^= 1
        with self.assertRaises(fwimage.FirmwareError):
            build_patch.build_patch(
                w["stock_outer"], bytes(bad_inner), w["handler"],
                self.manifest,
                port_name_handler=w["port_name_handler"],
                port_name_set_handler=w["port_name_set_handler"],
                auth_v2_guard=w["auth_v2_guard"],
                nsdp_parser_guard=w["nsdp_parser_guard"])
        bad_handler = bytearray(w["handler"])
        bad_handler[0] ^= 1
        with self.assertRaises(fwimage.FirmwareError):
            build_patch.build_patch(
                w["stock_outer"], w["stock_inner"], bytes(bad_handler),
                self.manifest,
                port_name_handler=w["port_name_handler"],
                port_name_set_handler=w["port_name_set_handler"],
                auth_v2_guard=w["auth_v2_guard"],
                nsdp_parser_guard=w["nsdp_parser_guard"])
        bad_port_name_handler = bytearray(w["port_name_handler"])
        bad_port_name_handler[0] ^= 1
        with self.assertRaises(fwimage.FirmwareError):
            build_patch.build_patch(
                w["stock_outer"], w["stock_inner"], w["handler"],
                self.manifest,
                port_name_handler=bytes(bad_port_name_handler),
                port_name_set_handler=w["port_name_set_handler"],
                auth_v2_guard=w["auth_v2_guard"],
                nsdp_parser_guard=w["nsdp_parser_guard"])
        bad_port_name_set_handler = bytearray(w["port_name_set_handler"])
        bad_port_name_set_handler[0] ^= 1
        with self.assertRaises(fwimage.FirmwareError):
            build_patch.build_patch(
                w["stock_outer"], w["stock_inner"], w["handler"],
                self.manifest,
                port_name_handler=w["port_name_handler"],
                port_name_set_handler=bytes(bad_port_name_set_handler),
                auth_v2_guard=w["auth_v2_guard"],
                nsdp_parser_guard=w["nsdp_parser_guard"])
        bad_auth_guard = bytearray(w["auth_v2_guard"])
        bad_auth_guard[0] ^= 1
        with self.assertRaises(fwimage.FirmwareError):
            build_patch.build_patch(
                w["stock_outer"], w["stock_inner"], w["handler"],
                self.manifest,
                port_name_handler=w["port_name_handler"],
                port_name_set_handler=w["port_name_set_handler"],
                auth_v2_guard=bytes(bad_auth_guard),
                nsdp_parser_guard=w["nsdp_parser_guard"])
        bad_parser_guard = bytearray(w["nsdp_parser_guard"])
        bad_parser_guard[0] ^= 1
        with self.assertRaises(fwimage.FirmwareError):
            build_patch.build_patch(
                w["stock_outer"], w["stock_inner"], w["handler"],
                self.manifest,
                port_name_handler=w["port_name_handler"],
                port_name_set_handler=w["port_name_set_handler"],
                auth_v2_guard=w["auth_v2_guard"],
                nsdp_parser_guard=bytes(bad_parser_guard))
        wrong_expected = copy.deepcopy(self.manifest)
        wrong_expected["patched_update_sha256"] = "0" * 64
        with self.assertRaises(fwimage.FirmwareError):
            build_patch.build_patch(
                w["stock_outer"], w["stock_inner"], w["handler"],
                wrong_expected,
                port_name_handler=w["port_name_handler"],
                port_name_set_handler=w["port_name_set_handler"],
                auth_v2_guard=w["auth_v2_guard"],
                nsdp_parser_guard=w["nsdp_parser_guard"])
        with self.assertRaises(fwimage.FirmwareError):
            build_patch.build_patch(
                w["stock_outer"], w["stock_inner"], w["handler"],
                self.manifest)

    def test_verifier_accepts_synthetic_world(self):
        w = self.world
        v = verify_patch.Verifier(verbose=False)
        verify_patch.verify_all(
            w["stock_outer"], w["stock_inner"], w["patched_inner"],
            w["patched_outer"], w["handler"], w["expected"], v=v,
            run_emulation=False,
            port_name_handler=w["port_name_handler"],
            port_name_set_handler=w["port_name_set_handler"],
            auth_v2_guard=w["auth_v2_guard"],
            nsdp_parser_guard=w["nsdp_parser_guard"])
        self.assertGreater(v.pass_count, 100)

    def test_verifier_rejects_tampering(self):
        w = self.world
        exp = copy.deepcopy(w["expected"])
        # Tampered stock outer hash/header.
        bad_stock = bytearray(w["stock_outer"])
        bad_stock[-1] ^= 1
        with self.assertRaises(verify_patch.VerificationError):
            verify_patch.verify_all(
                bytes(bad_stock), w["stock_inner"], w["patched_inner"],
                w["patched_outer"], w["handler"], exp,
                v=verify_patch.Verifier(verbose=False), run_emulation=False,
                port_name_handler=w["port_name_handler"],
                port_name_set_handler=w["port_name_set_handler"],
                auth_v2_guard=w["auth_v2_guard"],
                nsdp_parser_guard=w["nsdp_parser_guard"])

        # Tampered patched inner handler with recomputed header and updated
        # expected inner hash: still rejected (handler embedded mismatch).
        handler_off = fwimage.mconst(self.manifest, "handler_offset")
        bad_inner = bytearray(w["patched_inner"])
        bad_inner[handler_off + 8] ^= 1
        fwimage.update_image_header(bad_inner)
        exp2 = copy.deepcopy(exp)
        exp2["patched_inner_sha256"] = fwimage.sha256_bytes(bytes(bad_inner))
        with self.assertRaises(verify_patch.VerificationError):
            verify_patch.verify_all(
                w["stock_outer"], w["stock_inner"], bytes(bad_inner),
                w["patched_outer"], w["handler"], exp2,
                v=verify_patch.Verifier(verbose=False), run_emulation=False,
                port_name_handler=w["port_name_handler"],
                port_name_set_handler=w["port_name_set_handler"],
                auth_v2_guard=w["auth_v2_guard"],
                nsdp_parser_guard=w["nsdp_parser_guard"])

        # Tampered outer version with recomputed header and updated expected
        # outer hash: still rejected by version check.
        bad_outer = bytearray(w["patched_outer"])
        bad_outer[0x10:0x30] = b"2.6.0.50p7".ljust(0x20, b"\x00")
        fwimage.update_image_header(
            bad_outer,
            max_payload_len=fwimage.mconst(
                self.manifest, "max_outer_image_length"))
        exp3 = copy.deepcopy(exp)
        exp3["patched_update_sha256"] = fwimage.sha256_bytes(bytes(bad_outer))
        with self.assertRaises(verify_patch.VerificationError):
            verify_patch.verify_all(
                w["stock_outer"], w["stock_inner"], w["patched_inner"],
                bytes(bad_outer), w["handler"], exp3,
                v=verify_patch.Verifier(verbose=False), run_emulation=False,
                port_name_handler=w["port_name_handler"],
                port_name_set_handler=w["port_name_set_handler"],
                auth_v2_guard=w["auth_v2_guard"],
                nsdp_parser_guard=w["nsdp_parser_guard"])

        # Tampered descriptor (write flag changed) with recomputed header.
        desc_off = fwimage.mconst(self.manifest, "descriptor_offset")
        bad_desc_inner = bytearray(w["patched_inner"])
        bad_desc_inner[desc_off + 4] = 0x02
        fwimage.update_image_header(bad_desc_inner)
        exp4 = copy.deepcopy(exp)
        exp4["patched_inner_sha256"] = fwimage.sha256_bytes(
            bytes(bad_desc_inner))
        with self.assertRaises(verify_patch.VerificationError):
            verify_patch.verify_all(
                w["stock_outer"], w["stock_inner"], bytes(bad_desc_inner),
                w["patched_outer"], w["handler"], exp4,
                v=verify_patch.Verifier(verbose=False), run_emulation=False,
                port_name_handler=w["port_name_handler"],
                port_name_set_handler=w["port_name_set_handler"],
                auth_v2_guard=w["auth_v2_guard"],
                nsdp_parser_guard=w["nsdp_parser_guard"])

        # Tampered auth-v2 descriptor (guard handler changed) with recomputed
        # header.
        auth_desc_off = fwimage.mconst(
            self.manifest, "auth_v2_descriptor_offset")
        bad_auth_desc_inner = bytearray(w["patched_inner"])
        bad_auth_desc_inner[auth_desc_off + 12] ^= 1
        fwimage.update_image_header(bad_auth_desc_inner)
        exp_auth_desc = copy.deepcopy(exp)
        exp_auth_desc["patched_inner_sha256"] = fwimage.sha256_bytes(
            bytes(bad_auth_desc_inner))
        with self.assertRaises(verify_patch.VerificationError):
            verify_patch.verify_all(
                w["stock_outer"], w["stock_inner"],
                bytes(bad_auth_desc_inner), w["patched_outer"],
                w["handler"], exp_auth_desc,
                v=verify_patch.Verifier(verbose=False), run_emulation=False,
                port_name_handler=w["port_name_handler"],
                port_name_set_handler=w["port_name_set_handler"],
                auth_v2_guard=w["auth_v2_guard"],
                nsdp_parser_guard=w["nsdp_parser_guard"])

        # Tampered NSDP parser patch site with recomputed header.
        header_patch_off = fwimage.mconst(
            self.manifest, "nsdp_parse_header_patch_offset")
        bad_parser_inner = bytearray(w["patched_inner"])
        bad_parser_inner[header_patch_off] ^= 1
        fwimage.update_image_header(bad_parser_inner)
        exp_parser = copy.deepcopy(exp)
        exp_parser["patched_inner_sha256"] = fwimage.sha256_bytes(
            bytes(bad_parser_inner))
        with self.assertRaises(verify_patch.VerificationError):
            verify_patch.verify_all(
                w["stock_outer"], w["stock_inner"],
                bytes(bad_parser_inner), w["patched_outer"],
                w["handler"], exp_parser,
                v=verify_patch.Verifier(verbose=False), run_emulation=False,
                port_name_handler=w["port_name_handler"],
                port_name_set_handler=w["port_name_set_handler"],
                auth_v2_guard=w["auth_v2_guard"],
                nsdp_parser_guard=w["nsdp_parser_guard"])

        # Tampered p6 DHCP-mode branch patch site with recomputed header.
        dhcp_patch_off = fwimage.mconst(
            self.manifest, "nsdp_dhcp_auth_patch_offset")
        bad_dhcp_inner = bytearray(w["patched_inner"])
        bad_dhcp_inner[dhcp_patch_off] ^= 1
        fwimage.update_image_header(bad_dhcp_inner)
        exp_dhcp = copy.deepcopy(exp)
        exp_dhcp["patched_inner_sha256"] = fwimage.sha256_bytes(
            bytes(bad_dhcp_inner))
        with self.assertRaises(verify_patch.VerificationError):
            verify_patch.verify_all(
                w["stock_outer"], w["stock_inner"],
                bytes(bad_dhcp_inner), w["patched_outer"],
                w["handler"], exp_dhcp,
                v=verify_patch.Verifier(verbose=False), run_emulation=False,
                port_name_handler=w["port_name_handler"],
                port_name_set_handler=w["port_name_set_handler"],
                auth_v2_guard=w["auth_v2_guard"],
                nsdp_parser_guard=w["nsdp_parser_guard"])

        # Tampered port-name descriptor (flags changed) with recomputed
        # header.
        pn_desc_off = fwimage.mconst(
            self.manifest, "port_name_descriptor_offset")
        bad_pn_desc_inner = bytearray(w["patched_inner"])
        bad_pn_desc_inner[pn_desc_off + 4] = 0x01
        fwimage.update_image_header(bad_pn_desc_inner)
        exp5 = copy.deepcopy(exp)
        exp5["patched_inner_sha256"] = fwimage.sha256_bytes(
            bytes(bad_pn_desc_inner))
        with self.assertRaises(verify_patch.VerificationError):
            verify_patch.verify_all(
                w["stock_outer"], w["stock_inner"], bytes(bad_pn_desc_inner),
                w["patched_outer"], w["handler"], exp5,
                v=verify_patch.Verifier(verbose=False), run_emulation=False,
                port_name_handler=w["port_name_handler"],
                port_name_set_handler=w["port_name_set_handler"],
                auth_v2_guard=w["auth_v2_guard"],
                nsdp_parser_guard=w["nsdp_parser_guard"])

    def test_verifier_cli_rejects_tampered_file(self):
        w = self.world
        manifest_path = self.tmp / "cli_verify_manifest.json"
        manifest_path.write_text(json.dumps(self.manifest), encoding="utf-8")
        paths = self.tmp / "cli_verify"
        paths.mkdir(exist_ok=True)
        (paths / "stock_outer.bin").write_bytes(w["stock_outer"])
        (paths / "stock_inner.bin").write_bytes(w["stock_inner"])
        (paths / "patched_inner.bin").write_bytes(w["patched_inner"])
        bad_outer = bytearray(w["patched_outer"])
        bad_outer[0x10:0x30] = b"2.6.0.50p7".ljust(0x20, b"\x00")
        fwimage.update_image_header(
            bad_outer,
            max_payload_len=fwimage.mconst(
                self.manifest, "max_outer_image_length"))
        (paths / "patched_outer.bin").write_bytes(bytes(bad_outer))
        (paths / "handler.bin").write_bytes(w["handler"])
        (paths / "port_name_handler.bin").write_bytes(
            w["port_name_handler"])
        (paths / "port_name_set_handler.bin").write_bytes(
            w["port_name_set_handler"])
        (paths / "auth_v2_guard.bin").write_bytes(w["auth_v2_guard"])
        (paths / "nsdp_parser_guard.bin").write_bytes(
            w["nsdp_parser_guard"])
        proc = subprocess.run([
            sys.executable, str(sf.SCRIPTS_DIR / "verify_patch.py"),
            "--manifest", str(manifest_path),
            "--stock-outer", str(paths / "stock_outer.bin"),
            "--stock-inner", str(paths / "stock_inner.bin"),
            "--patched-inner", str(paths / "patched_inner.bin"),
            "--patched-outer", str(paths / "patched_outer.bin"),
            "--handler", str(paths / "handler.bin"),
            "--port-name-handler", str(paths / "port_name_handler.bin"),
            "--port-name-set-handler", str(
                paths / "port_name_set_handler.bin"),
            "--auth-v2-guard", str(paths / "auth_v2_guard.bin"),
            "--nsdp-parser-guard", str(paths / "nsdp_parser_guard.bin"),
            "--quiet",
        ], capture_output=True, text=True)
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("FAIL", proc.stderr)


if __name__ == "__main__":
    unittest.main()
