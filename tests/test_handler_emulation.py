#!/usr/bin/env python3
"""Synthetic Unicorn tests for the TLV 0x0015 handler protocol behavior."""
from __future__ import annotations

import struct
import tempfile
import unittest
from pathlib import Path

import synthetic_fixture as sf

verify_patch = sf.verify_patch


def pack_record(iftype: int, ifid: int, vid: int, mac: bytes) -> bytes:
    return struct.pack(">BBH", iftype, ifid, vid) + mac


class HandlerEmulationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._td = tempfile.TemporaryDirectory(prefix="gs116-emu-")
        cls.tmp = Path(cls._td.name)
        cls.manifest = sf.fwimage.load_manifest()
        cls.handler, cls.build_stdout = sf.build_test_handler(
            cls.tmp / "fdb_tlv_get.bin")
        cls.handler_vaddr = sf.fwimage.mconst(cls.manifest, "handler_vaddr")
        cls.fdb_getnext = sf.fwimage.mconst(
            cls.manifest, "fdb_getnext_vaddr")
        cls.emu = verify_patch.HandlerEmulator(
            cls.handler, cls.handler_vaddr, cls.fdb_getnext)

    @classmethod
    def tearDownClass(cls):
        cls._td.cleanup()

    def assert_abi(self, r, req_len, start, token=verify_patch.AUTH_TOKEN):
        self.assertEqual(r["pc"], r["sentinel"])
        self.assertEqual(r["sp"], r["init_sp"])
        self.assertEqual(r["sregs"], r["init_sregs"])
        self.assertEqual(r["ra"], r["sentinel"])
        self.assertEqual(r["req"], struct.pack(">H", start) + token)
        self.assertEqual(r["guard"], b"\xaa" * 0x40)

    def parse_page(self, outbuf, outlen):
        nxt, count = struct.unpack(">HH", outbuf[:4])
        self.assertLessEqual(count, 6)
        self.assertEqual(outlen, 4 + 10 * count)
        self.assertEqual(outbuf[outlen:], b"\x00" * (64 - outlen))
        recs = [outbuf[4 + 10 * i:14 + 10 * i] for i in range(count)]
        return nxt, count, recs

    def test_port_ids_0_to_16_and_trunk_ids_0_to_8_paging(self):
        table = {}
        for i in range(0, 17):
            table[(1, i)] = [
                (1, i, 1000 + i, bytes([i, 0x10, 0x20, 0x30, 0x40, 0x50]))]
        for i in range(0, 9):
            table[(2, i)] = [
                (2, i, 2000 + i, bytes([0xA0 + i, 1, 2, 3, 4, 5]))]
        expected = self.emu.flatten(table)
        got = []
        start = 0
        seen_starts = []
        while True:
            r = self.emu.execute(10, start, {1: table, 0: {}})
            self.assert_abi(r, 10, start)
            self.assertEqual(r["v0"], 0)
            self.assertEqual(len(r["auth_calls"]), 1)
            self.assertEqual(r["auth_calls"][0][0], 8)
            self.assertTrue(r["auth_calls"][0][2])
            self.assertEqual(r["auth_calls"][0][1], verify_patch.AUTH_TOKEN)
            nxt, count, recs = self.parse_page(r["outbuf"], r["out_len"])
            got.extend(recs)
            seen_starts.append(start)
            self.assertTrue(all(c[4] == 1 for c in r["calls"]))
            if nxt == 0xFFFF:
                break
            start = nxt
        self.assertEqual(seen_starts, [0, 6, 12, 18, 24])
        self.assertEqual(len(got), 26)
        self.assertEqual(len(got), len(set(got)))
        self.assertEqual(got, [pack_record(*x) for x in expected])
        self.assertTrue(any(x[0] == 1 and x[1] == 0 for x in expected))
        self.assertTrue(any(x[0] == 1 and x[1] == 16 for x in expected))
        self.assertTrue(any(x[0] == 2 and x[1] == 0 for x in expected))
        self.assertTrue(any(x[0] == 2 and x[1] == 8 for x in expected))

    def test_flag1_to_flag0_fallback(self):
        flag0 = {
            (1, 0): [(1, 0, 10, bytes.fromhex("001122334455"))],
            (2, 8): [(2, 8, 20, bytes.fromhex("aabbccddeeff"))],
        }
        tables = {1: {}, 0: flag0}
        r = self.emu.execute(10, 0, tables)
        self.assert_abi(r, 10, 0)
        self.assertEqual(r["v0"], 0)
        nxt, count, recs = self.parse_page(r["outbuf"], r["out_len"])
        self.assertEqual(nxt, 0xFFFF)
        self.assertEqual(count, 2)
        self.assertEqual(recs, [
            pack_record(1, 0, 10, bytes.fromhex("001122334455")),
            pack_record(2, 8, 20, bytes.fromhex("aabbccddeeff")),
        ])
        expected_calls = self.emu.expected_trace(tables, 0)
        self.assertEqual(r["calls"], expected_calls)
        self.assertEqual(
            sum(1 for c in r["calls"] if c[4] == 0),
            sum(1 for c in expected_calls if c[4] == 0))
        self.assertGreater(sum(1 for c in r["calls"] if c[4] == 0), 26)
        self.assertTrue(all(c[4] == 1 for c in r["calls"][:26]))
        self.assertTrue(all(c[4] == 0 for c in r["calls"][26:]))

        # Empty in both tables -> empty terminal page, 26+26 probes.
        r = self.emu.execute(10, 0, {1: {}, 0: {}})
        self.assert_abi(r, 10, 0)
        self.assertEqual(r["v0"], 0)
        self.assertEqual(r["out_len"], 4)
        self.assertEqual(r["outbuf"], b"\xff\xff\x00\x00" + b"\x00" * 60)
        self.assertEqual(len(r["calls"]), 52)
        self.assertEqual(sum(1 for c in r["calls"] if c[4] == 1), 26)
        self.assertEqual(sum(1 for c in r["calls"] if c[4] == 0), 26)

    def test_flag1_present_never_falls_back_when_start_beyond_table(self):
        flag1 = {(1, 0): [
            (1, 0, 1, bytes.fromhex("020000000001")),
            (1, 0, 2, bytes.fromhex("020000000002")),
        ]}
        flag0 = {(1, 1): [(1, 1, 77, bytes.fromhex("020000000077"))]}
        tables = {1: flag1, 0: flag0}
        r = self.emu.execute(10, 5, tables)
        self.assert_abi(r, 10, 5)
        self.assertEqual(r["v0"], 0)
        self.assertEqual(r["out_len"], 4)
        self.assertEqual(r["outbuf"][:4], b"\xff\xff\x00\x00")
        self.assertTrue(r["calls"])
        self.assertTrue(all(c[4] == 1 for c in r["calls"]))
        self.assertNotIn(0, [c[4] for c in r["calls"]])

    def test_start_ffff_shortcut_still_requires_auth(self):
        tables = {1: {(1, 0): [
            (1, 0, 1, bytes.fromhex("020000000001"))]}, 0: {}}
        r = self.emu.execute(10, 0xFFFF, tables)
        self.assert_abi(r, 10, 0xFFFF)
        self.assertEqual(r["v0"], 0)
        self.assertEqual(r["out_len"], 4)
        self.assertEqual(r["outbuf"], b"\xff\xff\x00\x00" + b"\x00" * 60)
        self.assertEqual(r["calls"], [])
        self.assertEqual(len(r["auth_calls"]), 1)
        self.assertEqual(r["auth_calls"][0][0], 8)
        self.assertTrue(r["auth_calls"][0][2])
        self.assertEqual(r["auth_calls"][0][1], verify_patch.AUTH_TOKEN)

        # Wrong token / lockout must be returned before the start shortcut.
        for mode, code, token in (
            ("wrong", 0x0D, verify_patch.AUTH_WRONG_TOKEN),
            ("lockout", 0x0E, verify_patch.AUTH_TOKEN),
        ):
            r = self.emu.execute(10, 0xFFFF, tables, token=token,
                                 auth_mode=mode)
            self.assert_abi(r, 10, 0xFFFF, token)
            self.assertEqual(r["v0"], code)
            self.assertEqual(r["out_len"], 10)
            self.assertEqual(r["outbuf"], b"\x00" * 64)
            self.assertEqual(r["calls"], [])
            self.assertEqual(len(r["auth_calls"]), 1)
            self.assertEqual(r["auth_calls"][0][0], 8)
            self.assertEqual(r["auth_calls"][0][1], token)
            self.assertTrue(r["auth_calls"][0][2])

    def test_invalid_request_lengths(self):
        tables = {1: {(1, 0): [
            (1, 0, 1, bytes.fromhex("020000000001"))]}, 0: {}}
        for bad in (0, 1, 2, 3, 4, 8, 9, 11):
            with self.subTest(req_len=bad):
                r = self.emu.execute(bad, 0, tables)
                self.assert_abi(r, bad, 0)
                self.assertEqual(r["v0"], 2)
                self.assertEqual(r["out_len"], bad)
                self.assertEqual(r["outbuf"], b"\x00" * 64)
                self.assertEqual(r["calls"], [])
                self.assertEqual(r["auth_calls"], [])

    def test_auth_wrong_token_and_lockout(self):
        tables = {1: {(1, 0): [
            (1, 0, 1, bytes.fromhex("020000000001"))]}, 0: {}}
        for mode, code, token in (
            ("wrong", 0x0D, verify_patch.AUTH_WRONG_TOKEN),
            ("lockout", 0x0E, verify_patch.AUTH_TOKEN),
        ):
            for start in (0, 0xFFFF):
                with self.subTest(mode=mode, start=start):
                    r = self.emu.execute(10, start, tables, token=token,
                                         auth_mode=mode)
                    self.assert_abi(r, 10, start, token)
                    self.assertEqual(r["v0"], code)
                    self.assertEqual(r["out_len"], 10)
                    self.assertEqual(r["outbuf"], b"\x00" * 64)
                    self.assertEqual(r["calls"], [])
                    self.assertEqual(len(r["auth_calls"]), 1)
                    alen, atok, ptr_ok, _ = r["auth_calls"][0]
                    self.assertEqual(alen, 8)
                    self.assertEqual(atok, token)
                    self.assertTrue(ptr_ok)

    def test_page_boundaries_and_output_guard(self):
        for n in (1, 5, 6, 7, 12, 13):
            entries = [(1, 0, i + 1,
                        struct.pack(">I", i) + b"\x01\x02")
                       for i in range(n)]
            table = {(1, 0): entries}
            expected = [pack_record(*x) for x in entries]
            got = []
            start = 0
            pages = []
            while True:
                r = self.emu.execute(10, start, {1: table, 0: {}})
                self.assert_abi(r, 10, start)
                self.assertEqual(r["v0"], 0)
                nxt, count, recs = self.parse_page(
                    r["outbuf"], r["out_len"])
                self.assertLessEqual(r["out_len"], 64)
                got.extend(recs)
                pages.append((start, nxt, count, r["out_len"]))
                if nxt == 0xFFFF:
                    break
                self.assertEqual(nxt, start + 6)
                start = nxt
            self.assertEqual(got, expected)
            for _, _, count, outlen in pages[:-1]:
                self.assertEqual(count, 6)
                self.assertEqual(outlen, 64)
            self.assertEqual(pages[-1][2], n % 6 if n % 6 else min(n, 6))
            if n > 6 and n % 6 == 0:
                self.assertEqual(pages[-1][2], 6)

    def test_full_verifier_emulation_suite(self):
        v = verify_patch.Verifier(verbose=False)
        verify_patch.emulate_handler(
            v, self.handler, self.handler_vaddr, self.fdb_getnext)
        self.assertGreater(v.pass_count, 950)


if __name__ == "__main__":
    unittest.main()
