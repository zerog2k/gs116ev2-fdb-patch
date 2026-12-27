#!/usr/bin/env python3
"""Synthetic tests for the check_no_firmware.py CI guard."""
from __future__ import annotations

import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import synthetic_fixture as sf

SCRIPT = sf.SCRIPTS_DIR / "check_no_firmware.py"


def run_guard(repo: Path, *args: str):
    return subprocess.run(
        [sys.executable, str(SCRIPT), "--repo", str(repo), *args],
        capture_output=True, text=True)


class GuardTests(unittest.TestCase):
    def test_clean_repository_passes(self):
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            (repo / "README.md").write_text("# clean\n", encoding="utf-8")
            (repo / "firmware").mkdir()
            (repo / "firmware" / "manifest.json").write_text(
                json.dumps({"outer_bin_sha256": "0" * 64}), encoding="utf-8")
            proc = run_guard(repo)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertIn("PASS", proc.stdout)

    def test_forbidden_extension_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            (repo / "data.bin").write_bytes(b"not firmware bytes")
            proc = run_guard(repo)
            self.assertEqual(proc.returncode, 1)
            self.assertIn("forbidden firmware/binary extension", proc.stderr)

    def test_firmware_magic_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            (repo / "hidden.dat").write_bytes(
                b"music_elite\x00" + b"\x00" * 32)
            proc = run_guard(repo)
            self.assertEqual(proc.returncode, 1)
            self.assertIn("music_elite", proc.stderr)

    def test_gzip_and_elf_magic_rejected(self):
        for name, magic in [
            ("payload.dat", b"\x1f\x8b\x08\x08" + b"\x00" * 32),
            ("code.dat", b"\x7fELF" + b"\x00" * 32),
            ("archive.dat", b"PK\x03\x04" + b"\x00" * 32),
        ]:
            with self.subTest(name=name), tempfile.TemporaryDirectory() as td:
                repo = Path(td)
                (repo / name).write_bytes(magic)
                proc = run_guard(repo)
                self.assertEqual(proc.returncode, 1)
                self.assertIn("magic", proc.stderr)

    def test_large_binary_blob_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            (repo / "blob.dat").write_bytes(b"\x00" * (70 * 1024))
            proc = run_guard(repo)
            self.assertEqual(proc.returncode, 1)
            self.assertIn("large binary blob", proc.stderr)

    def test_known_firmware_hash_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            dummy = b"placeholder firmware-like content for hash test"
            (repo / "renamed.txt").write_bytes(dummy)
            (repo / "firmware").mkdir()
            (repo / "firmware" / "manifest.json").write_text(
                json.dumps({"outer_bin_sha256":
                            hashlib.sha256(dummy).hexdigest()}),
                encoding="utf-8")
            proc = run_guard(repo)
            self.assertEqual(proc.returncode, 1)
            self.assertIn("known firmware/patched image hash", proc.stderr)

    def test_ignored_generated_dir_and_selected_paths(self):
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            (repo / "README.md").write_text("clean\n", encoding="utf-8")
            (repo / "build").mkdir()
            (repo / "build" / "generated.bin").write_bytes(b"ignored")
            proc = run_guard(repo)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            proc = run_guard(repo, "build/generated.bin")
            self.assertEqual(proc.returncode, 1)
            self.assertIn("forbidden firmware/binary extension", proc.stderr)

    def test_current_repo_guard_passes(self):
        proc = subprocess.run(
            [sys.executable, str(SCRIPT)],
            cwd=str(sf.REPO_ROOT), capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("PASS", proc.stdout)


if __name__ == "__main__":
    unittest.main()
