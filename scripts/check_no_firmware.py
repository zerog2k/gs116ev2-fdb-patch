#!/usr/bin/env python3
"""CI guard: reject tracked/selected firmware images and binary blobs.

Checks for:
  * forbidden firmware/binary file extensions
  * known stock/patched firmware SHA-256 hashes (from manifest + history)
  * large binary blobs
  * firmware/binary magic bytes (music_elite header, ELF, gzip, ZIP)

By default scans files tracked or untracked-but-not-ignored by git in the repo.
Optional positional paths scan specific files/directories instead.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent

FORBIDDEN_EXTENSIONS = {
    ".bin", ".zip", ".gz", ".elf", ".o", ".cfg",
    ".img", ".fw", ".hex", ".rom", ".srec", ".s19",
    ".tar", ".tgz", ".bz2", ".xz", ".7z", ".rar",
    ".exe", ".dll", ".so", ".a", ".pyc", ".pyo",
}

# Historical stock/patched image hashes (metadata only; no firmware bytes).
HISTORICAL_HASHES = {
    # Stock V2.6.0.50 zip / outer / inner
    "ef7d7a57f402571ec88e0bcd651ab642e7439117270202dffac546d09d5e17b8",
    "e319b4cb71be2a5abb808c5e553eac300939a3ea49b4f94a71279bda108bf592",
    "a16c24c7f7ac6f3ee290d8f949d3aa301de253cd10b232cf35b73ac9b75a2c10",
    # v1 / v2 / v3 patched images and handlers from development
    "17f91b48646fbe6118daf5aca5fea88eb299340cd8a54017d4740e9a2fcfedfd",
    "cd1c310a684883ff35006ccbf8b7564de7435187a5bfc1ec11a585fae21a272e",
    "0b6bdaa90f6b4c075363df29e8cdd0b36939b046c749c6d24c3188c1b38a807d",
    "2405702f8bce1f753be2c7fce2f7e443a43ad0db0aba94218b4fc7f60e77f7b1",
    "95932fc67565250114ae8e1972f44964ca579429d2269496878a1faa3aee42dc",
    "123f557ec19e175081b185ef42fad9e3daaa3eb86e7ae4ee0ceadd73a87e04c8",
    "0cdf2261fb87e97fc441a0c9aebebc241647d9a3092b18ee4367f3576a96f03a",
    "a96feac7ed4ac7c0899c5e6f0b5ec8d74313bab3745a01aa75f87fdfbb858097",
    "bc76a87ce10580b8423f59d6d4ab89ff7981f51ac794c83aba4c5519915f9a88",
    # p2 auth-v2 patched images and handler
    "0503ba2d8b9133b346061153c7044f53c878fa014ee282b97c9d4f68ff5a8134",
    "be80aedaeff5964c0726b2947c8d28de6343ef8b461476771c52115eae975137",
    "517b106c066eb99a8fea455e38c32c1eeb903393fb6b754c7c7bb31040aa4638",
    "b4656f25d19a885e685ab761c08275be866d839e3baf86050a7dec62f22434c3",
    "b255783c08c09e0c8d2f2525a1fd426778bc7da77873f57242b63fab0f0518f3",
    # p3 port-name TLV 0xB000 patched images and handler
    "482d8eeaecd52390d82c38ef9de0a6d2ac00e87dccf5c655a62e7e554a60fb56",
    "b9dda89614809d262fcb2f108c18dc4e847cde35a57ad96a6494e4b796eb44a0",
    "3bd1ecc99fd43000c5d4e0198e22153cd7afcd710d4527a148b1507a165d1419",
    # p4 port-name write patched images and handlers
    "905d37011bf88a29c73eada2ddc9534a48733fd186d851759288bb8c9134eba4",
    "070fa46a56df9bdcf8ac2d6956e9cc54190a768e7ba4f3bf63f14baa45658f7a",
    "7b7e535abaa1c5d89b21cb670981865f8e4abf55198c60369367674942f8e564",
    "77ca53a1f9fefcf25cdde495ba680af998f0d1ec8a0505943f0dbad55a292ae2",
    # p5 auth-v2/parser hardening patched images and handlers
    "1fa7b5b12cd750b83c660be903e6de044a11b380746bd71cc2223ff96eb55a4f",
    "1ea6fec648d62a85317c6698eff8fdd904e166f3ddfec78a1c77c850e91fa0a2",
    "9a80d8b91bf46905b00086a9e87ef7aa071491d4f9679e88124b857dcd6b6ea6",
    "3727d7960c7a219f9046167f0a42b380571aa93605c16517e949e0da59fecfae",
    "2c2463d11de0e085fe8115af817e3090207ecbe74511017b11082e222b16a309",
    # p5 final parser guard (header check on every TLV)
    "d0bbfda50f15a203068f843f3f56195431cc11508a2c31d66435946a31e12056",
    "9b7f977f0e8a9cd2ed1fac7a0c7156d4187d0c4ced7c81d072c7a4c19e8f3095",
    "d436f1b59206a7ec8e3fdb9e65dfe125b42684b59cd8b3bcabc9fc72079523b6",
    # p6 CVE-2020-35226 lone DHCP-mode write auth bypass fix
    "164a630abea516d4c59b8730df2525a58370df751d3b51ed29c2ef7a51848289",
    "916f720b304e25856a90e012de3b6a16534d82add93559fba03cb1f53487dd6a",
}

FORBIDDEN_MAGIC = (
    (b"music_elite", "music_elite firmware header magic"),
    (b"\x7fELF", "ELF magic"),
    (b"\x1f\x8b\x08", "gzip magic"),
    (b"PK\x03\x04", "ZIP magic"),
)

BINARY_BLOB_LIMIT = 64 * 1024
MAX_ANY_FILE_SIZE = 2 * 1024 * 1024
TEXT_SAMPLE = 8192


def load_known_hashes(repo: Path, manifest_path: Path | None = None) -> set[str]:
    known = set(HISTORICAL_HASHES)
    path = manifest_path or (repo / "firmware" / "manifest.json")
    if path.is_file():
        try:
            manifest = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            manifest = {}
        for key, value in manifest.items():
            if key.endswith("_sha256") and isinstance(value, str):
                known.add(value.lower())
    return known


def looks_binary_prefix(prefix: bytes) -> bool:
    if b"\x00" in prefix:
        return True
    if not prefix:
        return False
    try:
        prefix.decode("utf-8")
        return False
    except UnicodeDecodeError:
        control = sum(1 for b in prefix if b < 0x09 or 0x0E <= b < 0x20)
        return control > len(prefix) * 0.10


def list_repo_files(repo: Path) -> list[Path]:
    try:
        proc = subprocess.run(
            ["git", "-C", str(repo), "ls-files", "-z", "--cached",
             "--others", "--exclude-standard"],
            check=True, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        names = [n for n in proc.stdout.decode("utf-8", "surrogateescape").split("\0")
                 if n]
        return [repo / n for n in names if (repo / n).is_file()]
    except (OSError, subprocess.CalledProcessError):
        pass
    out: list[Path] = []
    skip = {".git", "__pycache__", "build", "cache", "dist", "out"}
    for dirpath, dirnames, filenames in os.walk(repo):
        dirnames[:] = sorted(d for d in dirnames if d not in skip)
        for name in sorted(filenames):
            out.append(Path(dirpath) / name)
    return out


def collect_selected(paths: list[str], base: Path | None = None) -> list[Path]:
    out: list[Path] = []
    skip_names = {".git", "__pycache__"}
    for raw in paths:
        p = Path(raw).expanduser()
        if not p.is_absolute() and base is not None:
            p = base / p
        if p.is_file():
            out.append(p)
        elif p.is_dir():
            for dirpath, dirnames, filenames in os.walk(p):
                dirnames[:] = sorted(
                    d for d in dirnames if d not in skip_names)
                for name in sorted(filenames):
                    out.append(Path(dirpath) / name)
        else:
            out.append(p)
    return out


def check_file(path: Path, repo: Path, known_hashes: set[str]) -> list[str]:
    issues: list[str] = []
    try:
        display = str(path.resolve().relative_to(repo.resolve()))
    except ValueError:
        display = str(path)
    if not path.is_file():
        return [f"{display}: path does not exist"]
    suffix = path.suffix.lower()
    if suffix in FORBIDDEN_EXTENSIONS:
        issues.append(
            f"{display}: forbidden firmware/binary extension '{suffix}'")
    try:
        size = path.stat().st_size
    except OSError as exc:
        return [f"{display}: cannot stat: {exc}"]
    if size > MAX_ANY_FILE_SIZE:
        issues.append(
            f"{display}: file too large ({size} bytes > {MAX_ANY_FILE_SIZE})")
    try:
        data = path.read_bytes()
    except OSError as exc:
        issues.append(f"{display}: cannot read: {exc}")
        return issues
    digest = hashlib.sha256(data).hexdigest()
    if digest in known_hashes:
        issues.append(
            f"{display}: SHA-256 matches known firmware/patched image hash "
            f"{digest}")
    binary = looks_binary_prefix(data[:TEXT_SAMPLE])
    if binary and size > BINARY_BLOB_LIMIT:
        issues.append(
            f"{display}: large binary blob ({size} bytes > "
            f"{BINARY_BLOB_LIMIT})")
    for magic, label in FORBIDDEN_MAGIC:
        if data.startswith(magic):
            issues.append(f"{display}: {label} at offset 0")
    if b"music_elite\x00" in data or b"music_elite" in data[:16]:
        if not any("music_elite" in issue for issue in issues):
            issues.append(f"{display}: {FORBIDDEN_MAGIC[0][1]}")
    return issues


def check_paths(files: list[Path], repo: Path,
                known_hashes: set[str]) -> tuple[list[str], int]:
    all_issues: list[str] = []
    for path in files:
        all_issues.extend(check_file(path, repo, known_hashes))
    return all_issues, len(files)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--repo", default=str(REPO_ROOT),
        help="repository root (default: this repository)")
    parser.add_argument(
        "--manifest",
        help="manifest path for known SHA-256 hashes (default: "
             "<repo>/firmware/manifest.json)")
    parser.add_argument(
        "--list-files", action="store_true",
        help="print scanned files before checking")
    parser.add_argument("paths", nargs="*",
                        help="optional explicit files/directories to scan")
    args = parser.parse_args(argv)

    repo = Path(args.repo).resolve()
    known = load_known_hashes(
        repo, Path(args.manifest) if args.manifest else None)
    files = (collect_selected(args.paths, repo) if args.paths
             else list_repo_files(repo))
    if args.list_files:
        for p in files:
            print(p)
    issues, count = check_paths(files, repo, known)
    if issues:
        for issue in issues:
            print(f"FAIL: {issue}", file=sys.stderr)
        print(f"FAIL: {len(issues)} forbidden file(s) detected", file=sys.stderr)
        return 1
    print(f"PASS: no forbidden firmware/binary files found "
          f"({count} file(s) scanned)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
