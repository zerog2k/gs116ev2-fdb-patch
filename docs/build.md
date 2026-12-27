# Building and verifying the patched firmware

Related: [architecture/format](firmware-format.md) ·
[patching guide](patching-guide.md) · [recovery](recovery.md) ·
[security and licensing](security-and-licensing.md)

## Reproducible environment

The reference build was prepared and verified on:

- **OS:** Ubuntu 24.04.5 LTS (x86-64)
- **Python:** 3.12.3, in a local virtual environment
- **MIPS cross toolchain:** `mips-linux-gnu-gcc` 12.4.0 (used only if a C helper
  is built; the handler itself is GNU assembler source)
- **GNU binutils for MIPS:** `mips-linux-gnu-as`, `ld`, `objcopy`, `nm`,
  `objdump` from GNU binutils 2.42

Install the system packages:

```sh
sudo apt-get update
sudo apt-get install -y \
  binutils-mips-linux-gnu \
  gcc-mips-linux-gnu \
  python3 \
  python3-venv \
  python3-pip \
  make \
  unzip \
  curl \
  ca-certificates
```

Check the versions:

```sh
. /etc/os-release && echo "$PRETTY_NAME"     # Ubuntu 24.04.5 LTS
python3 --version                            # Python 3.12.3
mips-linux-gnu-gcc --version                 # 12.4.0
mips-linux-gnu-as --version                  # 2.42
mips-linux-gnu-ld --version                  # 2.42
mips-linux-gnu-objcopy --version             # 2.42
```

Create and populate the virtual environment:

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements-dev.txt   # full test + live tooling
# minimal build/verify: python -m pip install -r requirements.txt
```

`requirements.txt` pins the core build/verification packages, and
`requirements-dev.txt` includes it plus test/live helpers:

```text
# requirements.txt
capstone==6.0.0a11
unicorn==2.1.4

# requirements-dev.txt (-r requirements.txt plus)
keystone-engine==0.9.2
pwntools==4.15.1
pyserial==3.5
requests==2.34.2
```

### What each component is used for

| Component | Used for |
|---|---|
| `binutils-mips-linux-gnu` (`as`, `ld`, `objcopy`, `nm`, `objdump`) | Assemble/link the MIPS32 big-endian handler at its fixed virtual address; trim and inspect the flat `.text`; verify no relocations/unexpected padding |
| `gcc-mips-linux-gnu` | Cross-toolchain availability/version pin for MIPS builds and compatibility checks |
| `python3` + venv | Build, extraction, patch-rebuild, verification, and test scripts |
| `make`, `unzip`, `curl`, `ca-certificates` | Top-level workflows, extracting the official zip, and downloading it over verified TLS |
| `capstone==6.0.0a11` | Disassemble the handler and verify instruction count/addresses/branch targets/ABI |
| `unicorn==2.1.4` | Emulate the handler with synthetic auth (`0xc0045764`) and `fdb_mac_getnext` stubs to test auth-v2 ABI/errors, paging, filters, fallback, and register/stack preservation |
| `keystone-engine==0.9.2` | Assemble small MIPS snippets for synthetic/emulation tests |
| `pwntools==4.15.1` | MIPS ELF/binary helpers in tests and verification tooling |
| `pyserial==3.5` | Optional live UART console/CLI helpers (see [live-testing.md](live-testing.md)) |
| `requests==2.34.2` | Optional stock web login/upgrade helpers (multipart upload; see [live-testing.md](live-testing.md)) |

The offline production build needs only Python 3.12 stdlib plus the MIPS
binutils; the Python packages are needed for disassembly/emulation tests and
optional live tooling.

## No firmware in the repository

Never commit Netgear firmware, extracted `elite.bin`, generated gzip/outer
images, flash dumps, config backups, console logs, or web sessions.
`firmware/manifest.json` stores only the official URL, metadata, and pinned
SHA-256 hashes; `scripts/fetch_firmware.py` downloads to a local cache and
verifies hashes; `scripts/check_no_firmware.py` (`make guard`) guards against
accidental binary commits. See
[security-and-licensing.md](security-and-licensing.md).

## Make targets

Run from the repository root with the virtual environment active. Makefile
variables: `PYTHON` (default `python3`), `FIRMWARE` (local official ZIP),
`OUT_DIR` (default `build`).

| Target | Purpose | Expected result |
|---|---|---|
| `make help` | List available targets and variables | Usage text |
| `make fetch` | Download the official V2.6.0.50 ZIP into `build/cache/`, verify pinned hashes against `firmware/manifest.json`, extract the stock outer image to `build/JGS516PE_GS116Ev2_V2.6.0.50.bin`; pass `FIRMWARE=/path/to.zip` to avoid network | Verified stock outer image in `build/` |
| `make extract` | Validate the stock outer image and extract/verify the inner image | Writes `build/elite.bin` (1,460,732 bytes, pinned hash verified) |
| `make build` | Assemble the handler, patch descriptor entry 20, append the handler, rebuild inner and outer headers/gzip into `build/` | Prints handler/inner/outer sizes and hashes; writes `build/handler/fdb_tlv_get.bin`, `build/patched_elite.bin`, `build/patched_update-2.6.0.50p2.bin`, and a generic copy `build/patched_update.bin` |
| `make verify` | Run offline verification of headers, HMACs, checksums, gzip round-trip, descriptor bytes, handler disassembly, and Unicorn behavior | Individual `PASS` checks followed by an `ALL ... CHECKS PASSED` summary (the reference verifier runs 1123 checks) |
| `make test` | Run synthetic unit tests only (no stock firmware/network required): `python3 -m unittest discover -s tests -v` | Tests pass; suitable for CI |
| `make integration` | Run `fetch extract build verify` against the real stock V2.6.0.50 image; accepts `FIRMWARE=/path/to/official.zip` for offline input | End-to-end build/verification result |
| `make guard` | Run `scripts/check_no_firmware.py` to fail if firmware/binary artifacts are tracked/staged | Passes with no prohibited files |
| `make clean` | Remove generated `build/`, `cache/`, `dist/`, `out/` directories (never tracked) | Working tree clean of generated binaries |

Reference outputs with the current 760-byte (`0x2f8`) auth-v2 handler and
stock V2.6.0.50 input (hashes pinned in `firmware/manifest.json`):

| Output | Size | SHA-256 |
|---|---:|---|
| `build/handler/fdb_tlv_get.bin` | 760 bytes | `517b106c066eb99a8fea455e38c32c1eeb903393fb6b754c7c7bb31040aa4638` |
| `build/patched_elite.bin` | 1,461,496 bytes (`0x164cf8`) | `0503ba2d8b9133b346061153c7044f53c878fa014ee282b97c9d4f68ff5a8134` |
| `build/patched_update-2.6.0.50p2.bin` (and `build/patched_update.bin`) | 383,337 bytes (`0x5d969`) | `be80aedaeff5964c0726b2947c8d28de6343ef8b461476771c52115eae975137` |

The outer image version is `2.6.0.50p2` (the reference source tests used the
unversioned `2.6.0.50` outer hash; this repository changes the outer header
version to the final custom version), and fits the `0xc0000` image partition
(`image_length <= 0xbff00`). The p2 handler requires a 10-byte request (u16
start + 8-byte auth-v2 token) and calls firmware auth handler `0xc0045764`.

The outer build is deterministic: gzip uses raw deflate level 9, fixed header
`1f 8b 08 08`, mtime `0x64522593`, XFL `0x00`, OS `0x03`, and filename
`elite.bin`; inner and outer headers are recomputed from the exact payload.
Repeated builds with the same inputs/toolchain must produce identical hashes.
The build script verifies all three output hashes against
`firmware/manifest.json` and fails on any mismatch.

## Offline `--firmware` usage

If the build host has no network access, download the official zip on another
machine and pass it to the fetch script; the pinned SHA-256 is still enforced
and a mismatch is refused. No firmware is copied into git.

```sh
make fetch FIRMWARE=/path/to/JGS516PE_GS116Ev2_V2.6.0.50.zip
make extract
make build
make verify
```

Or through the integration target:

```sh
make integration FIRMWARE=/path/to/JGS516PE_GS116Ev2_V2.6.0.50.zip
```

The equivalent script invocation is:

```sh
python3 scripts/fetch_firmware.py \
  --firmware /path/to/JGS516PE_GS116Ev2_V2.6.0.50.zip
python3 scripts/extract_image.py
python3 scripts/build_patch.py
python3 scripts/verify_patch.py
```

`--firmware` accepts a local copy of the official stock `.zip` or an extracted
official outer `.bin`; the manifest hashes of the zip (if present), outer
image, and extracted inner `elite.bin` are checked before any build step.
`--output` overrides the extracted outer path (default `build/<zip_member>`);
`--cache-dir` defaults to `build/cache/` and must stay under `build/`. After
fetching/extracting, `make build` and `make verify` need no network access.

## Manual build sequence (equivalent to `make build`)

```sh
python3 scripts/build_patch.py    # rebuilds handler from src/ +
                                  # rebuilds inner/outer from build/ inputs
python3 scripts/verify_patch.py
# optional standalone handler build:
sh scripts/build_handler.sh /tmp/out/fdb_tlv_get.bin
```

`scripts/build_handler.sh [OUTPUT_BIN]` defaults to
`build/handler/fdb_tlv_get.bin` (relative to repo root) and writes its
intermediates (`.o`, `.elf`, `.objdump.txt`) next to that file.
`scripts/build_patch.py` rebuilds the handler from `src/fdb_tlv_get.S` into
`build/handler/fdb_tlv_get.bin` and accepts `--out-dir`, `--stock-outer`, and
`--stock-inner` overrides.

Script names and target wrappers are described in the repository layout; the
canonical entry point is `make integration` (or `make fetch && make extract &&
make build && make verify`). For the exact firmware header formulas and patch
locations used by these scripts, see [firmware-format.md](firmware-format.md)
and [patching-guide.md](patching-guide.md).
