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
| `unicorn==2.1.4` | Emulate the handlers with synthetic auth guard/stock auth stubs, `fdb_mac_getnext`, port-count, config-read and config-write stubs to test auth-v2 guard lengths/sentinel/counter behavior, guard+stock-auth integration, parser guard bounds/wrap, paging, filters, fallback, port-name get/set, and register/stack preservation |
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
| `make build` | Assemble all five handlers, patch descriptor entries 20, 21, and 23 (entry 21 read+write; entry 23 auth-v2 set handler -> guard), patch parser sites `0x43754`/`0x43848`/`0x4384c`, patch stock write-parser DHCP-mode branch site `0x43d3c` (`14620027` -> `10000027`, CVE-2020-35226), append handlers with zero gaps, rebuild inner and outer headers/gzip into `build/` | Prints handler/inner/outer sizes and hashes; writes `build/handler/fdb_tlv_get.bin`, `build/handler/port_name_tlv.bin`, `build/handler/port_name_set_tlv.bin`, `build/handler/nsdp_auth_guard.bin`, `build/handler/nsdp_parser_guard.bin`, `build/patched_elite.bin`, `build/patched_update-2.6.0.50p6.bin`, and a generic copy `build/patched_update.bin` |
| `make verify` | Run offline verification of headers, HMACs, checksums, gzip round-trip, descriptor bytes, parser patch bytes, write-parser DHCP-mode branch bytes (`0x43d3c`), handler disassembly, and Unicorn behavior for all five handlers (including guard+stock auth integration and parser guard fragments) | Individual `PASS` checks followed by an `ALL ... CHECKS PASSED` summary (the reference verifier runs 1829 checks) |
| `make test` | Run synthetic unit tests only (no stock firmware/network required): `python3 -m unittest discover -s tests -v` | Tests pass; suitable for CI |
| `make integration` | Run `fetch extract build verify` against the real stock V2.6.0.50 image; accepts `FIRMWARE=/path/to/official.zip` for offline input | End-to-end build/verification result |
| `make guard` | Run `scripts/check_no_firmware.py` to fail if firmware/binary artifacts are tracked/staged | Passes with no prohibited files |
| `make clean` | Remove generated `build/`, `cache/`, `dist/`, `out/` directories (never tracked) | Working tree clean of generated binaries |

Reference outputs with the current 760-byte (`0x2f8`) FDB handler,
304-byte (`0x130`) port-name get handler, 500-byte (`0x1f4`) port-name set
handler, 120-byte (`0x78`) auth-v2 guard, 72-byte (`0x48`) parser guard, and
stock V2.6.0.50 input (hashes pinned in `firmware/manifest.json`):

| Output | Size | SHA-256 |
|---|---:|---|
| `build/handler/fdb_tlv_get.bin` | 760 bytes (`0x2f8`) | `9a80d8b91bf46905b00086a9e87ef7aa071491d4f9679e88124b857dcd6b6ea6` |
| `build/handler/port_name_tlv.bin` | 304 bytes (`0x130`) | `7b7e535abaa1c5d89b21cb670981865f8e4abf55198c60369367674942f8e564` |
| `build/handler/port_name_set_tlv.bin` | 500 bytes (`0x1f4`) | `77ca53a1f9fefcf25cdde495ba680af998f0d1ec8a0505943f0dbad55a292ae2` |
| `build/handler/nsdp_auth_guard.bin` | 120 bytes (`0x78`) | `3727d7960c7a219f9046167f0a42b380571aa93605c16517e949e0da59fecfae` |
| `build/handler/nsdp_parser_guard.bin` | 72 bytes (`0x48`) | `d436f1b59206a7ec8e3fdb9e65dfe125b42684b59cd8b3bcabc9fc72079523b6` |
| `build/patched_elite.bin` | 1,462,520 bytes (`0x1650f8`) | `164a630abea516d4c59b8730df2525a58370df751d3b51ed29c2ef7a51848289` |
| `build/patched_update-2.6.0.50p6.bin` (and `build/patched_update.bin`) | 383,841 bytes (`0x5db61`) | `916f720b304e25856a90e012de3b6a16534d82add93559fba03cb1f53487dd6a` |

The outer image version is `2.6.0.50p6`, and fits the `0xc0000` image
partition (`image_length <= 0xbff00`). The FDB handler (`0xc0164a00`) requires
a 10-byte request (u16 start + 8-byte auth-v2 token) and calls the p5/p6
auth-v2 guard at `0xc0165030`, which tail-jumps to stock auth `0xc0045764`
only after requiring token length 8 and a non-zero published expected token.
The port-name get handler (`0xc0164d00`, 304 bytes) reads config item 1039 via
`0xc004c8dc` and exposes one `0xB000` TLV per port. The port-name set handler
(`0xc0164e30`, 500 bytes) validates 1..64-byte `[port][name]` requests,
reads/writes config item 1039 via `0xc004c8dc` / `0xc004ca0c` (1536-byte full
writes), and skips writes for unchanged records. NSDP `0xB000` writes require
the stock auth-v2 TLV `0x001a` preamble earlier in the same set request;
descriptor entry 23 routes that TLV through the guard. Parser guards at
`0xc01650b0`/`0xc01650c4` bound TLV header/value parsing via three patched
stock sites (`0x43754`, `0x43848`, `0x4384c`). p6 patches the stock write
parser's lone DHCP-mode TLV `0x000b` branch at file offset `0x43d3c` from
`14620027` (`bne v1,v0,0xc0043ddc`) to `10000027`
(`beq zero,zero,0xc0043ddc`), forcing the lone write into the existing
rejection path (delay slot `24020006` sets `v0=6`, result `0x0600`) while
leaving authenticated TLV `0x001a` + `0x000b` writes intact (CVE-2020-35226,
no handler changes). p5 and p6 were live-tested on GS116Ev2 on 2026-12-29. On
p6, an unauthenticated lone `0x000b` write with the current DHCP mode (`0x00`)
returned result `0x0600` and DHCP mode remained `0x00`; a normal authenticated
TLV `0x0015` read succeeded. Error paths remain offline-verified (see
[live-testing.md](live-testing.md)).

The outer build is deterministic: gzip uses raw deflate level 9, fixed header
`1f 8b 08 08`, mtime `0x64522593`, XFL `0x00`, OS `0x03`, and filename
`elite.bin`; inner and outer headers are recomputed from the exact payload.
Repeated builds with the same inputs/toolchain must produce identical hashes.
The build script verifies all output hashes (five handlers, patched inner,
patched outer) against `firmware/manifest.json` and fails on any mismatch.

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

`scripts/build_handler.sh [OUTPUT_BIN] [SOURCE] [LINK_SCRIPT] [ENTRY]`
defaults to `build/handler/fdb_tlv_get.bin` / `src/fdb_tlv_get.S` /
`src/link.ld` / `fdb_tlv_get` and writes its intermediates (`.o`, `.elf`,
`.objdump.txt`) next to that file. The port-name get handler is built with
`src/port_name_tlv.S`, `src/port_name_link.ld`, and `port_name_tlv_get`; the
port-name set handler is built with `src/port_name_set_tlv.S`,
`src/port_name_set_link.ld`, and `port_name_tlv_set`; the auth-v2 guard is
built with `src/nsdp_auth_guard.S`, `src/nsdp_auth_guard_link.ld`, and
`nsdp_auth_v2_set`; the parser guard is built with `src/nsdp_parser_guard.S`,
`src/nsdp_parser_guard_link.ld`, and `nsdp_parser_guard`. `scripts/build_patch.py`
rebuilds all five handlers into `build/handler/` and accepts `--out-dir`,
`--stock-outer`, and `--stock-inner` overrides.

Script names and target wrappers are described in the repository layout; the
canonical entry point is `make integration` (or `make fetch && make extract &&
make build && make verify`). For the exact firmware header formulas and patch
locations used by these scripts, see [firmware-format.md](firmware-format.md)
and [patching-guide.md](patching-guide.md).
