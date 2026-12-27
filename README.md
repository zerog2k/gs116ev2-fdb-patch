# GS116Ev2 firmware FDB patch

This repository builds a patched, stock-web-upgrade-compatible **V2.6.0.50p2**
firmware for the Netgear **GS116Ev2** switch. It adds a read-only NSDP TLV
`0x0015` that pages out the switch's raw MAC/FDB table (interface type,
interface id, VLAN id, MAC address) to network management tools such as
dragoman.

**Supported models:** Netgear **GS116Ev2** (live-tested) and **JGS516PE**. Netgear
distributes one `JGS516PE_GS116Ev2` firmware image, so JGS516PE is expected to be
firmware-identical to GS116Ev2 and uses the same `JGS516PE` outer product ID; however,
**this patch has not been tested on JGS516PE hardware**. Validate it on a JGS516PE before
relying on it there. In p2 the FDB TLV requires an 8-byte NSDP **auth-v2 token** (derived
from the most recent TLV `0x0017` salt, switch MAC, and NSDP password); stock
firmware still answers TLV `0x0015` as unsupported, and clients should fall
back to an empty `mac_table`.

The patch repurposes unused NSDP descriptor entry 20 (`0x0015`), adds a small
MIPS32 big-endian get handler at the end of the inner image, and rebuilds all
inner/outer image headers so the result is accepted by the stock web upgrade.
Stock firmware remains supported: a stock GS116Ev2 answers TLV `0x0015` with
"unsupported", and clients should fall back to an empty `mac_table`.

## No firmware redistribution

**This repository does not contain or redistribute Netgear firmware.** The
official Netgear V2.6.0.50 download is not committed, nor are extracted,
patched, recompressed, or dumped flash images. You must download the official
firmware yourself and keep all generated binaries in untracked `build/`/`cache/`
directories. Downloaded hashes are pinned and verified by the tooling.

See [docs/security-and-licensing.md](docs/security-and-licensing.md) for the
official URL, pinned hashes, licensing/security notes, and the rule against
committing serials, MACs, passwords, cookies, console logs, or config backups.

## Warning: bricking risk

Flashing modified firmware is unsupported by Netgear and can brick the switch.
Always make a full 4 MiB flash backup and have external SPI recovery available
before flashing (for example, a clip/programmer for the 8-pin SOIC flash).
UART access may require board rework: on the author's GS116Ev2 the PCB has
unpopulated sites for a UART-to-RS232 converter IC (likely a MAX3232), so
accessing the console may need SMD soldering skills. UART access is probably
not necessary for normal use; direct SPI flash programming is the more useful
experimentation/development capability. Do not flash an image built for a
different hardware revision or stock version. Read [docs/recovery.md](docs/recovery.md)
before touching a live switch.

## Quick facts

- Target models: Netgear GS116Ev2 (tested live) and JGS516PE (firmware-identical expected; **untested**) (product ID in image: `JGS516PE`, OEM `NETGEAR`)
- Stock base: V2.6.0.50 (outer image metadata; inner image is stock QCA `0.0.0.0`)
- Final custom version: **2.6.0.50p2** (10 characters; auth-required revision; p1 history retained in docs)
- Architecture: MIPS32 big-endian, o32 ABI, base `0xc0000000`, entry `0xc0000100`
- New interface: read-only NSDP TLV `0x0015`, 10-byte request
  (`u16 BE start` + 8-byte auth-v2 token), compact 10-byte records, 6 per page
- Patch location: NSDP descriptor entry 20 (`0xc00a4b60`), handler at `0xc0164a00`
- Stock fallback: TLV `0x0015` returns NSDP result `0x0300`; clients leave
  `mac_table` empty and keep reporting normally

## Quick start

Prerequisites and exact pinned toolchain/Python versions are in
[docs/build.md](docs/build.md).

```sh
# 1. Fetch the official Netgear V2.6.0.50 zip and verify pinned hashes.
make fetch

# Offline alternative (no download, local file still hash-verified):
# make fetch FIRMWARE=/path/to/JGS516PE_GS116Ev2_V2.6.0.50.zip
# or: python3 scripts/fetch_firmware.py --firmware /path/to/official.zip

# 2. Validate the stock outer image and extract build/elite.bin.
make extract

# 3. Build the handler and patched inner/outer images into build/.
make build

# 4. Run offline verification (headers, HMACs, gzip, handler emulation).
make verify

# Optional: run synthetic unit tests (no firmware required).
make test

# Or run fetch + extract + build + verify in one step:
# make integration
# make integration FIRMWARE=/path/to/official.zip
```

The uploadable outer image is
`build/patched_update-2.6.0.50p2.bin`. Before flashing, confirm that offline
verification passes and that the image hash matches the value printed by the
build/verification output.

### Upload via the stock web UI

1. Back up the switch's full 4 MiB flash and read [docs/recovery.md](docs/recovery.md).
2. Log in to the stock web UI at `http://<switch-ip>/`.
3. Go to **Maintenance → Firmware Upgrade**, choose the generated outer `.bin`,
   and submit. The page posts a multipart form to
   `/config/maintenance_firmware_upgrade.htm` with only the `UpdateSys` file
   part; the JavaScript disables the `UpdateSys_display` and `confirmOK` fields.
4. The switch writes the inactive image partition (A↔B), updates the control
   block to switch/decompress on the next boot, and reboots. A dropped HTTP
   connection is expected during reboot.
5. Verify the running version and TLV with NSDP; see
   [docs/live-testing.md](docs/live-testing.md) and
   [docs/protocol.md](docs/protocol.md).

See [docs/versioning.md](docs/versioning.md) for why the custom version is
`2.6.0.50p2` (auth-required revision) and how the outer header version is
displayed.

## Documentation

- [docs/build.md](docs/build.md) — reproducible Ubuntu 24.04 build environment,
  pinned Python dependencies, Make targets, outputs, and offline `--firmware`
  usage.
- [docs/firmware-format.md](docs/firmware-format.md) — flash partitions, word
  swap, headers, checksums/HMACs, gzip, loader/control-block selection, config
  containers, and upgrade validation.
- [docs/patching-guide.md](docs/patching-guide.md) — code/data map, addresses,
  handler ABI/auth flow and patch mechanics, how to add TLVs/CLI/HTTP hooks,
  free-space limits, and testing.
- [docs/protocol.md](docs/protocol.md) — authenticated TLV `0x0015` request,
  auth-v2 token/errors, paging, stock firmware behavior, filter-id mapping,
  and backend behavior.
- [docs/versioning.md](docs/versioning.md) — where version strings are read,
  tested `2.6.0.50-patch1`/`2.6.0.50p1` history, and the `2.6.0.50p2`
  auth-required decision.
- [docs/live-testing.md](docs/live-testing.md) — UART access, read-only CLI
  commands, FDB tracing, web upload details, NSDP/dragoman verification, and
  FDB interpretation notes.
- [docs/recovery.md](docs/recovery.md) — backup, control-block A/B recovery,
  decompression flag, loader prompt, and external SPI recovery.
- [docs/security-and-licensing.md](docs/security-and-licensing.md) — firmware
  hashes, NSDP/UART risks, data hygiene, warranty/license notes.

## Repository layout

```text
README.md
firmware/manifest.json   # official URL, stock/patch metadata, pinned hashes; no firmware
src/                     # handler assembly and linker script
scripts/                 # fetch, extract, build, verify, no-firmware check
tests/                   # synthetic header and handler tests
docs/                    # documentation
```

This repository's own code and documentation are licensed under the MIT
License (see `LICENSE`). Netgear firmware is not included and remains under
Netgear's own terms; see
[docs/security-and-licensing.md](docs/security-and-licensing.md).
