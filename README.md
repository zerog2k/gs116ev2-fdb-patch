# GS116Ev2 firmware FDB patch

This repository builds a patched, stock-web-upgrade-compatible **V2.6.0.50p5**
firmware for the Netgear **GS116Ev2** switch. It adds an authenticated NSDP
TLV `0x0015`, which pages out the switch's raw MAC/FDB table (interface type,
interface id, VLAN id, MAC address), and a read/write NSDP TLV `0xB000`, which
exposes and updates the per-port descriptions configured in the stock web UI
(one TLV per port, `[port][description]`) for network management tools such as
dragoman.

**Supported models:** Netgear **GS116Ev2** (live-tested) and **JGS516PE**. Netgear
distributes one `JGS516PE_GS116Ev2` firmware image, so JGS516PE is expected to be
firmware-identical to GS116Ev2 and uses the same `JGS516PE` outer product ID; however,
**this patch has not been tested on JGS516PE hardware**. Validate it on a JGS516PE before
relying on it there. In p2 and later the FDB TLV requires an 8-byte NSDP
**auth-v2 token** (derived from the most recent TLV `0x0017` salt, switch MAC,
and NSDP password). The `0xB000` port-name TLV reads are unauthenticated like
stock read TLVs; `0xB000` writes use the stock NSDP write path, which requires
TLV `0x001a` with the auth-v2 token earlier in the same NSDP set request (no
auth bytes go inside the `0xB000` value). Stock firmware answers TLV `0x0015`
and `0xB000` as unsupported, and clients should fall back to an empty
`mac_table` and port-number-only labels.

The patch repurposes unused NSDP descriptor entry 20 (`0x0015`) for the FDB
TLV, entry 21 (`0x0016`) for the GS110EMX-compatible port-name TLV `0xB000`
with read+write flags (`0x03`), and descriptor entry 23 (`0x001a`, the
auth-v2 TLV) to route through a new auth-v2 guard. It adds five small MIPS32
big-endian handlers (FDB get, port-name get, port-name set, auth-v2 guard,
NSDP parser guard) plus parser bounds patches at fixed stock sites at the end
of the inner image, and rebuilds all inner/outer image headers so the result is
accepted by the stock web upgrade. Stock firmware remains supported: a stock GS116Ev2
answers TLV `0x0015` and `0xB000` with "unsupported", and clients should fall
back to an empty `mac_table` and port-number-only labels.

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
- Final custom version: **2.6.0.50p5** (10 characters; auth-v2 guard and parser bounds hardening added; p1/p2/p3/p4 history retained in docs)
- Architecture: MIPS32 big-endian, o32 ABI, base `0xc0000000`, entry `0xc0000100`
- New interfaces:
  - read-only NSDP TLV `0x0015`: 10-byte request
    (`u16 BE start` + 8-byte auth-v2 token), compact 10-byte records, 6 per page
  - NSDP TLV `0xB000` (`PORT_NAME`): bulk empty read returns one TLV per
    port, value `[u8 port][description]` (max 64 bytes, no NUL); a 1-byte read
    value `[port]` returns just that port; an empty description is a 1-byte
    `[port]` TLV. A set value `[u8 port][name]` (1..64 bytes; length 1
    clears) updates config item 1039 and persists it through the stock config
    write path; writes require stock NSDP auth-v2 TLV `0x001a` in the same
    request and printable ASCII names (0x20..0x7e)
- Patch locations: NSDP descriptor entry 20 (`0xc00a4b60`) with handler at
  `0xc0164a00`, descriptor entry 21 (`0xc00a4b70`, flags `0x03`) with get
  handler at `0xc0164d00` and set handler at `0xc0164e30`, and descriptor
  entry 23 (`0xc00a4b90`) set handler redirected from stock `0xc0045764` to
  auth-v2 guard `0xc0165030`; parser guard at `0xc01650b0` patches stock
  parser sites `0x43754`, `0x43848`, `0x4384c`
- **p5 security hardening:** closes the CVE-2020-35231-style auth-v2 bypass
  where, after boot before the first TLV `0x0017` salt read, a zero-length or
  all-zero `0x001a` token authenticated against the zeroed expected-token
  state, and adds NSDP TLV parser header/value bounds guards. It does **not**
  fix all NSDP weaknesses (for example CVE-2020-35221 weak token derivation,
  CVE-2020-35229 token reuse, stock unauthenticated lone DHCP-mode writes, or
  stock paths that bypass the auth-v2 handler). p5 was live-tested on
  GS116Ev2 on 2026-12-29: normal auth-v2 reads and writes still work, and
  after a fresh boot (before any `0x0017` read) both an empty and an 8-zero-byte
  `0x001a` write were rejected with the switch name unchanged. Error paths
  remain offline-verified; JGS516PE is untested on hardware.
- Stock fallback: TLV `0x0015` and `0xB000` return NSDP result `0x0300`;
  clients leave `mac_table` empty and fall back to port numbers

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
`build/patched_update-2.6.0.50p5.bin`. Before flashing, confirm that offline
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
`2.6.0.50p5` and how the outer header version is displayed.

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
  backend behavior, and the `0xB000` port-name TLV.
- [docs/versioning.md](docs/versioning.md) — where version strings are read,
  tested `2.6.0.50-patch1`/`2.6.0.50p1` history, the `p2` auth-required
  decision, the `p3` read-only port-name revision, the `p4` write path, and
  the `p5` auth-v2/parser hardening revision.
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
