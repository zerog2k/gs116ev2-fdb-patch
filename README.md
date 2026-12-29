# GS116Ev2 firmware FDB patch

This repository builds a patched, stock-web-upgrade-compatible **V2.6.0.50p6**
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
- Final custom version: **2.6.0.50p6** (10 characters; fixes the stock write-parser unauthenticated lone DHCP-mode write CVE-2020-35226; p5 auth-v2 guard/parser bounds hardening is retained; p1-p5 history retained in docs)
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
  parser sites `0x43754`, `0x43848`, `0x4384c`; p6 patches stock NSDP write
  parser branch site `0x43d3c` (`14620027` -> `10000027`)
- **p6 security hardening (CVE-2020-35226):** stock write parser around
  `0xc0043d18-0xc0043d74` used the authenticated path for writes starting with
  TLV `0x001a`, but otherwise treated a request whose total TLV count was `1`
  and first TLV tag `0x000b` as a lone DHCP-mode write and dispatched stock
  handler `0xc0044e30` without auth. p6 replaces the four-byte branch at file
  offset `0x43d3c` / virtual `0xc0043d3c` (`14620027`, `bne v1,v0,0xc0043ddc`)
  with `10000027` (`beq zero,zero,0xc0043ddc`). The lone `0x000b` request now
  falls into the existing unauthenticated-write rejection path while the delay
  slot at `0x43d40` (`24020006`, `addiu v0,zero,6`) makes it return result
  `0x0600`; authenticated TLV `0x001a` + `0x000b` writes still take the earlier
  authenticated path. No new handler or handler change is needed in p6.
- **p5 security hardening (history, retained in p6):** closed the
  CVE-2020-35231-style auth-v2 bypass where, after boot before the first TLV
  `0x0017` salt read, a zero-length or all-zero `0x001a` token authenticated
  against the zeroed expected-token state, and added NSDP TLV parser
  header/value bounds guards (CVE-2020-35224). p5 was live-tested on GS116Ev2 on
  2026-12-29: normal auth-v2 reads and writes still work, and after a fresh
  boot (before any `0x0017` read) both an empty and an 8-zero-byte `0x001a`
  write were rejected with the switch name unchanged. Error paths remain
  offline-verified; JGS516PE is untested on hardware.
- **Live validation status:** p5 active-bank/auth-v2 and parser-hardening tests
  were live-tested on GS116Ev2 on 2026-12-29; p6 was live-tested on GS116Ev2 on
  the same date. A lone unauthenticated TLV `0x000b` write carrying the
  switch's current DHCP mode (`0x00`) returned NSDP result **`0x0600`** and the
  DHCP mode remained `0x00`; a normal authenticated TLV `0x0015` page read
  still succeeded. JGS516PE remains untested on hardware.
- Stock fallback: TLV `0x0015` and `0xB000` return NSDP result `0x0300`;
  clients leave `mac_table` empty and fall back to port numbers

## Known remaining limitations / not fixed by p6

p6 is a targeted fix for CVE-2020-35226, not a complete NSDP or web-UI security
overhaul. Plus Utility-gated NSDP is still **plaintext UDP** and should be
blocked from untrusted L2 hosts/VLANs and the internet; restrict management
access to the switch. Known remaining weaknesses:

- **CVE-2020-35222 — unauthenticated NSDP configuration reads** (NCC CVSS 6.5
  Medium; **not fixed**, architectural). Stock read TLVs and the p3-p6
  `0xB000` reads are unauthenticated like stock reads; requiring auth would
  break dragoman and stock unauthenticated reads. Mitigation: restrict NSDP
  management to a trusted management network/VLAN and block it from untrusted
  L2 hosts.
- **CVE-2020-35229 — auth token reuse** (NCC CVSS 7.5 High; **not fixed**).
  p5 hardens token validation but does not invalidate the expected token after
  use, so a captured token can be replayed until the salt/token changes. A
  partial firmware fix is possible, but the token derivation is linear in the
  salt; full replay resistance needs protocol/client changes. Mitigation:
  restrict NSDP to trusted L2 segments, avoid capturing tokens, and re-read
  TLV `0x0017` to publish a fresh salt.
- **CVE-2020-35221 — weak XOR-fold auth-v2 token derivation** (NCC CVSS 7.5
  High; NVD 8.8 High; **not fixed**). The stock derivation XOR-folds
  salt/MAC/password-derived material into 8 bytes; fixing it requires a
  protocol and client change. Mitigation: strong admin password, trusted
  management network.
- **CVE-2020-35225 — oversized write-string stack overflows** in TLV `0x0003`,
  `0x0005`, and additionally `0x0009` and `0x000a` (NCC CVSS 6.4 Medium; NVD
  6.8 Medium; **not fixed**). After p5/p6, authenticated write paths still
  require a valid or captured auth-v2 token (or an unauthenticated write path
  that remains); length-clamping wrappers could be added in future firmware
  patches. Mitigation: do not expose NSDP, use unique credentials, do not send
  malformed write TLVs; restrict management network.
- **Web UI CVEs — outside NSDP, unaffected by p5/p6:** CVE-2020-35223 (CSRF),
  CVE-2020-35228 (stored XSS), CVE-2020-35227 (IP source overflow), and
  CVE-2020-35230 (integer overflows). Mitigation: restrict web UI access to
  trusted administrators/networks, require admin/session/user interaction, and
  do not browse untrusted links while logged in.
- **Already fixed before/at p6:** CVE-2020-35231 (auth-v2 zero/uninitialized
  token bypass) and CVE-2020-35224 (NSDP parser bounds issues) in p5;
  CVE-2020-26919 in stock V2.6.0.43; CVE-2020-35220, CVE-2020-35232, and
  CVE-2020-35233 in stock V2.6.0.48.

See [docs/security-and-licensing.md](docs/security-and-licensing.md) for the
full severity/status discussion and mitigations.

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
`build/patched_update-2.6.0.50p6.bin`. Before flashing, confirm that offline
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
`2.6.0.50p6` and how the outer header version is displayed.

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
  decision, the `p3` read-only port-name revision, the `p4` write path, the
  `p5` auth-v2/parser hardening revision (history), and the `p6`
  CVE-2020-35226 lone DHCP-mode write fix.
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
