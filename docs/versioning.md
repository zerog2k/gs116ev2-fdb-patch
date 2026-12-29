# Version strings and the `2.6.0.50p5` auth-v2/parser hardening revision

Related: [firmware format](firmware-format.md) · [patching guide](patching-guide.md) ·
[protocol](protocol.md) · [live testing](live-testing.md)

The patched firmware uses the custom version **`2.6.0.50p5`** (patch serial
5) for the shared Netgear **JGS516PE_GS116Ev2** image. All revisions p1-p5
were tested on GS116Ev2; p5 was live-tested on 2026-12-29. JGS516PE is expected
to be firmware-identical but is **untested on JGS516PE hardware**. This document
records how version strings are read on the GS116Ev2, the live tests that
established the 10-character `p1` format, why `p2` made the FDB TLV
auth-required, what `p3`, `p4`, and `p5` added.

## p5 revision (current): auth-v2 guard and NSDP parser bounds (CVE-2020-35231)

`p5` hardens the stock NSDP auth-v2 TLV `0x001a` path (CVE-2020-35231;
CVE-2020-231-style zero/uninitialized-token issue) and adds parser bounds
guards:

- `nsdp_auth_v2_set` at `0xc0165030` (file offset `0x165030`, 120 bytes) is
  installed as descriptor entry 23 (`0xc00a4b90`, `0x001a`) set_handler,
  replacing stock `0xc0045764`. It requires token length exactly 8, rejects
  the all-zero uninitialized expected-token sentinel at `0xdd00c043` with
  `0x0d` without touching stock auth state, and otherwise tail-jumps to stock
  `0xc0045764` with ABI intact. This closes the post-boot bypass where
  zero-length or all-zero tokens matched the zeroed expected state before the
  first TLV `0x0017` salt read. The V2.6.0.48 release note is vague and stock
  V2.6.0.50/p4 still had the bug; p5 adds the guard.
- `nsdp_parser_guard` at `0xc01650b0` (file offset `0x1650b0`, 72 bytes;
  header entry `0xc01650b0`, value entry `0xc01650c4`) patches stock parser
  sites `0x43754`, `0x43848`, and `0x4384c` (file offsets) to require a full
  4-byte TLV header inside the received frame for every TLV and reject 16-bit
  wrapped next-offset sums while preserving the stock error path.
- p5 does **not** fix all NSDP weaknesses: CVE-2020-35221 (weak token
  derivation), CVE-2020-35229 (token reuse), stock unauthenticated lone
  DHCP-mode write, and other stock paths that may bypass the auth-v2 handler
  remain out of scope. FDB TLV `0x0015` and port-name TLV `0xB000` behavior is
  otherwise unchanged from p2/p4; FDB handler bytes changed only to call the
  guard.

## p4 revision (history): port-name TLV `0xB000` write path

`p4` adds a set handler `port_name_tlv_set` at `0xc0164e30` (file offset
`0x164e30`, 500 bytes) for descriptor entry 21 (`0xc00a4b70`) and changes its
flags from `0x01` to `0x03` (read+write). The get handler at `0xc0164d00` is
updated to return explicit errors (`4` TLV length error, `5` TLV value error,
`2` config read failure; no output modification on failure). Set requests use
the stock NSDP write path, which requires TLV `0x001a` auth-v2 earlier in the
same request; the `0xB000` value itself is `[u8 port][name]` with 1..64 bytes
(length 1 clears, 2..64 sets 1..63 printable ASCII bytes), and the handler
reads/writes config item 1039 via `0xc004c8dc` / `0xc004ca0c` (1536-byte
config blob), skipping writes when the record is unchanged. The `0xB000` read
path remains unauthenticated like stock read TLVs and gated only by Plus
Utility. `p2` FDB auth-v2 and `p3` read behavior are otherwise unchanged.

## p3 revision: read-only port-name TLV `0xB000`

`p3` added a second read-only NSDP TLV, `0xB000` (`PORT_NAME`), on descriptor
entry 21 (`0xc00a4b70`, stock dummy `0x0016`). Its handler at `0xc0164d00`
read the stock web UI "Port Description" records from config item 1039
(`0x040f`) through `0xc004c8dc` and returned the GS110EMX-compatible format of
one TLV per port (`u8 port` + description bytes, no NUL; empty description was
a 1-byte `[port]` TLV). The request used stock bulk dispatch (`get_type=1`)
with an empty value, or a 1-byte port number for a single port. p3 had
`flags=0x01` (read-only) and no set handler. The TLV was unauthenticated like
stock read TLVs and gated only by the switch's Plus Utility setting. The `p2`
FDB TLV `0x0015` and its auth-v2 requirement were unchanged.

## p2 revision: auth-v2 required for TLV `0x0015`

`p2` is the **auth-required** FDB patch revision: the FDB TLV `0x0015` request
is 10 bytes (`u16 start` + 8-byte NSDP auth-v2 token) and the handler calls
the firmware auth handler `0xc0045764` before using the cursor. `p1` (the
unauthenticated FDB TLV) remains on the prior branch/commit as rollback
history. Both names are 10 characters, so `2.6.0.50p2` has the same complete
web-UI display length as the live-tested `p1` format; the live display test
below was performed with `p1`, and `p2` was chosen to preserve that length.
`p3`, `p4`, and `p5` keep the same 10-character format; p3/p4 added the
port-name TLV read/write path, and p5 adds the auth-v2/parser hardening while
keeping TLV `0x0015`/`0xB000` behavior.

## Where the displayed version comes from

In stock/patched V2.6.0.50:

- The **outer image header** version field at offset `0x10` (32-byte NUL-padded
  string) is authoritative for:
  - the running firmware boot banner (`IMAGE_A/B running ...` /
    `image_version:...`),
  - the web UI `sysGeneInfor` array (field 3),
  - NSDP TLV `0x000d` (image A version) and `0x000e` (image B version).
- The **inner image header** version is `0.0.0.0` in stock and is left
  unchanged. It is **not** used for the boot banner, web UI, or NSDP version
  display.
- NSDP TLV `0x000f` is the active image indicator: `0x01` = image A,
  `0x02` = image B. TLV `0x000d` always reports image A's outer version and
  `0x000e` always reports image B's outer version, independent of which image
  is running.

Relevant code addresses in the inner image:

- boot banner / selected image version: `0xc004bc54` (banner),
  `0xc004bafc` (selected image version), `0xc004bb6c` (specific image A/B
  version)
- NSDP TLV `0x000d` handler: `0xc0044f80`
- NSDP TLV `0x000e` handler: `0xc0045034`

### Web UI 10-byte display limit

The web UI copies the version string with a 10-byte `strncpy`-like operation
at `0xc00278f4` (`addiu $a2, $zero, 0xa`) into a zero-initialized stack
buffer. The web display therefore shows only the **first 10 bytes** of the
outer version; boot log and NSDP keep the full outer string. A 10-character
version fills the buffer exactly, and the zeroed following byte terminates it.

## Live version tests

Both tests changed only the outer header version at `0x10`; the inner header
version stayed `0.0.0.0`. The stock web upgrade accepted both images.

### Test 1: `2.6.0.50-patch1` (too long for web display)

```text
boot log:   image_version:2.6.0.50-patch1
NSDP:       0x000d = b'2.6.0.50-patch1'   (image A, running)
            0x000e = b'2.6.0.50'          (image B, older/test image)
            0x000f = b'\x01'              (image A active)
web UI:     sysGeneInfor shows '2.6.0.50-p'  (truncated to 10 bytes)
```

TLV `0x0015` still worked after boot. The truncation is purely the web copy
limit; boot and NSDP displayed the full version.

### Test 2: `2.6.0.50p1` (accepted; prior revision history)

```text
boot log:   image_version:2.6.0.50p1
NSDP:       0x000d = b'2.6.0.50-patch1'   (image A, previous test image)
            0x000e = b'2.6.0.50p1'        (image B, running now)
            0x000f = b'\x02'              (image B active)
web UI:     sysGeneInfor shows '2.6.0.50p1'  (complete)
```

The FDB TLV worked after boot (46 records at that check; the learned table
size changes over time). `2.6.0.50p1` is exactly 10 characters and was
live-tested to display fully in web UI, boot log, and NSDP; `2.6.0.50p2`
keeps the same 10-character format.

## Decision

- Use **`2.6.0.50p5`** as the current custom version for patch revision 5
  (auth-v2 guard + NSDP parser bounds hardening plus p4 port-name read/write,
  p2 auth-required FDB TLV `0x0015`). `2.6.0.50p4` is retained as the previous
  port-name write revision, `2.6.0.50p3` as the read-only port-name revision,
  `2.6.0.50p2` as the FDB-auth revision, and `2.6.0.50p1` as the earlier
  unauthenticated FDB revision in history.
- Use `2.6.0.50p6`, ... for later revisions; keep the suffix short so the
  total stays **<= 10 characters** if the web UI must show the complete
  version. Longer strings still work in boot/NSDP but are truncated in the web
  UI. p5 live validation on GS116Ev2 is recorded in
  [live-testing.md](live-testing.md); validate version display and NSDP
  behavior after any future firmware change as described there.
- Avoid `+` build metadata (ambiguity/query-string/JS cache-busting issues).
- Keep the stock product id `JGS516PE`, OEM id `NETGEAR`, header length
  `0x100`, gzip filename `elite.bin`, and recompute all validation fields.
- Pin the chosen values in `firmware/manifest.json` (`stock_version`,
  `patched_version`, optional `patch_serial`) and name generated local files
  accordingly, e.g. `build/patched_update-2.6.0.50p5.bin`.

## Active-image identity

Because `0x000d` and `0x000e` are per-image and `0x000f` selects the active
image, a client reporting the running version from NSDP should choose
`0x000e` when `0x000f == 0x02`, otherwise `0x000d`. The dragoman backend now
implements this in `active_firmware_version()` in `agent/netgear_nsdp.py`
(covered by `test_active_firmware_version` and
`test_identify_logs_active_image_version`): it picks `0x000e` when
`0x000f == b"\x02"`, otherwise `0x000d`. This avoids showing the inactive
image's version after an A/B switchover.
