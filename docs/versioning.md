# Version strings and the `2.6.0.50p1` decision

Related: [firmware format](firmware-format.md) · [patching guide](patching-guide.md) ·
[protocol](protocol.md) · [live testing](live-testing.md)

The patched firmware uses the custom version **`2.6.0.50p1`**. This document
records how version strings are read on the GS116Ev2 and the live tests that
led to that choice.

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

### Test 2: `2.6.0.50p1` (accepted)

```text
boot log:   image_version:2.6.0.50p1
NSDP:       0x000d = b'2.6.0.50-patch1'   (image A, previous test image)
            0x000e = b'2.6.0.50p1'        (image B, running now)
            0x000f = b'\x02'              (image B active)
web UI:     sysGeneInfor shows '2.6.0.50p1'  (complete)
```

The FDB TLV worked after boot (46 records at that check; the learned table
size changes over time). `2.6.0.50p1` is exactly 10 characters and was
live-tested to display fully in web UI, boot log, and NSDP.

## Decision

- Use **`2.6.0.50p1`** as the custom version for patch revision 1.
- Use `2.6.0.50p2`, `2.6.0.50p3`, ... for later revisions; keep the suffix
  short so the total stays **<= 10 characters** if the web UI must show the
  complete version. Longer strings still work in boot/NSDP but are truncated
  in the web UI.
- Avoid `+` build metadata (ambiguity/query-string/JS cache-busting issues).
- Keep the stock product id `JGS516PE`, OEM id `NETGEAR`, header length
  `0x100`, gzip filename `elite.bin`, and recompute all validation fields.
- Pin the chosen values in `firmware/manifest.json` (`stock_version`,
  `patched_version`, optional `patch_serial`) and name generated local files
  accordingly, e.g. `build/patched_update-2.6.0.50p1.bin`.

## Active-image identity

Because `0x000d` and `0x000e` are per-image and `0x000f` selects the active
image, a client reporting the running version from NSDP should choose
`0x000e` when `0x000f == 0x02`, otherwise `0x000d`. The dragoman backend now
implements this in `active_firmware_version()` in `agent/netgear_nsdp.py`
(covered by `test_active_firmware_version` and
`test_identify_logs_active_image_version`): it picks `0x000e` when
`0x000f == b"\x02"`, otherwise `0x000d`. This avoids showing the inactive
image's version after an A/B switchover.
