# Backup and recovery

Related: [firmware format](firmware-format.md) · [build](build.md) ·
[live testing](live-testing.md) · [security and licensing](security-and-licensing.md)

**No guarantee:** modifying switch firmware is unsupported by Netgear. A
mistake can brick the switch, void warranty, or make it unbootable over the
network. Make a verified full flash backup and have external SPI recovery ready
**before** flashing anything. UART access may require board rework: on the
author's GS116Ev2 the PCB has unpopulated sites for a UART-to-RS232 converter
IC (likely a MAX3232), so access may need SMD soldering skills. UART access is
probably not necessary for normal use; direct SPI flash access (for example, an
8-pin SOIC clip/programmer) is the useful path for experimentation,
development and recovery. Read this entire page first.

## 1. Full 4 MiB flash backup first

Always take a complete backup of the **4 MiB (`0x400000`) raw SPI flash**
before the first write, and re-verify it:

- Use an external SPI programmer/clip (preferred) or another trusted method to
  read the entire flash chip, not just partitions or config. Keep the exact
  raw bytes; raw flash is 4-byte word byte-swapped relative to logical images
  (see [firmware-format.md](firmware-format.md)).
- Read the flash twice and compare hashes; only proceed if both reads are
  identical and the size is exactly 4,194,304 bytes (`0x400000`). Store at
  least two offline copies and record the SHA-256.
- Also preserve a word-unswapped copy for analysis if useful, but keep the
  original raw dump as the authoritative recovery image.
- Never commit flash dumps, backups, config backups, serials, or MAC lists to
  this repository or any shared storage.

Do not rely on the config backup from the web UI as a flash backup: it does
not contain the loader, images, control block, or boot configuration.

## 2. Partition map

| Partition | Flash offset | Size | Role |
|---|---:|---:|---|
| `loader` | `0x000000` | `0x03c000` | stage 0 + stage 1 MIPS32 BE bootloader |
| `control_block` | `0x03c000` | `0x004000` | three copies of selection/decompression state |
| `image_a` | `0x040000` | `0x0c0000` | upgrade image A |
| `image_b` | `0x100000` | `0x0c0000` | upgrade image B |
| `running_image` | `0x1c0000` | `0x200000` | executed image, mapped at `0xc0000000`, entry `0xc0000100` |
| `boot_cfg` | `0x3c0000` | `0x004000` | config container v2 (product/MAC/serial etc.) |
| `user_cfg` | `0x3c4000` | `0x03c000` | config containers v0/v1 (user settings) |

The loader is at `0x0`; corrupting it or the flash controller/boot area cannot
be fixed over the network. The stock reference flash has `image_a` =
V2.6.0.50 and `image_b` = V2.6.0.43; a stock web upgrade writes the **inactive**
partition and leaves the other image as fallback.

## 3. Control block: three copies and checksum

`control_block` (`0x3c000..0x3ffff`) contains three identical `0x24`-byte
records at flash offsets:

- base: `0x3c000` (+`0x0` within partition)
- backup1: `0x3e000` (+`0x2000`)
- backup2: `0x3f000` (+`0x3000`)

Record fields (big-endian u32):

| Offset | Field | Meaning |
|---:|---|---|
| `+0x00` | `upgrade_flag` | `0x24875cde` normal; `0xabcde55a` upgrade state |
| `+0x04` | `select_flag` | `0xbeef3896` = image A; alternate value = image B |
| `+0x08` | decompressed state | `0xdeadacb9` = decompressed; `0xfaedbeef` = needs decompression |
| `+0x0c` | `will_select_flag` | `0xbeef3896` = image A; otherwise image B |
| `+0x10` | image A loader count | must be `< 3` for normal A selection |
| `+0x14` | image A valid flag | `0xdead3897` |
| `+0x18` | image B loader count | must be `< 3` for normal B selection |
| `+0x1c` | image B valid flag | `0xdead3897` |
| `+0x20` | checksum | `sum(words[0..7]) mod 2^32` |

The loader validates the base copy's checksum. On mismatch it prints
`control blcok crc bad, recover it` and copies backup1 (`0x3e000`) over the
base before continuing. If you ever modify a control-block field manually, you
must update **all three copies** and recompute each checksum (`+0x20`);
otherwise recovery may silently revert to an older backup. For normal use,
let the stock web upgrade update the control block rather than editing flash
by hand.

### A/B selection, loader counts, and fallback

- Normal state (`+0x00 == 0x24875cde`): image A is selected when
  `select_flag == 0xbeef3896`, valid flag `+0x14 == 0xdead3897`, and loader
  count `+0x10 < 3`; image B uses the alternate selector, `+0x1c ==
  0xdead3897`, and `+0x18 < 3`. If no effective image exists, the loader
  prints `No effective image exists!` and returns 0 (boot fails).
- Upgrade state (`+0x00 == 0xabcde55a`): the loader uses `will_select_flag`
  (`+0x0c`, `0xbeef3896` = A else B), increments the corresponding image's
  loader count, resets to normal state after three attempts, and returns that
  image's base. This limits repeated attempts of a newly flashed image.
- The stock web upgrade writes the **inactive** image partition and switches
  the control block so the new image runs on the next boot: if currently
  running image A (`0xbeef3896`), it writes image B; otherwise it writes image
  A. The previous image remains in the other partition as a fallback. The
  upgrade path also sets the state needed for the loader to decompress the new
  image into `running_image`.

### Decompression flag

The loader checks `control_block + 0x08`:

- `0xdeadacb9`: `running_image` is already decompressed. The loader **skips
  decompression** and jumps straight to `0xc0000100` in `running_image`. If
  you manually change `image_a`/`image_b` while this flag stays set, the new
  partition image will **not** be used because `running_image` is not
  refreshed.
- `0xfaedbeef` (or anything other than `0xdeadacb9`): the loader inflates the
  selected image's gzip payload at `selected_base + 0x100` into
  `running_image` (`0x1c0000`) using zlib window bits `0x2f`, erasing 4 KiB
  sectors as needed. If inflation fails, it prints
  `decompressing image is failed` and enters the loader command line.

If you write a patched image directly to `image_a`/`image_b` with an external
programmer, set `+0x08 = 0xfaedbeef` (and recompute all control-block copies)
so the loader decompresses it; alternatively write the patched inner image
directly to `running_image` and leave `+0x08 = 0xdeadacb9`. Both direct-write
paths are riskier than the stock web upgrade and require word-swapping for raw
flash.

## 4. UART bootloader prompt

**Hardware caveat:** on the author's GS116Ev2, the PCB sites for a
UART-to-RS232 converter IC (likely a MAX3232) are unpopulated, so UART access
may require SMD soldering/board rework and may not be practical. UART access is
probably not necessary for normal use; if it is available and the loader is
intact, it can often recover a bad application image:

- Console: `/dev/ttyUSB2` in the reference lab, **115200 8N1** (use your own
  `<serial-device>`), no flow control.
- The loader prints `Press ctrl+c to enter into command line` with a short
  countdown (`\x08\x08\x08 0 `). Send **Ctrl-C during the countdown** to stop
  autoboot and enter the loader command line; the prompt is `loader>`. The
  loader reports version `1.4`.
- From `loader>` you can inspect/select the known-good image partition or
  perform stock loader upgrade/recovery operations. Only use commands you
  have verified for this loader; a wrong write can overwrite the good image or
  loader state. If you are unsure, stop and use the full flash backup with an
  external programmer.

The application prompt after boot is `Switch>`; CLI output goes to UART, not
HTTP.

## 5. External SPI recovery

If the loader or control block is corrupted, or the switch does not reach the
`loader>` prompt, network/UART recovery is no longer reliable and you need
physical SPI access:

1. Identify the 4 MiB SPI flash (reference flash ID `0xef4016`; an 8-pin SOIC
   device); use an external SPI programmer (e.g. SOIC-8 clip or desoldered
   chip) with stable 3.3 V power. This same access is the most practical way
   to experiment with or develop the firmware without UART board rework. Avoid powering the board and programmer against each other; follow
   your programmer's isolation instructions.
2. Read and verify the current chip (full 4 MiB), then write the previously
   saved raw 4 MiB backup image back to the chip. Do not write a logical
   partition image directly without applying the 4-byte word byte swap and
   correct partition offsets.
3. Verify after writing by reading the chip back and comparing the SHA-256 to
   the backup. The loader region (`0x0..0x3bfff`) is the critical boot code; a
   valid full backup restores it together with control block and config.
4. Reconnect UART, power-cycle, and confirm the loader banner and image
   selection before attempting any further firmware changes.

If you have no verified backup or no SPI recovery capability, **do not
flash** a modified image. There is no warranty or recovery guarantee; the
only reliable recovery is the full backup you made beforehand.
