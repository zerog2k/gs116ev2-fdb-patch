# GS116Ev2 V2.6.0.50 firmware format

Related: [build](build.md) · [patching guide](patching-guide.md) ·
[protocol](protocol.md) · [recovery](recovery.md)

This describes the stock V2.6.0.50 image and flash layout needed to build and
verify the patched image. Offsets are file offsets in the logical (unswapped)
image; virtual addresses are `0xc0000000 + offset` for the inner/running image.

## Flash layout and byte order

The SPI flash is 4 MiB (`0x400000`), flash ID `0xef4016`. Raw flash is stored
with **every 32-bit word byte-swapped** relative to the logical image/update
file. For example, logical `music_elite` appears as `isumle_c` in raw flash.
Reverse each 4-byte group to convert between raw flash and logical partitions.
Update files (`.bin` from Netgear) are already logical; full flash dumps are
raw and need word reversal before analysis.

Both loader stages carry the same partition table. There are no gaps or
overlaps:

| Partition | Flash offset | Size | Notes |
|---|---:|---:|---|
| `loader` | `0x000000` | `0x03c000` | raw MIPS32 BE code, no header/compression |
| `control_block` | `0x03c000` | `0x004000` | three 0x24-byte copies at +0x0, +0x2000, +0x3000 |
| `image_a` | `0x040000` | `0x0c0000` | stock V2.6.0.50 outer image |
| `image_b` | `0x100000` | `0x0c0000` | stock V2.6.0.43 outer image in the reference flash |
| `running_image` | `0x1c0000` | `0x200000` | executed image; mapped at `0xc0000000` |
| `boot_cfg` | `0x3c0000` | `0x004000` | config container v2 at +0 |
| `user_cfg` | `0x3c4000` | `0x03c000` | config v0 at +0, config v1 at +0x1000 |

The original reference flash contains `image_a` = V2.6.0.50, `image_b` =
V2.6.0.43 (older header format without HMACs), and `running_image` =
V2.6.0.50 inner image (`0x1649fc` bytes) followed by stale V2.6.0.43 data up
to `0x16ae00` and `0xFF` padding.

## Inner and outer image headers

Both outer images and decompressed inner images begin with a `0x100`-byte
header. The stock V2.6.0.50 outer header metadata is:

- magic `music_elite` (NUL-padded)
- version `2.6.0.50`
- build time `2023.05.03 17:12:51`
- OEM id `NETGEAR`, product id `JGS516PE`
- `image_header_length = 0x100`, gzip payload length `0x5e90d` (`387341`),
  payload checksum `0x8f`, header checksum `0x3d`

The decompressed inner `elite.bin` is the same header format with:

- version `0.0.0.0`, OEM `QCA`, product `QFN_DEMO`
- build time `2023.05.03 17:12:51`
- payload length `0x1648fc` (`1,460,476`), checksum `0x1d`, header checksum
  `0x7e`

The inner version is stock `0.0.0.0` and is left unchanged; version display
uses the outer header (see [versioning.md](versioning.md)).

### Header fields

| Offset | Size | Field | Meaning |
|---:|---:|---|---|
| `0x00` | 16 | magic | `music_elite\0...` |
| `0x10` | 32 | version string | NUL-padded ASCII; outer version is displayed |
| `0x30` | 32 | build time string | NUL-padded ASCII |
| `0x50` | 16 | OEM id | `NETGEAR` (outer), `QCA` (inner) |
| `0x60` | 16 | product id | `JGS516PE` (outer), `QFN_DEMO` (inner) |
| `0x70` | 4 | `image_header_length` | big-endian u32; must be `0x100` |
| `0x74` | 4 | `image_length` | big-endian u32 payload length in bytes |
| `0x78` | 1 | `image_checksum` | low 8 bits of payload byte sum |
| `0x79` | 0x65 | zero padding | must stay zero |
| `0xde` | 16 | payload HMAC-MD5 | over CRC32 of payload |
| `0xee` | 16 | header+80 HMAC-MD5 | over CRC32 of header (zeroed) + first 0x80 payload bytes |
| `0xfe` | 1 | `header_checksum` | low 8 bits of sum of header bytes `0x00..0xfd` |
| `0xff` | 1 | zero | must be `0` |

The stock V2.6.0.43 image uses the older header format: HMAC fields are zero
and the header checksum does not follow the V2.6.0.50 formula.

### Checksums, HMACs, and key derivation

All integer fields are big-endian. `CRC32` is the standard zlib/IEEE CRC-32.

1. **Payload checksum (`0x78`)**:
   `header[0x78] = sum(payload[0:image_length]) & 0xff`.
   The firmware uses a signed 8-bit accumulation, which is equivalent for the
   stored low byte.

2. **Header checksum (`0xfe`)**:
   `header[0xfe] = sum(header[0x00:0xfe]) & 0xff`; `header[0xff] = 0`.
   Equivalently, zero `0xfe` first, sum bytes `0x00..0xfe`, and compare.

3. **HMAC key** (16 bytes): byte LCG seeded with `0x83`:

   ```text
   s = 0x83
   repeat 16 times:
       s = ((s * 0x343fd + 0x269ec3) >> 16) & 0xff
       key[i] = s
   key = d2d4daee2fc0991a7bb87fc5a94e259f
   ```

4. **Payload HMAC (`0xde..0xed`)**:
   `HMAC-MD5(key, be32(CRC32(payload[0:image_length])))`.
   The HMAC input is the 4-byte big-endian CRC32, not the payload itself.

5. **Header+80 HMAC (`0xee..0xfd`)**:
   Build a copy of `header[0x00:0x100]` with bytes `0xee..0xff` zeroed (or
   simply compute before writing the HMAC), append `payload[0:0x80]` (total
   `0x180` bytes), then
   `HMAC-MD5(key, be32(CRC32(header_zeroed || payload[:0x80])))`.
   Bytes `0xee..0xff` are zeroed for the CRC input, including `0xfe`/`0xff`.

After changing any payload or header metadata, recompute in this order:
`image_length`, payload checksum, payload HMAC, header+80 HMAC, header checksum,
and zero byte `0xff`.

### Size limits

- `image_header_length` must equal `0x100`.
- Payload maximum `image_length <= 0xbff00` (`image_a`/`image_b` partition
  size `0xc0000` minus the `0x100` header).
- Outer total file length must equal `0x100 + image_length` and fit `0xc0000`.
- Inner free space after stock end `0x1649fc`; the FDB handler is linked at
  `0x164a00`, the port-name get handler at `0x164d00`, the port-name set
  handler at `0x164e30`, the p5 auth-v2 guard at `0x165030` (after a 12-byte
  zero gap), and the p5 parser guard at `0x1650b0` (after an 8-byte zero gap;
  ends `0x1650f8`). The p5/p6 patched inner image is `0x1650f8` bytes. p5
  modifies fixed stock sites: descriptor entry 23 at `0xa4b90` (TLV `0x001a`
  set handler -> `0xc0165030`) and NSDP parser bytes at `0x43754`, `0x43848`,
  and `0x4384c`. p6 additionally changes one four-byte stock word at `0x43d3c`
  (`14620027` -> `10000027`, CVE-2020-35226 write-parser lone DHCP-mode
  branch; delay slot `0x43d40` remains `24020006`) without changing the inner
  image size (see [patching-guide.md](patching-guide.md) and
  [protocol.md](protocol.md)).

## Gzip payload format

The outer image payload at offset `0x100` is a standard gzip stream whose
decompressed bytes are the inner image (`elite.bin`). Stock header:

```text
1f 8b 08 08 93 25 52 64 00 03 "elite.bin" 00
```

- flags `0x08` = FNAME, original filename `elite.bin`
- MTIME bytes `93 25 52 64` = little-endian `0x64522593`
  (2023-05-03 09:12:51 UTC, matching the build time in UTC+8)
- XFL `0x00`, OS `0x03` (Unix)
- trailer: little-endian CRC32 and ISIZE of the inner image

Patched builds use raw deflate level 9 and the same manual gzip header
(filename, MTIME, XFL, OS) so output is deterministic. The loader hands the
stream to zlib `inflateInit2` with window bits `0x2f` (auto gzip/zlib header);
verification checks `wbits=31` and `wbits=47` round-trips and the trailer.

## Loader stages, control block, and boot flow

The loader is uncompressed MIPS32 big-endian code:

| Stage | File offset / active range | Virtual base | Entry | Notes |
|---|---|---|---|---|
| stage 0 | `0x0..0x262b` | `0xb9000000` | `0xb9000400` (main `0xb9000820`) | vector table `0x0..0x3ff`; initializes serial/flash, maps TLB, jumps to stage 1 |
| stage 1 | `0x4000..0x114eb` | `0xc8000000` | `0xc8004000` (main `0xc8004a98`) | prints `Loader version: 1.4`, includes zlib inflate 1.2.7, selects/decompresses image, jumps to elite |

Stage 0 maps:

- `0xc0000000..0xc01fffff` (2 MiB) → physical `0x191c0000`, i.e. flash
  `running_image` offset `0x1c0000`; this is the 2 MiB `running_image`
  partition.
- `0xc8000000..0xc801ffff` → flash base physical `0x19000000`.

Stage 1 prints `Press ctrl+c to enter into command line`, counts down, and
enters the loader command line (`loader>`) only if Ctrl-C is received. Normal
boot jumps to the elite entry through `0xc8004658` → `0xc0000100`.

### Control block A/B selection

`control_block` is stored at flash `0x3c000..0x3ffff` with three identical
`0x24`-byte copies at +`0x0`, +`0x2000`, +`0x3000`. `boot_cfg` is not used for
image selection. Record layout (big-endian u32 words, fields confirmed from the
loader dump/selection code):

| Offset | Field | Observed stock value / meaning |
|---:|---|---|
| `+0x00` | `upgrade_flag` | `0x24875cde` normal (`UPGRADE_NSET`); `0xabcde55a` = `UPGRADE_SET` |
| `+0x04` | `select_flag` | `0xbeef3896` = `IMAGE_A`; other value = `IMAGE_B` (selection routine compares B as `0xdead2012`; validation paths use `0xcafe2012`) |
| `+0x08` | decompressed state | `0xdeadacb9` = already decompressed; `0xfaedbeef` = not decompressed |
| `+0x0c` | `will_select_flag` | `0xbeef3896` = image A; otherwise image B |
| `+0x10` | `imageA_loader_count` | must be `< 3` for normal image A selection; stock `0` |
| `+0x14` | `imageA_valid_flag` | `0xdead3897` = valid |
| `+0x18` | `imageB_loader_count` | must be `< 3` for normal image B selection; stock `0` |
| `+0x1c` | `imageB_valid_flag` | `0xdead3897` = valid |
| `+0x20` | checksum | `sum(words[0..7]) mod 2^32`; stock `0x3e6debf1` |

Loader selection behavior:

- The base copy's checksum is validated by summing words `0..7` and comparing
  with word `8` (`+0x20`). On mismatch the loader prints
  `control blcok crc bad, recover it` and copies backup1 (`+0x2000`) to the
  base before continuing.
- Normal state (`word0 == 0x24875cde`) selects A if `select_flag ==
  0xbeef3896` with valid flag `0xdead3897` and count `< 3`, or B for the
  alternate selector with its valid flag/count. If no effective image is
  available it prints `No effective image exists!` and returns 0.
- Upgrade state (`word0 == 0xabcde55a`) uses `will_select_flag`, increments the
  corresponding image loader count, resets to normal state after three
  attempts, and returns that image's base address. This bounds/fails over
  repeated boot attempts of a newly written image.

### Decompression and execution

Stage 1 checks `control_block + 0x08`:

- If it equals `0xdeadacb9`, the loader **skips decompression** and jumps
  directly to `running_image` at `0xc0000100`.
- Otherwise it inflates the gzip stream at `selected_image_base + 0x100` into
  `running_image` (`0x1c0000`) using zlib window bits `0x2f`, erasing 4 KiB
  sectors and writing output in `0x100`-byte chunks. On failure it prints
  `decompressing image is failed` and enters the loader command line.
- The loader boot path does **not** call the image header/checksum/HMAC
  validation functions (`0xc80058f0`, `0xc80059a4`, `0xc8005fc8`,
  `0xc8006154`); it relies on the control-block checksum and zlib gzip
  integrity (CRC32/ISIZE). It also does not validate the inner image header:
  it decompresses the whole payload and jumps to `0xc0000100`.

The executed code is therefore always `running_image` mapped at `0xc0000000`,
not `image_a`/`image_b` directly.

## Config containers and CRCs

`boot_cfg` (flash `0x3c0000`) holds config v2 at offset `0`; `user_cfg` (flash
`0x3c4000`) holds config v0 at offset `0` and config v1 at offset `0x1000`.
Each container starts with a `0x14`-byte header:

| Offset | Size | Field | Meaning |
|---:|---:|---|---|
| `+0x00` | 4 | magic | `0x64739458` |
| `+0x04` | 2 | `crc` | 16-bit checksum over the whole container |
| `+0x06` | 2 | `tlv_num` | number of TLVs |
| `+0x08` | 4 | `cfglen` | total bytes of TLV data following the header |
| `+0x0c` | 4 | `max_len` | total container capacity including the 0x14 header |
| `+0x10` | 4 | `version` | config version (0, 1, 2) |

TLVs start at `+0x14`: `u16 tag`, `u16 len`, then `len` value bytes, packed
with no padding. The parser walks `tlv_num` entries over exactly `cfglen`
bytes and requires `sum(4 + len) == cfglen`. `crc` is the 16-bit
one's-complement Internet checksum over the whole container (`0x14 + cfglen`
bytes) with the `crc` field temporarily zero: sum big-endian 16-bit words with
end-around carry and invert the result. The implementation is at `0xc0050b20`
and the checker at `0xc0050c14`.

`boot_cfg` v2 contains board settings including product name `GS116Ev2` (tag
`0x07d2`, 64 bytes), board MAC (tag `0x07d0`), and serial (tag `0x07d7`).
`user_cfg` v0/v1 contain user configuration and credentials-like data; never
commit or dump these values. Full struct layouts/values were analysed offline
and are intentionally not reproduced here. One user-config item used by the
patch is item **1039 (`0x040f`)**, a 1536-byte blob of 24 × 64-byte
NUL-terminated per-port descriptions, read/written through `0xc004c8dc` /
`0xc004ca0c`.

## Stock web upgrade validation vs normal boot path

The stock web/TFTP upgrade path validates the **outer** image much more
strictly than the loader boot path. For a patched image to be accepted by the
stock web UI it must satisfy:

1. **Header length fields** (`0xc004ae90`): `header[0x70] == 0x100` and
   `header[0x74] <= 0xbff00`.
2. **Total upload length** (web handler around `0xc00191b4`): received file
   size equals `header[0x70] + header[0x74]` (`0x100 + image_length`).
3. **Header+80 HMAC** at `0xee..0xfd` (`0xc004beb0`, called from the web path
   at `0xc0019148` and TFTP at `0xc004fae4`), as defined above.
4. **Payload byte-sum checksum** at `0x78` (`0xc004af08`, called at
   `0xc004c300` after flash write), error `image crc bad!`.
5. **Payload HMAC** at `0xde..0xed` (`0xc004bfc4`, called at `0xc004c300`),
   error `image md5 bad`.
6. **Header checksum** at `0xfe` (TFTP path at `0xc004fa84..0xc004fabc`): sum
   of header bytes with `0xfe` zeroed, compared with saved `0xfe`.
7. **Product-id compatibility** (TFTP at `0xc004f95c`): compares board product
   id from `boot_cfg` tag `0x07d2` (`GS116Ev2`) with outer header product id
   through a model-alias table (`GS116Ev2`, `JGS524Ev2`, `JGS516PE`,
   `JGS524PE`). Keep stock product `JGS516PE` and OEM `NETGEAR`. Netgear
   distributes this one image for GS116Ev2 and JGS516PE; JGS516PE is expected
   to be firmware-identical to GS116Ev2 but is **untested on hardware**.

Key/validation helper addresses: key expansion `0xc003f6e8` (seed `0x83`,
multiplier `0x343fd`, increment `0x269ec3`), HMAC-MD5 `0xc003f45c`, MD5
init/update/final `0xc003e620`/`0xc003f2b0`/`0xc003f3ac`, CRC32 `0xc0037e70`.

The stock web upgrade handler writes the **inactive** image partition relative
to the currently running image: if running image A it targets image B
(`0xcafe2012`), otherwise image A (`0xbeef3896`; code at
`0xc00191ec..0xc001922c`). It updates the control block to select/decompress
the new image on reboot, preserving the previous image as fallback. The HTTP
connection typically resets because the switch reboots immediately.

By contrast, the **normal loader boot path** only checks the control-block
checksum for selection and inflates the gzip stream; it does **not** check
outer header HMACs/checksums, outer header length fields (beyond zlib), or the
inner header. This means header rebuilds are still required for stock web
upgrade compatibility, while direct flash writes must keep the control block
consistent (see [patching-guide.md](patching-guide.md) and
[recovery.md](recovery.md)).
