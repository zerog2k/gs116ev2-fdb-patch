# Patching guide: extending GS116Ev2/JGS516PE V2.6.0.50

Related: [firmware format](firmware-format.md) · [build](build.md) ·
[protocol](protocol.md) · [live testing](live-testing.md) ·
[recovery](recovery.md)

This guide documents how the TLV `0x0015` FDB patch works and how to extend
the same image for other read-only purposes. The shared Netgear image is named
`JGS516PE_GS116Ev2`; the patch was tested on the **GS116Ev2** and is expected to
be firmware-identical on **JGS516PE**, but is **untested on JGS516PE hardware**. All unmodified image offsets are
file offsets in the logical inner image; virtual address = `0xc0000000 +
offset`. The handler source in this repository is `src/fdb_tlv_get.S` with
linker script `src/link.ld`; the stock binary is never committed.

## Code and data map

| Item | Virtual address | Inner file offset | Notes |
|---|---:|---:|---|
| `running_image` base / entry | `0xc0000000` / `0xc0000100` | `0x0` / `0x100` | executed image; header occupies `0x0..0xff` |
| `fdb_mac_getnext` | `0xc0038c44` | `0x38c44` | FDB enumeration API |
| `fdb_mac_getnext` stock loop helper | `0xc0038de8` | `0x38de8` | shows filter mask 1/2 and state setup |
| `fdb_get_mac_port_cnt` | `0xc003932c` | `0x3932c` | per-port learned count (CLI `port N fdb count`) |
| NSDP TLV descriptor table | `0xc00a4a20` | `0xa4a20` | 62 × 16-byte entries; lookup limit `0x3e` |
| NSDP descriptor lookup | `0xc0049438` | `0x49438` | scans at most 62 entries (`slti ...,0x3e`) |
| NSDP get dispatch | `0xc0043280` | `0x43280` | checks descriptor flags/get_type |
| NSDP TLV `0x001a` auth handler | `0xc0045764` | `0x45764` | validates 8-byte auth-v2 token (a0=&u16 len, a1=token); 0x0d wrong / 0x0e lockout |
| `__tlv_get_one` | `0xc0042ecc` | `0x42ecc` | `get_type=0` single-value dispatch, 0x40-byte output buffer |
| NSDP TLV append | `0xc0042d20` | `0x42d20` | appends `u16 id, u16 len, value` |
| NSDP response buffer cap | `0x5c0` | — | passed at `0xc0050a04`/`0xc0050a08`, `0xc0044018`/`0xc0044044` |
| Descriptor entry 20 | `0xc00a4b60` | `0xa4b60` | TLV `0x0015`, repurposed as read-only FDB get |
| Patched FDB handler | `0xc0164a00` | `0x164a00` | 760 bytes (`0x2f8`), name `fdb_tlv_get` |
| CLI dispatcher | `0xc0032820` | `0x32820` | top-level serial/web-debug CLI |
| UART output | `0xc0013200` | `0x13200` | polls `0xb8060014`, writes bytes to `0xb8060000` |
| Web debug handler | `0xc00270d0` | `0x270d0` | `/config/debug.htm`, `submitId=debug`, field `debugCmd` |
| Web upgrade handler | ~`0xc0018e74` | ~`0x18e74` | `/config/maintenance_firmware_upgrade.htm` |
| Loader stage 0 base/entry | `0xb9000000` / `0xb9000400` | flash `0x0` / `0x400` | main `0xb9000820`; not part of inner image |
| Loader stage 1 base/entry | `0xc8000000` / `0xc8004000` | flash `0x4000` | main `0xc8004a98`; not part of inner image |
| Loader → elite jump | `0xc8004658` → `0xc0000100` | — | after control-block select/decompress |

Additional stock helpers:

- `fdb_mac_getnext` record layout: `+0x00 u32 iftype` (1 = physical port,
  2 = trunk), `+0x04 u32 ifid`, `+0x08 u32 vid`, `+0x0c u8 mac[6]`
  (big-endian fields; 18 bytes used). Returns `0` with an entry, nonzero when
  no more entries/error.
- Filter mask `$a1`: bit0 selects port (`iftype=1`) filtering, bit1 selects
  trunk (`iftype=2`), bit2 selects VID. The filter/out struct is overwritten on
  each call, so re-seed it before every call. A zeroed 0x40-byte state buffer
  is safe initial state.
- Outer image validation/rebuild functions: outer length/limit `0xc004ae90`,
  payload checksum `0xc004af08`, payload HMAC `0xc004bfc4`, header+80 HMAC
  `0xc004beb0`, post-write checks `0xc004c300`, web upload length check
  `0xc00191b4`, inactive-image selection `0xc00191ec..0xc001922c`.
- Web debug submit-id: table entry `0x163acc` maps `submitId=debug` (string at
  `0xc015db94`) to handler `0xc00270d0`; field `debugCmd` is URL-decoded at
  `0xc001dedc` and passed to `cli_dispatch` at `0xc002724c`. CLI output is
  UART-only (`0xc0014078` → `0xc0014034` → `0xc0013588` → callback
  `0xc00132ac` → `0xc0013200`); the HTTP response does not contain output.

## Handler ABI and NSDP integration

`__tlv_get_one` (`0xc0042ecc`) zeroes a **0x40-byte output buffer** and calls
the descriptor's get handler with the MIPS o32 ABI:

- `$a0` = pointer to `u16 out_len`, pre-initialized to the request TLV value
  length
- `$a1` = pointer to request TLV value bytes
- `$a2` = pointer to the 0x40-byte zeroed output buffer
- return `$v0` = `0` on success (handler writes result length to `*(u16*)$a0`
  and result bytes to `$a2`); nonzero is a TLV error code

The handler preserves `$s0-$s7` and `$ra`, uses a `0x90`-byte stack frame, has
no `$gp`/GOT assumptions, and does not modify the request buffer. It calls the
existing firmware auth handler at `0xc0045764` with `a0 = &u16 auth_len (8)` at
`sp+0x88` and `a1 = request value + 2` (8-byte auth-v2 token). Nonzero auth
returns are propagated directly (`0x0d` -> NSDP `0x0d00` wrong token, `0x0e`
-> NSDP `0x0e00` lockout) without FDB access. Handler return `2` for invalid
request length maps through `__tlv_get_one` / `get_dispatch` to NSDP result
**`0x0200`** with blamed TLV `0x0015` (derived from disassembly/protocol
convention, not live-tested). A missing get handler (in stock firmware,
descriptor flags `0x02`, no handler) produces result `0x0300`.

Response data is appended as `u16 id, u16 len, value` into a **0x5c0-byte NSDP
response buffer**. The append helper enforces `current_len + value_len + 8 <=
max_output_len` (header/alignment overhead included) and fails that TLV if the
buffer is full. The handler's 64-byte maximum easily fits, but combining many
large TLVs in one NSDP request can exhaust `0x5c0` bytes.

### NSDP descriptor format

Each descriptor is 16 bytes, big-endian:

| Offset | Size | Field | Meaning |
|---:|---:|---|---|
| `+0x00` | 2 | `id` | TLV type (e.g. `0x0015`) |
| `+0x02` | 2 | `f2` | maximum TLV value length metadata (`0x0040` for entry 20) |
| `+0x04` | 1 | `flags` | bit0 = read allowed, bit1 = write allowed |
| `+0x05` | 1 | `get_type` | `0` = `__tlv_get_one`; `1..6` = bulk dispatch |
| `+0x06` | 2 | reserved | zero |
| `+0x08` | 4 | `get_handler` | get handler address |
| `+0x0c` | 4 | `set_handler` | set handler address (`0` = no write) |

The get path reads `flags` bit0, `get_type`, and `get_handler`; the set path
reads `flags` bit1 and `set_handler`. `f2` is not enforced on the get path; it
was kept `0x0040` to match the 64-byte handler buffer and stock dummy entry.

Entry 20 at file offset `0xa4b60` / virtual `0xc00a4b60`:

```text
stock:   0015 0040 0200 0000 0000 0000 0000 0000
patched: 0015 0040 0100 0000 c016 4a00 0000 0000
```

That is `id=0x0015`, `f2=0x0040`, `flags=0x01` (read-only), `get_type=0`,
`reserved=0`, `get_handler=0xc0164a00`, `set_handler=0`.

## How the patch works

The handler at `0xc0164a00` implements authenticated paged FDB enumeration:

1. Require request length (`*(u16*)$a0`) exactly `10`; otherwise return `2`
   without writing output.
2. Build local `u16 auth_len = 8` at `sp+0x88`, call firmware auth handler
   `0xc0045764` with `a0 = sp+0x88`, `a1 = request value + 2` (8-byte token).
   If return nonzero (`0x0d` wrong token, `0x0e` lockout), return that value
   directly without modifying output or calling `fdb_mac_getnext`.
3. After successful auth, read big-endian `u16 start` from request bytes
   `0..1`. If `start == 0xffff`, return the terminal empty page immediately
   (auth still required first).
4. Enumerate with sweep flag `1` first:
   - physical ports filter ids `0..16` (17 ids): filter `iftype=1, ifid=id`,
     `filter_mask=1`;
   - trunks filter ids `0..8` (9 ids): filter `iftype=2, ifid=id`,
     `filter_mask=2`;
   - for each interface zero the 0x40-byte state buffer, re-seed the 8-byte
     filter/out struct before every `fdb_mac_getnext` call, and loop until it
     returns nonzero.
5. If the complete flag=1 sweep yields **zero** successful entries, repeat the
   entire sweep with flag `0` (ports then trunks). Any successful flag=1 entry
   (even one skipped by `start`) commits to flag=1, so page selection is
   deterministic across pages. If both sweeps are empty, return
   `next_start=0xffff, count=0, length=4`.
6. Logically concatenate entries in sweep order: ports `0..16`, then trunks
   `0..8`, preserving `getnext` order within each interface. Skip `start`
   entries, collect up to **6** compact 10-byte records into output+4; on a
   7th matching entry return `next_start=start+6`, count 6, length 64. If the
   sweep ends with `N <= 6` entries, return `next_start=0xffff`, count `N`,
   length `4 + 10*N`.

Compact record layout (10 bytes, big-endian):

```text
u8  iftype     raw FDB iftype (1 = port, 2 = trunk)
u8  ifid       raw FDB ifid (returned 1-based for physical ports)
u16 vid        VLAN id
u8  mac[6]     MAC address
```

Live behaviour confirmed that input filter ids are **0-based** (filter id `0`
finds physical port 1) while the returned record `ifid` is **1-based**. The
handler passes raw iftype/ifid through unchanged. It does not deduplicate: if
live hardware treats filter id `0` as a wildcard, duplicate records could
appear; deduplication belongs in clients (currently the lab trace showed no
duplicates). The handler is stateless and re-enumerates from interface 0 on
every page request, so high `start` cursors cost O(entries up to `start`)
hardware calls.

### Free-space limits

- Stock inner image ends at file offset `0x1649fc` (length `0x1649fc`).
- Handler is appended at aligned offset `0x164a00` (virtual `0xc0164a00`); the
  four-byte gap `0x1649fc..0x1649ff` is zero-filled. New code must not
  overlap the startup `.data` copy range ending at `0xc01649fc` or BSS range
  at `0xdd...`.
- `running_image` partition is `0x200000` bytes; free space after the stock
  inner image is `0x9b604` bytes minus the appended handler/gap. The patched
  inner image is `0x164cf8` bytes (`0x164a00 + 0x2f8`).
- `image_a` and `image_b` are each `0xc0000` bytes. The maximum accepted outer
  payload (`image_length`) is `0xbff00`; the current patched outer image is
  `0x5d969` bytes, leaving ample room. The loader's generic check allows up to
  `0x17ff00`, but stock web/TFTP upgrade rejects payloads above `0xbff00`.

## Extending the firmware

### Add or change a TLV

1. Choose an unused descriptor entry (entry 21 at `0xc00a4b70` / id `0x0016`
   is the next dummy). Do **not** add a 63rd entry without patching the
   `0x3e` lookup limit at `0xc0049454` and relocating following string data at
   `0xa4e00`.
2. Set the descriptor `id`, `flags` (`0x01` read-only), `get_type=0` (or a
   bulk type if you implement that ABI), `f2` to the declared maximum value
   length, and `get_handler` to your function's virtual address.
3. Place code in the inner image's free space (at/after `0xc01649fc`; aligned
   preferred) and keep it within `running_image`/outer payload limits.
4. Remember the 0x40-byte output buffer per TLV and the shared 0x5c0-byte NSDP
   response budget. Large data must be paged or split across multiple TLVs.
5. Rebuild the inner/outer headers and verify with the standard scripts.

### Change the handler

Edit `src/fdb_tlv_get.S` (or add a new `.S`), adjust `src/link.ld` placement
if the entry moves, update descriptor `get_handler` accordingly, and rebuild.
The handler uses absolute `jal 0xc0045764` (auth) and `jal 0xc0038c44` (FDB), so
the link address must match where the bytes are placed in the inner image. Preserve callee-saved registers,
stack alignment, and the ABI above; avoid `$gp`/`jalr` unless you know the
firmware register state. Verify disassembly, branch targets, and emulation
before flashing.

### Add a CLI or HTTP hook

- **CLI:** add a command/subcommand to `cli_dispatch` (`0xc0032820`) and its
  parser data. CLI output goes only through UART putchar (`0xc0013200` polls
  `0xb8060014`, writes `0xb8060000`); it is not returned in HTTP responses.
  The existing `/config/debug.htm` debug handler (`0xc00270d0`, `submitId=debug`,
  field `debugCmd`) already forwards any command to `cli_dispatch` at
  `0xc002724c`, with no command whitelist, but output still requires UART.
  Be careful: many CLI commands mutate switch state; expose only read-only
  commands.
- **HTTP:** the stock web UI has no FDB page/endpoint. Adding one requires
  integrating with the embedded web server's routing table, session/auth
  checks, and response buffering; the debug page only calls the CLI and does
  not capture its output. This is much more invasive than an NSDP TLV and is
  not implemented here.
- **NSDP** is the simplest network hook: reuse descriptor slots and the
  existing get dispatch/append path.

### Rebuild inner and outer headers

After patching code/descriptors:

1. Update inner header fields `0x74` (length), `0x78` (payload byte sum),
   `0xde` (payload HMAC), `0xee` (header+80 HMAC), `0xfe` (header checksum),
   and keep `0xff = 0`. Leave inner version `0.0.0.0` unchanged.
2. Recompress the inner image with the deterministic gzip header described in
   [firmware-format.md](firmware-format.md) (filename `elite.bin`, mtime
   `0x64522593`, XFL 0, OS 3).
3. Copy the stock outer header, set the outer version at `0x10` to the custom
   version (`2.6.0.50p2`), keep OEM `NETGEAR` and product `JGS516PE`, and
   recompute outer `0x74`, `0x78`, `0xde`, `0xee`, `0xfe`.
4. Ensure `0x100 + outer image_length == file length`, outer length
   `<= 0xc0000`, and payload length `<= 0xbff00`.
5. Run `make verify` (and `make test`) before deploying. See
   [versioning.md](versioning.md) for the 10-character web display limit.

### Flashing paths

**Preferred: stock web upgrade.** Upload the generated outer image through
`POST /config/maintenance_firmware_upgrade.htm` with only the `UpdateSys` file
part (see [live-testing.md](live-testing.md)). The stock app writes the
inactive image partition, updates the control block to select/decompress it on
reboot, and preserves the other partition as fallback. All outer header
validations in [firmware-format.md](firmware-format.md) must pass.

**Direct `running_image` / partition write (advanced, higher risk).** With an
external SPI programmer or another verified flash access path, you can write
the patched inner image directly to `running_image` at flash `0x1c0000` while
leaving the control block `+0x08` decompressed flag `0xdeadacb9`; remember raw
flash is 4-byte word-swapped. Alternatively write the outer/payload to
`image_a`/`image_b`, set control-block `+0x08 = 0xfaedbeef` so the loader
re-decompresses it on boot, and recompute all control-block copies/checksums.
Either approach bypasses the stock web checks and can brick the switch if any
byte/flag is wrong; make a full backup first and follow
[recovery.md](recovery.md).

## Testing process

1. **Synthetic unit tests** (`make test`): no firmware needed; test header
   formulas, descriptor packing, record/page encoding, and edge cases.
2. **Offline verifier** (`make verify`): verifies stock/patched inner/outer
   headers, all HMAC/checksum formulas, gzip round-trip (zlib `wbits=31/47`),
   exact descriptor bytes, handler placement/size, and disassembly invariants.
   The reference verifier performs 1123 checks and ends with `ALL ... CHECKS
   PASSED`.
3. **Disassembly checks**: capstone disassembles all 760 handler bytes (190
   MIPS32 BE instructions), checks exactly two calls in order (`jal
   0xc0045764` auth at `0xc0164a54`, `jal 0xc0038c44` FDB at `0xc0164b30`),
   all 22 branch targets stay inside the handler, no
   `$gp`/`jalr`/`syscall`/`break`, frame size/register save/restore, output
   bounds `<= 0x3f`, length==10 validation, and auth ABI (`auth_len=8` at
   `sp+0x88`, token pointer `request+2`).
4. **Unicorn emulation**: models firmware `0xc0045764` auth handler and
   `fdb_mac_getnext` with synthetic stubs and checks valid token, wrong token
   `0x0d` (NSDP `0x0d00`), lockout `0x0e` (NSDP `0x0e00`), token pointer/length
   ABI, no FDB calls on auth failure, invalid request lengths (return 2, no
   auth/writes), `start=0xffff` still requiring auth, empty tables and
   fallback sweep order (26 probes with flag=1 then 26 with flag=0), filter
   order ports `0..16` then trunks `0..8`, paging/cursor boundaries, flag=1
   commit when `start` skips entries, terminal `start=0xffff` with valid auth,
   register/stack preservation, and no output-buffer overrun. Caveat: the
   emulation harness relocates addresses at/above `0x80000000` under the same
   low 28 bits/top nibble 0 because this Unicorn MIPS build cannot map high
   addresses; the handler has no absolute data/`$gp` references, so behavior
   is equivalent.
5. **Live validation**: after a full backup, flash via the stock web UI, check
   boot/UART messages, send read-only NSDP TLV `0x0015` pages, compare with
   `port N fdb count` on UART, and integrate with dragoman's backend. Never
   send CLI write commands during validation; see
   [live-testing.md](live-testing.md) and [protocol.md](protocol.md).
