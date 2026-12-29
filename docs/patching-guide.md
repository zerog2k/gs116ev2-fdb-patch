# Patching guide: extending GS116Ev2/JGS516PE V2.6.0.50

Related: [firmware format](firmware-format.md) · [build](build.md) ·
[protocol](protocol.md) · [live testing](live-testing.md) ·
[recovery](recovery.md)

This guide documents how the TLV `0x0015` FDB patch and the TLV `0xB000`
port-name read/write patch work and how to extend the same image for other
purposes. The shared Netgear image is named `JGS516PE_GS116Ev2`; the patch was
tested on the **GS116Ev2** and is expected to be firmware-identical on
**JGS516PE**, but is **untested on JGS516PE hardware**. All unmodified image
offsets are file offsets in the logical inner image; virtual address =
`0xc0000000 + offset`. The handler sources in this repository are
`src/fdb_tlv_get.S` (linker script `src/link.ld`, address `0xc0164a00`),
`src/port_name_tlv.S` (linker script `src/port_name_link.ld`, address
`0xc0164d00`), `src/port_name_set_tlv.S` (linker script
`src/port_name_set_link.ld`, address `0xc0164e30`), `src/nsdp_auth_guard.S`
(linker script `src/nsdp_auth_guard_link.ld`, address `0xc0165030`), and
`src/nsdp_parser_guard.S` (linker script `src/nsdp_parser_guard_link.ld`,
address `0xc01650b0`); the stock binary is never committed.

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
| NSDP TLV `0x001a` auth handler (stock) | `0xc0045764` | `0x45764` | validates 8-byte auth-v2 token (a0=&u16 len, a1=token); 0x0d wrong / 0x0e lockout; since p5 the TLV/descriptor path calls it only via the guard |
| NSDP state / expected token / failure counter | `0xdd00c034` / `0xdd00c043` / `0xdd00c04b` | — | init zeroes 25 bytes at `0xc0043f68`; TLV `0x0017` getter `0xc00454fc` publishes expected token (memcpy at `0xc0045714`) |
| NSDP TLV `0x0017` salt getter | `0xc00454fc` | `0x454fc` | writes expected auth-v2 token at `0xdd00c043`; since p5 all-zero is the uninitialized sentinel |
| NSDP TLV parser | `0xc0043610` | `0x43610` | TLV loop over `s1=0x20..s4`; p5/p6 patch `0x43754`/`0x43848`/`0x4384c` to guard entry points |
| `__tlv_get_one` | `0xc0042ecc` | `0x42ecc` | `get_type=0` single-value dispatch, 0x40-byte output buffer |
| `__tlv_get_bulk` | `0xc0042fac` | `0x42fac` | `get_type=1` loops port `1..port_count`, passing a 1-byte port request to `__tlv_get_one` |
| Port count API | `0xc0031a64` | `0x31a64` | returns cached port count (`0xdd0114ac`; 16 on GS116Ev2/JGS516PE) |
| Config read API | `0xc004c8dc` | `0x4c8dc` | `(id, buf, len)` returns 0 on success / 4 on failure; type-4 blob copy via `0xc0051444` |
| Config write API | `0xc004ca0c` | `0x4ca0c` | `(id, buf, len)`; writes/persists config items (including 1039); group index 1 callback `0xc0042980` persists writes via this API |
| Config 1039 (`0x040f`) | — | — | 1536 bytes = 24 × 64-byte port descriptions; port `p` at `(p-1)*64` |
| NSDP TLV append | `0xc0042d20` | `0x42d20` | appends `u16 id, u16 len, value` |
| NSDP response buffer cap | `0x5c0` | — | passed at `0xc0050a04`/`0xc0050a08`, `0xc0044018`/`0xc0044044` |
| Descriptor entry 20 | `0xc00a4b60` | `0xa4b60` | TLV `0x0015`, repurposed as read-only FDB get (`get_type=0`) |
| Descriptor entry 21 | `0xc00a4b70` | `0xa4b70` | stock dummy `0x0016`, repurposed as read/write port-name TLV `0xB000` (`flags=0x03`, `get_type=1`) |
| Descriptor entry 23 | `0xc00a4b90` | `0xa4b90` | stock TLV `0x001a` set-only (`flags=0x02`, set_handler `0xc0045764`); p5/p6 set_handler is auth guard `0xc0165030` |
| Patched FDB handler | `0xc0164a00` | `0x164a00` | 760 bytes (`0x2f8`), name `fdb_tlv_get`; p5/p6 calls guard `0xc0165030` at `0xc0164a54` |
| Patched port-name get handler | `0xc0164d00` | `0x164d00` | 304 bytes (`0x130`), name `port_name_tlv_get` |
| Patched port-name set handler | `0xc0164e30` | `0x164e30` | 500 bytes (`0x1f4`), name `port_name_tlv_set` |
| Patched auth-v2 guard | `0xc0165030` | `0x165030` | 120 bytes (`0x78`), name `nsdp_auth_v2_set` |
| Patched NSDP parser guard | `0xc01650b0` | `0x1650b0` | 72 bytes (`0x48`), name `nsdp_parser_guard`; header entry `0xc01650b0`, value entry `0xc01650c4` |
| Parser patch site (header check) | `0xc0043754` | `0x43754` | stock `sltu v0,s1,s4` (`0234102b`) -> `j 0xc01650b0` (`0805942c`) |
| Parser patch site (value loop) | `0xc0043848` | `0x43848` | stock `j 0xc004375c` (`08010dd7`) -> `j 0xc01650c4` (`08059431`) |
| Parser patch site (delay slot) | `0xc004384c` | `0x4384c` | stock `sltu v0,s1,s4` (`0234102b`) -> `nop` (`00000000`) |
| Write-parser DHCP-mode branch patch site (p6) | `0xc0043d3c` | `0x43d3c` | stock `bne v1,v0,0xc0043ddc` (`14620027`) -> `beq zero,zero,0xc0043ddc` (`10000027`); delay slot `0x43d40` `24020006` sets `v0=6` -> NSDP result `0x0600` (CVE-2020-35226; no handler change) |
| Web port-description handler | `0xc0028f94` | `0x28f94` | stock ASP handler; reads/writes config 1000 and 1039, updates 64-byte record for port |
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
p5/p6 auth-v2 guard at `0xc0165030` with `a0 = &u16 auth_len (8)` at `sp+0x88`
and `a1 = request value + 2` (8-byte auth-v2 token); the guard validates the
length and published-token sentinel, then tail-jumps to stock `0xc0045764`.
Nonzero auth returns are propagated directly (`0x0d` -> NSDP `0x0d00` wrong or
uninitialized token, `0x0e` -> NSDP `0x0e00` lockout, `5` TLV value error)
without FDB access. Handler return `2` for invalid
request length maps through `__tlv_get_one` / `get_dispatch` to NSDP result
**`0x0200`** with blamed TLV `0x0015` (derived from disassembly/protocol
convention, not live-tested). A missing get handler (in stock firmware,
descriptor flags `0x02`, no handler) produces result `0x0300`.

Response data is appended as `u16 id, u16 len, value` into a **0x5c0-byte NSDP
response buffer**. The append helper enforces `current_len + value_len + 8 <=
max_output_len` (header/alignment overhead included) and fails that TLV if the
buffer is full. The handler's 64-byte maximum easily fits, but combining many
large TLVs in one NSDP request can exhaust `0x5c0` bytes.

### Port-name TLV `0xB000` get/set ABI

The get handler at `0xc0164d00` (`port_name_tlv_get`) is a bulk get handler
(`get_type = 1`) with the same o32 get ABI as above (`$a0` = `&u16 out_len`,
`$a1` = request value, `$a2` = 0x40-byte output buffer). Its stack frame is
`0x430` bytes, 8-byte aligned: `sp+0x00..0x0f` is the o32 outgoing argument
area, `sp+0x10..0x40f` is a 1024-byte config buffer, and `$s0-$s3`/`$ra` are
saved at `sp+0x410..0x420`. It requires request length exactly `1` (else return
`4`, TLV length error), validates port `1..port_count` via `0xc0031a64` and
`<= 16` (else return `5`, TLV value error), zeroes the target 64-byte record
inside the buffer, and calls `0xc004c8dc(1039, buffer, port * 64)` with the
buffer at `sp+0x10`. A nonzero config read returns `2` (explicit config
failure, not a length error) without touching `out_len` or output. On success
it emits `[port][description bytes up to 63, stopping at NUL]` and sets
`out_len = 1 + count`; an empty description is the 1-byte `[port]` value.

The set handler at `0xc0164e30` (`port_name_tlv_set`) is called by stock NSDP
set dispatch only after the stock write parser has validated the required
TLV `0x001a` auth-v2 preamble (no auth bytes are placed inside the `0xB000`
value). Set ABI:

- `$a0` = pointer to `u16 request_len` (request TLV value length)
- `$a1` = pointer to request TLV value (`u8 port` + 0..63 description bytes)
- `$a2` = pointer to 64-byte zeroed scratch buffer (unused)
- return `$v0` = `0` success, `4` TLV length error, `5` TLV value error, `2`
  config read/write failure. `out_len` and the scratch/output buffer are never
  modified.

The set handler stack frame is `0x630` bytes, 8-byte aligned:
`sp+0x00..0x0f` outgoing argument area, `sp+0x10..0x60f` 1536-byte config
buffer, and saved `$s0`, `$s1`, `$s3`, `$s4`, `$ra` at `sp+0x610..0x620`.
Request length must be `1..64` (length 1 clears; length 2..64 sets 1..63 name
bytes); invalid length returns `4`. Port must be `1..port_count` (via
`0xc0031a64`) and `<= 16`, and every name byte must be printable ASCII
`0x20..0x7e`; otherwise return `5`. It zeroes the 1536-byte buffer, calls
`0xc004c8dc(1039, buffer, 1536)` (nonzero -> `2`), computes
`record = buffer + (port - 1) * 64`, and compares the existing NUL-terminated
record with the requested name plus NUL. If identical it skips the write and
returns `0` to avoid unnecessary flash wear. Otherwise it zeroes all 64 record
bytes, copies the name bytes (leaving the trailing NUL), and calls
`0xc004ca0c(1039, buffer, 1536)` (nonzero -> `2`). `0xc004ca0c` is the stock
config write API used by the web UI; the stock group-index-1 callback
`0xc0042980` persists writes through it, so successful writes follow the same
persistence path as web UI port-description changes (offline-verified via
disassembly/emulation, not live-tested). Each changed write rewrites the full
1536-byte config item.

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

Entry 21 at file offset `0xa4b70` / virtual `0xc00a4b70`:

```text
stock:   0016 0040 0200 0000 0000 0000 0000 0000
p3:      b000 0040 0100 0000 c016 4d00 0000 0000
p4-p6:   b000 0040 0300 0000 c016 4d00 c016 4e30
```

p4-p6 set `id=0xB000`, `f2=0x0040`, `flags=0x03` (read+write),
`get_type=0x01` (bulk per-port), `reserved=0`, `get_handler=0xc0164d00`, and
`set_handler=0xc0164e30`.

Entry 23 at file offset `0xa4b90` / virtual `0xc00a4b90`:

```text
stock:   001a 0008 0200 0000 0000 0000 c004 5764
p5/p6:   001a 0008 0200 0000 0000 0000 c016 5030
```

p5/p6 keep `id=0x001a`, `f2=0x0008`, `flags=0x02` (write allowed),
`get_type=0`, `reserved=0`, `get_handler=0` and redirects only
`set_handler` from stock `0xc0045764` to the auth-v2 guard `0xc0165030`.

## How the patch works

The handler at `0xc0164a00` implements authenticated paged FDB enumeration:

1. Require request length (`*(u16*)$a0`) exactly `10`; otherwise return `2`
   without writing output.
2. Build local `u16 auth_len = 8` at `sp+0x88`, call the p5/p6 auth-v2
   guard `0xc0165030` with `a0 = sp+0x88`, `a1 = request value + 2` (8-byte token).
   The guard requires length 8, rejects the all-zero uninitialized expected
   token sentinel with `0x0d` without touching stock state, and otherwise
   tail-jumps to stock auth `0xc0045764`. If return nonzero (`0x0d` wrong or
   uninitialized token, `0x0e` lockout, `5` bad TLV length), return that value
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

### Auth-v2 guard implementation (p5, retained in p6)

`nsdp_auth_v2_set` (`0xc0165030`, 30 instructions / 120 bytes) is a
tail-jumping wrapper for stock TLV `0x001a`:

1. `lhu $t0, 0($a0)`; require exactly `8`, else return `5` (TLV value error)
   without reading token bytes or touching stock auth state.
2. `lui $t0, 0xdd01` and eight `lbu` loads from `0xdd00c043..0xdd00c04a`
   (unaligned-safe; no `lw` at `0xdd00c043`), OR-reduced into `$t1`.
3. If `$t1 == 0` (all-zero expected token = uninitialized sentinel), return
   `0x0d` without calling stock auth or touching the failure counter.
4. Otherwise `j 0xc0045764` with `$a0`, `$a1`, `$ra`, and `$sp` untouched, so
   stock memcpy/memcmp/failure-counter/lockout behavior is preserved.

Zero is reserved as the uninitialized sentinel; token publication remains via
the stock TLV `0x0017` getter at `0xc00454fc` (memcpy at `0xc0045714`).
Stock V2.6.0.50 and p2-p4 zero `lhu(a0)` bytes into an 8-byte local buffer with
no length check and compared 8 bytes without checking initialization, so
after boot before the first `0x0017` read a zero-length or 8-byte all-zero
token authenticated (CVE-2020-35231; CVE-2020-231-style issue). The V2.6.0.48
release note is vague and stock V2.6.0.50/p4 still had the bug; p5 adds this
guard. p6 later fixes the stock unauthenticated lone DHCP-mode write
(CVE-2020-35226, below); remaining weaknesses include CVE-2020-35221 weak token
derivation, CVE-2020-35229 token reuse, CVE-2020-35222 unauthenticated reads,
CVE-2020-35225 write-string overflows, stock paths that bypass the auth-v2
descriptor/handler, and web UI CVEs (see
[security-and-licensing.md](security-and-licensing.md#known-remaining-limitations--not-fixed-by-p6)).

### NSDP parser bounds guard implementation (p5, retained in p6)

The stock parser `0xc0043610` walks TLVs from `s1=0x20` against received
length `s4`; `0x43754` only compared `s1 < s4` before reading a 4-byte header,
and the next-offset computation `0x43838..0x43844` masked `s1` to 16 bits
without rejecting wrap (leaving the full 32-bit sum in `$v0`).
`nsdp_parser_guard` (`0xc01650b0`, 18 instructions / 72 bytes) provides two
entry points:

- `nsdp_header_guard` (`0xc01650b0`): `addiu v0,s1,4`; `sltu v0,s4,v0`;
  `xori v0,v0,1`; `j 0xc004375c`; `nop` — `v0=1` iff `s1+4 <= s4`, then back
  to the stock `beqz v0,0x43850` branch.
- `nsdp_value_guard` (`0xc01650c4`): uses `srl t0,v0,16` + `bnez` to reject
  any pre-mask sum `>= 0x10000` (a 16-bit wrap); then re-checks the masked
  next offset's 4-byte header fits (`addiu t0,s1,4`; `sltu t0,s4,t0`; `bnez`
  reject). On success it sets `v0=1`; on either failure it sets `v0=0` into the
  stock branch, then jumps to `0xc004375c`. (`sltiu ...,0x10000` is not
  encodable as a MIPS32 16-bit immediate, so the high-word test is used.)
  Checking the next header here ensures every TLV is bounds-checked, not only
  the first one reached through `0x43754`.

The three patch sites are listed in the code map above; stock bytes are
verified before patching and patched bytes after. The guards cover these
documented parser sites, not a complete audit of every NSDP parser path.

### Unauthenticated lone DHCP-mode write fix (p6, CVE-2020-35226)

In the stock NSDP write parser around `0xc0043d18-0xc0043d74` (file offsets
`0x43d18-0x43d74`), writes whose first TLV is `0x001a` take the authenticated
auth-v2 path. Otherwise, when the request's total TLV count is `1` and its
first TLV tag is `0x000b` (DHCP-mode), stock code dispatched the DHCP-mode set
handler `0xc0044e30` without authentication. That special case is
CVE-2020-35226.

p6 replaces one 4-byte word at file offset `0x43d3c` / virtual address
`0xc0043d3c`:

- stock: `14620027` (`bne v1,v0,0xc0043ddc`), delay slot at `0x43d40`
  `24020006` (`addiu v0,zero,6`);
- p6: `10000027` (`beq zero,zero,0xc0043ddc`) — unconditional branch to the
  existing unauthenticated-write rejection path at `0xc0043ddc`;
- the unchanged delay slot sets `$v0=6`, so the resulting NSDP result is
  **`0x0600`** and DHCP mode is unchanged;
- authenticated requests with TLV `0x001a` followed by TLV `0x000b` still take
  the earlier authenticated path and remain available; no new handler or
  handler change is needed (the inner image size stays `0x1650f8`).

The build verifies stock bytes before patching and patched bytes afterward,
and the offline verifier checks both words, disassembles the patched branch to
`0xc0043ddc`, and checks the rejection delay slot. After p5 no other
unauthenticated NSDP write path is known. p6 was live-tested on GS116Ev2 on
2026-12-29: an unauthenticated lone TLV `0x000b` write containing the switch's
current DHCP mode (`0x00`) returned result `0x0600` and DHCP mode stayed
`0x00`; a normal authenticated TLV `0x0015` read still worked. p5 was also
live-tested on GS116Ev2 on 2026-12-29.

### Port-name get/set implementation (p4)

`port_name_tlv_get` (`0xc0164d00`, 76 instructions / 304 bytes):

1. Require request length (`*(u16*)$a0`) exactly `1`; otherwise return `4`
   without touching `out_len` or output.
2. Read `port = request[0]`; reject `0`, values above `port_count` returned by
   `0xc0031a64`, and values above `16` with return code `5`.
3. Compute `record = sp + 0x10 + (port - 1) * 64` and zero that 64-byte record
   inside the 1024-byte config buffer at `sp+0x10`.
4. Call `0xc004c8dc(1039, sp+0x10, port * 64)`. Nonzero return -> return `2`
   (no output changes, no empty-[port] fallback).
5. Emit `port` at output[0], copy up to 63 description bytes stopping at NUL,
   write `out_len = 1 + copied`, return `0`.

`port_name_tlv_set` (`0xc0164e30`, 125 instructions / 500 bytes):

1. Require request length `1..64`; `0` or `> 64` returns `4`.
2. Read `port = request[0]`; reject `0`, values above `port_count` from
   `0xc0031a64`, and values above `16` with return code `5`.
3. Validate every one of the `len - 1` name bytes is in `0x20..0x7e`; any
   other byte returns `5` before any config access.
4. Zero the 1536-byte local buffer, call `0xc004c8dc(1039, sp+0x10, 1536)`;
   nonzero returns `2`.
5. Compare the existing record at `buffer + (port - 1) * 64` against the
   requested name bytes followed by NUL. If equal, skip the config write and
   return `0`.
6. Otherwise zero all 64 record bytes, copy the name bytes leaving the NUL,
   call `0xc004ca0c(1039, sp+0x10, 1536)`; nonzero returns `2`, else return
   `0`.

Neither handler has `$gp`, `jalr`, `syscall`, or `break`; all branches stay
inside the handler. The only calls are `0xc0031a64` then `0xc004c8dc` in the
get handler, and `0xc0031a64`, `0xc004c8dc`, `0xc004ca0c` in the set handler.

### Free-space limits

- Stock inner image ends at file offset `0x1649fc` (length `0x1649fc`).
- The FDB handler is appended at aligned offset `0x164a00` (virtual
  `0xc0164a00`), 760 bytes (`0x2f8`, ends `0x164cf8`); the four-byte gap
  `0x1649fc..0x1649ff` is zero-filled. The port-name get handler follows at
  aligned offset `0x164d00` (virtual `0xc0164d00`), 304 bytes (`0x130`, ends
  `0x164e30`), after an 8-byte zero gap `0x164cf8..0x164cff`. The port-name
  set handler follows immediately at `0x164e30` (virtual `0xc0164e30`), 500
  bytes (`0x1f4`), ending at `0x165024`. p5 adds a 12-byte zero gap
  `0x165024..0x16502f`, then the auth-v2 guard at `0x165030` (virtual
  `0xc0165030`), 120 bytes (`0x78`), ending at `0x1650a8`; after an 8-byte
  zero gap `0x1650a8..0x1650af`, the parser guard is at `0x1650b0` (virtual
  `0xc01650b0`), 72 bytes (`0x48`), ending at `0x1650f8`. New code must not
  overlap the startup `.data` copy range ending at `0xc01649fc` or BSS range
  at `0xdd...`.
- `running_image` partition is `0x200000` bytes; free space after the stock
  inner image is `0x9b604` bytes minus the appended handlers/gaps. The p5/p6
  patched inner image is `0x1650f8` bytes (p6 only changes four stock bytes,
  so the size is unchanged).
- `image_a` and `image_b` are each `0xc0000` bytes. The maximum accepted outer
  payload (`image_length`) is `0xbff00`; the current p6 patched outer image is
  `0x5db61` bytes (383,841), leaving ample room. The loader's generic check
  allows up to `0x17ff00`, but stock web/TFTP upgrade rejects payloads above
  `0xbff00`.
- Pinned p6 SHA-256 values (p5 inner/outer hashes are retained in
  `scripts/check_no_firmware.py` history): FDB handler
  `9a80d8b91bf46905b00086a9e87ef7aa071491d4f9679e88124b857dcd6b6ea6`, port-name
  get handler `7b7e535abaa1c5d89b21cb670981865f8e4abf55198c60369367674942f8e564`,
  port-name set handler
  `77ca53a1f9fefcf25cdde495ba680af998f0d1ec8a0505943f0dbad55a292ae2`, auth-v2
  guard `3727d7960c7a219f9046167f0a42b380571aa93605c16517e949e0da59fecfae`,
  parser guard
  `d436f1b59206a7ec8e3fdb9e65dfe125b42684b59cd8b3bcabc9fc72079523b6`,
  patched inner
  `164a630abea516d4c59b8730df2525a58370df751d3b51ed29c2ef7a51848289`, patched
  outer `916f720b304e25856a90e012de3b6a16534d82add93559fba03cb1f53487dd6a`.

## Extending the firmware

### Add or change a TLV

1. Entries 20 (`0x0015`), 21 (`0xB000`), and 23 (`0x001a`) are used; all 62
   descriptor entries are populated. Choose another repurposable entry or do
   **not** add a 63rd entry without patching the `0x3e` lookup limit at
   `0xc0049454` and relocating following string data at `0xa4e00`.
2. Set the descriptor `id`, `flags` (`0x01` read-only, `0x03` read+write),
   `get_type` (`0` for `__tlv_get_one`, `1` for per-port bulk), `f2` to the
   declared maximum value length, `get_handler` to your get function's virtual
   address, and `set_handler` to your set function's virtual address (or `0`
   when read-only).
3. Place code in the inner image's free space (at/after `0xc01649fc`; aligned
   preferred) and keep it within `running_image`/outer payload limits.
4. Remember the 0x40-byte output buffer per TLV and the shared 0x5c0-byte NSDP
   response budget. Large data must be paged or split across multiple TLVs.
5. Rebuild the inner/outer headers and verify with the standard scripts.

### Change the handler

Edit `src/fdb_tlv_get.S`, `src/port_name_tlv.S`,
`src/port_name_set_tlv.S`, `src/nsdp_auth_guard.S`, or
`src/nsdp_parser_guard.S` (or add a new `.S`), adjust the linker script
placement if an entry moves, update descriptor handlers/parser patch sites
accordingly, and rebuild. `fdb_tlv_get` uses absolute `jal 0xc0165030` (p5/p6
auth guard, which tail-jumps to stock `0xc0045764`) and `jal 0xc0038c44`
(FDB); `port_name_tlv_get` uses absolute `jal 0xc0031a64` (port count) and
`jal 0xc004c8dc` (config read); `port_name_tlv_set` uses absolute `jal
0xc0031a64` (port count), `jal 0xc004c8dc` (config read), and `jal
0xc004ca0c` (config write); the auth guard tail-jumps to `0xc0045764`; the
parser guard jumps back to stock parser branch `0xc004375c`. The link address
must match where the bytes are placed in the inner image. Preserve
callee-saved registers, stack alignment, and the ABIs above; avoid
`$gp`/`jalr` unless you know the firmware register state. Verify disassembly,
branch targets, and emulation before flashing.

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
   version (`2.6.0.50p6`), keep OEM `NETGEAR` and product `JGS516PE`, and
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
   exact descriptor bytes for entries 20, 21, and 23, exact stock/patched
   parser bytes at `0x43754`/`0x43848`/`0x4384c`, exact stock/patched write
   parser branch bytes at `0x43d3c` (`14620027` -> `10000027`) plus the
   `0x43d40` rejection delay slot, the patched branch disassembly to
   `0xc0043ddc`, all five handler placements (including zero gaps) and sizes,
   and disassembly invariants. The reference verifier performs 1829 checks and
   ends with `ALL ... CHECKS PASSED`.
3. **Disassembly checks**: capstone disassembles all 760 FDB handler bytes
   (190 MIPS32 BE instructions), checks exactly two calls in order (`jal
   0xc0165030` p5/p6 auth guard at `0xc0164a54`, `jal 0xc0038c44` FDB at
   `0xc0164b30`), all 22 branch targets stay inside the handler, no
   `$gp`/`jalr`/`syscall`/`break`, frame size/register save/restore, output
   bounds `<= 0x3f`, length==10 validation, and auth ABI (`auth_len=8` at
   `sp+0x88`, token pointer `request+2`). It also disassembles all 304
   port-name get handler bytes (76 instructions, 8 branches), checks exactly
   two calls in order (`jal 0xc0031a64` port count at `0xc0164d40`, `jal
   0xc004c8dc` config read at `0xc0164d94`), branch targets inside the
   handler, no `$gp`/`jalr`/`syscall`/`break`, `0x430` frame and
   `$s0-$s3`/`$ra` save/restore, request length==1, error codes 4/5/2, port
   bound `<=16`, config id 1039 into `sp+0x10` with `port*64` read length,
   and 63-byte name cap. It disassembles all 500 port-name set handler bytes
   (125 instructions, 18 branches), checks exactly three calls in order (`jal
   0xc0031a64` port count at `0xc0164e74`, `jal 0xc004c8dc` config read at
   `0xc0164f08`, `jal 0xc004ca0c` config write at `0xc0164fd0`), branch
   targets inside the handler, no `$gp`/`jalr`/`syscall`/`break`, `0x630`
   frame and `$s0/$s1/$s3/$s4`/`$ra` save/restore, request length 1..64,
   printable ASCII 0x20..0x7e check, 1536-byte buffer/config read/write
   constants, 64-byte record clear, error codes 4/5/2, and no stores through
   out_len/request/scratch pointers. It disassembles all 120 auth-v2 guard
   bytes (30 instructions), checks length==8 validation, eight `lbu` loads at
   `0xdd00c043..0xdd00c04a` with no unaligned `lw`, error returns 5/0x0d,
   exactly one `j 0xc0045764` and no `jal`, internal branches only, and no
   stores; it disassembles all 72 parser guard bytes (18 instructions), checks
   header entry `0xc01650b0` (`s1+4 <= s4`), value entry `0xc01650c4`
   (16-bit-wrap reject via high-word test, next-header `s1+4 <= s4` re-check,
   `v0=1` accept / `v0=0` reject), three jumps to `0xc004375c`, and no
   forbidden instructions.
4. **Unicorn emulation**: the FDB emulator stubs the auth-v2 guard at
   `0xc0165030` and `fdb_mac_getnext`, checking valid token, wrong token `0x0d`
   (NSDP `0x0d00`), lockout `0x0e` (NSDP `0x0e00`), token pointer/length ABI,
   no FDB calls or output changes on auth failure (including `start=0xffff`),
   invalid request lengths (return 2, no auth/writes), empty tables and
   fallback sweep order (26 probes with flag=1 then 26 with flag=0), filter
   order ports `0..16` then trunks `0..8`, paging/cursor boundaries, flag=1
   commit when `start` skips entries, terminal `start=0xffff` with valid auth,
   register/stack preservation, and no output-buffer overrun. A second
   emulator models firmware `0xc0031a64` port count and `0xc004c8dc` config
   read for the get handler, covering all 16 ports, empty descriptions,
   63-byte names, unterminated 64-byte records, missing config (return 2,
   output untouched), invalid lengths (return 4) and ports (return 5), and
   the output guard. A third emulator models port count, config read, and
   config write (`0xc004ca0c`) for the set handler, covering valid updates
   that preserve neighbor/inactive records, clear (length 1), maximum
   63-byte names (length 64), unchanged-record write suppression, invalid
   lengths 0/65 (return 4), invalid ports 0/17/above port_count (return 5),
   invalid name bytes 0x1f/0x7f/0xff (return 5), accepted space and `~`,
   config read failure (return 2, no write), config write failure (return 2,
   write called), 1536-byte writes, and unchanged out_len/output/registers/
   stack. The p5/p6 auth guard emulator executes the actual wrapper bytes with
   only stock auth stubbed, covering lengths 0/7/8/9/0xffff (early rejects
   with an unmapped token pointer), zero expected state -> `0x0d` with no
   stock call/state change, each sole nonzero expected byte forwarding,
   stock return codes 0/0x0d/0x0e preserved, and `$a0/$a1/$ra/$sp`
   preservation; guard+stock-auth integration additionally executes the
   actual relocated stock `0xc0045764` bytes with memcpy/memcmp/lockout stubs
   to verify rejected len 0/8-zero-token with zero expected, valid token
   acceptance with counter reset, wrong token `0x0d` + counter increment +
   lockout at 3, and no memcpy for len > 8. The parser guard emulator covers
   the `s1+4 <= s4` header boundary, header reject, valid value transitions,
   exact/overflow 16-bit wrap rejects, and preserved pre-mask `$v0` handling.
   Caveat: this Unicorn MIPS build cannot map/execute addresses at or above
   `0x80000000`, so emulation relocates code under the low 28 bits/top nibble
   0 and hooks the auth guard/stock auth `lui 0xdd01/0xdd00` bases to their low
   aliases; the actual instruction bytes still execute, with only the high
   base-value hook and (for the integration test) stock helper stubs.
5. **Live validation**: p5 was live-tested on GS116Ev2 on 2026-12-29 via the
   stock web upgrade: normal auth-v2 FDB/`0xB000` reads and `0xB000` set/clear
   writes worked, and after a fresh reboot (before any `0x0017` read) empty and
   8-zero-byte `0x001a` writes were rejected with the switch name unchanged.
   p6 was live-tested on GS116Ev2 on 2026-12-29 (active bank A =
   `2.6.0.50p6`, bank B = `2.6.0.50p5`): an unauthenticated lone TLV `0x000b`
   write with the current DHCP mode (`0x00`) returned NSDP result `0x0600` and
   DHCP mode remained `0x00`; a normal authenticated TLV `0x0015` read
   succeeded. Error paths remain offline-verified. For future validation, after
   a full backup flash via the
   stock web UI, check boot/UART messages and version display, read TLV
   `0x0017` before the first auth-v2 operation, send read-only NSDP TLV
   `0x0015` pages, compare with `port N fdb count` on UART, and integrate with
   dragoman's backend. Send a bulk TLV `0xB000` read and compare each
   `[port][description]` TLV with the stock web UI "Port Description" column
   (including empty descriptions). For write validation use the stock NSDP
   set path with the required auth-v2 TLV `0x001a` preamble: set, read back in
   both NSDP and the web UI, clear, and reboot to confirm persistence (see
   [live-testing.md](live-testing.md)). Never send CLI write commands during
   validation; see [live-testing.md](live-testing.md) and
   [protocol.md](protocol.md).
