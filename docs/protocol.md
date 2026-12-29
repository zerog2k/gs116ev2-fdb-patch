# NSDP TLVs: FDB `0x0015` and port names `0xB000`

Related: [patching guide](patching-guide.md) · [live testing](live-testing.md) ·
[firmware format](firmware-format.md) · [versioning](versioning.md)

The patch adds two NSDP TLVs. It turns the stock dummy TLV `0x0015`
(descriptor entry 20 at `0xc00a4b60`) into an authenticated read-only TLV that
returns the switch FDB/MAC table in pages, and repurposes descriptor entry 21
(`0xc00a4b70`, stock dummy `0x0016`) as the GS110EMX-compatible read/write
port-name TLV `0xB000` reading and writing the stock web UI "Port Description"
records in config item 1039. FDB entries are raw: all VLANs and both iftype 1
(physical port) and iftype 2 (trunk) are included, with no filtering or
deduplication in firmware.

The patch targets the shared Netgear **JGS516PE_GS116Ev2** firmware image. It was tested
on **GS116Ev2**; **JGS516PE** is expected to be firmware-identical but **untested** on that
hardware.

## Request TLV `0x0015` (p2 authenticated)

Value must be **exactly 10 bytes**:

```text
u16 start              big-endian, 0-based logical FDB entry index
u8  auth_v2_token[8]   NSDP auth-v2 token for the most recent TLV 0x0017 salt
```

Any other request value length (0..9, 11, ...) is invalid and returns handler
error code `2` without touching output.

The token is the existing NSDP auth-v2 token produced by dragoman's
`auth_v2_token(password, switch_mac, salt)` after `read_salt()` (TLV `0x0017`).
The firmware TLV `0x0017` getter (`0xc00454fc`) caches the expected 8-byte
token at `0xdd00c043`; the existing firmware handler `0xc0045764` (TLV
`0x001a`) validates it, including the failure counter (`0xdd00c04b`) and
lockout timer. Since p5 the FDB handler builds a local `u16 auth_len = 8` and
calls the **auth-v2 guard** at `0xc0165030`
(`a0=&auth_len`, `a1=request_value+2`) before using `start` (including
`start == 0xffff`). The guard requires `auth_len == 8`, rejects the
all-zero uninitialized expected-token sentinel with `0x0d` without touching
stock auth state, and otherwise tail-jumps to the stock `0xc0045764` handler
with its ABI intact. A nonzero auth return is returned directly without
calling `fdb_mac_getnext` or modifying the output buffer:
- `0x0d` wrong token / no token published yet -> NSDP result **`0x0d00`**
  with blamed TLV `0x0015`
- `0x0e` lockout -> NSDP result **`0x0e00`** with blamed TLV `0x0015`
- `5` invalid TLV `0x001a` token length (the FDB TLV itself already enforces
  a 10-byte request, so this is mostly reachable through direct TLV `0x001a`
  requests) -> TLV value error `0x0500`

**Lockout caveat:** the firmware increments a failure counter on wrong tokens;
three failures trigger a lockout timer. Never send an intentionally wrong token
to a live switch; wrong-token and lockout behavior are verified offline by
Unicorn emulation and fake-responder tests. Because `start == 0xffff` is
checked only after successful auth, unauthenticated requests cannot use the
shortcut either.

## Auth-v2 guard (p5, retained in p6; CVE-2020-35231-style fix)

Stock V2.6.0.50 (and p2-p4) TLV `0x001a` handler `0xc0045764` zeroes an 8-byte
local buffer, copies `lhu(request_len)` bytes from the request token pointer
without a length bound, and compares 8 bytes against the expected token at
`0xdd00c043` without checking whether a token has been published yet. The NSDP
state at `0xdd00c034` is zeroed at init (`0xc0043f68`, 25 bytes) and only the
TLV `0x0017` getter publishes the expected token (`0xc00454fc`, memcpy at
`0xc0045714`). Therefore, after boot and before the first `0x0017` read, both
a zero-length `0x001a` value and an 8-byte all-zero token authenticated
successfully. Netgear's V2.6.0.48 release note is vague about security fixes,
and stock V2.6.0.50/p4 still contained the bug; p5 adds this guard.

p5 (and p6) redirects descriptor entry 23 (`0x001a` at `0xc00a4b90`) set
handler from stock `0xc0045764` to `nsdp_auth_v2_set` at `0xc0165030`
(120 bytes):

1. Read the request value length; require exactly 8, else return `5` (TLV
   value error) without reading token bytes or touching stock auth state.
2. OR-reduce the eight expected-token bytes at `0xdd00c043..0xdd00c04a`
   using eight unaligned-safe `lbu` loads (not `lw` at `0xdd00c043`).
3. If all eight expected bytes are zero (the uninitialized sentinel), return
   `0x0d` without calling stock auth or incrementing the failure counter.
4. Otherwise tail-jump (`j 0xc0045764`) with `$a0`, `$a1`, `$ra`, `$sp` intact
   so stock token comparison, failure counter and lockout behavior remain
   unchanged.

Zero is reserved as the uninitialized sentinel; token publication remains via
TLV `0x0017` (`0xc00454fc`). Clients must perform a `0x0017` salt read before
the first auth-v2 operation after boot. This guard has been part of p5+ and
applies wherever the stock TLV `0x001a` descriptor path is used (including p4+
`0xB000` writes through the stock write parser when it dispatches `0x001a`).
Separate stock code paths may call `0xc0045764` directly or use other auth
logic and are not guaranteed to pass through this guard.

**What p5 did not fix (CVE scope):** p5 hardened this specific auth-v2
uninitialized/zero-token bug (CVE-2020-35231; CVE-2020-231-style issue) and
added TLV length/bounds validation in the NSDP parser (CVE-2020-35224), but it
did **not** fix all NSDP weaknesses. p6 later fixes the stock unauthenticated
lone DHCP-mode write (CVE-2020-35226, below). Still not fixed by p6:
CVE-2020-35221 (weak auth-v2 token derivation), CVE-2020-35229 (token
reuse/replay), CVE-2020-35222 (unauthenticated NSDP reads), CVE-2020-35225
(oversized write-string stack overflows), and web UI CVEs; see
**Known remaining limitations / not fixed by p6** in
[security-and-licensing.md](security-and-licensing.md#known-remaining-limitations--not-fixed-by-p6).
NSDP is still plaintext UDP gated by Plus Utility.

## TLV parser bounds guards (p5, retained in p6)

The stock NSDP TLV parser at `0xc0043610` starts at `s1=0x20` with received
frame length `s4`. Its initial loop check only tested `s1 < s4` at `0x43754`
and, after advancing `s1 = s1 + len + 4` (`0x4383c..0x43844`, with `andi
s1,v0,0xffff` masking into 16 bits), could wrap or read a partial header.
p5 (and p6) patches three 4-byte stock sites:

- file `0x43754` (`0xc0043754`): `sltu v0,s1,s4` (`0234102b`) -> `j
  0xc01650b0` (`0805942c`), the **header guard**. It computes `v0 = 1` iff
  `s1 + 4 <= s4` (unsigned) and jumps back to the stock `beqz v0, 0x43850`
  branch at `0xc004375c`.
- file `0x43848` (`0xc0043848`): `j 0xc004375c` (`08010dd7`) -> `j
  0xc01650c4` (`08059431`), the **value guard**.
- file `0x4384c` (`0xc004384c`): delay-slot `sltu v0,s1,s4` (`0234102b`) ->
  `nop` (`00000000`).

The value guard at `0xc01650c4` receives the unmasked 32-bit sum in `$v0`
(the stock `andi s1,v0,0xffff` at `0x43844` leaves `$v0` intact) and the
masked 16-bit offset in `$s1`. It rejects any 16-bit wrap (`$v0 >= 0x10000`),
then re-checks that the next TLV's 4-byte header fits (`s1 + 4 <= s4`). It
sets `$v0=1` when valid or `$v0=0` on either failure and returns to
`0xc004375c`, so every TLV header is bounds-checked, not only the first one
reached through `0x43754`. The guard code is 72 bytes (`0x48`) at file offset
`0x1650b0` / virtual `0xc01650b0`; the value guard entry is `0xc01650c4`.
These guards cover the documented parser sites; p5/p6 do not claim a full audit
of every NSDP parser or handler.

## p6 write-parser DHCP-mode auth fix (CVE-2020-35226)

p6 adds one four-byte patch at file offset `0x43d3c` / virtual address
`0xc0043d3c` in the stock NSDP set/write parser. Stock behavior in the parser
around `0xc0043d18-0xc0043d74` was:

- requests whose first TLV is `0x001a` take the authenticated auth-v2 path;
- otherwise, if the request's total TLV count is `1` and the first TLV tag is
  `0x000b` (DHCP-mode), stock dispatched the DHCP-mode set handler
  `0xc0044e30` without authentication (the CVE-2020-35226 special case).

The exact stock branch at `0xc0043d3c` is `14620027` (`bne v1,v0,0xc0043ddc`)
with delay slot `24020006` at `0xc0043d40` (`addiu v0,zero,6`). p6 replaces
only that word with `10000027` (`beq zero,zero,0xc0043ddc`). The lone `0x000b`
request now branches unconditionally into the existing unauthenticated-write
rejection path; the unchanged delay slot sets `$v0=6`, giving NSDP result
**`0x0600`**. Authenticated requests with TLV `0x001a` followed by TLV `0x000b`
continue to take the earlier authenticated path and work as before. No new
handler or handler change is needed; after p5 no other unauthenticated NSDP
write path is known.

p6 was live-tested on GS116Ev2 on 2026-12-29 (active bank A = `2.6.0.50p6`,
bank B = `2.6.0.50p5`): an unauthenticated lone TLV `0x000b` write using the
current DHCP-mode value (`0x00`) returned NSDP result `0x0600` and DHCP mode
remained `0x00`; a normal authenticated TLV `0x0015` read still worked. p5 was
also live-tested on GS116Ev2 on 2026-12-29. For remaining weaknesses, see
**Known remaining limitations / not fixed by p6** in
[security-and-licensing.md](security-and-licensing.md#known-remaining-limitations--not-fixed-by-p6).

## Response TLV `0x0015`

Value:

```text
u16 next_start       big-endian; next page cursor, or 0xffff when finished
u16 returned_count   big-endian; number of records following, 0..6
record[returned_count]
```

Each record is a compact **10 bytes**:

```text
u8  iftype     raw FDB iftype (1 = physical port, 2 = trunk)
u8  ifid       raw FDB ifid (returned 1-based for physical ports, 1..16)
u16 vid        big-endian VLAN id
u8  mac[6]     MAC address, network order
```

Maximum response value length is `4 + 6 * 10 = 64` bytes (`0x40`), matching
the `__tlv_get_one` per-TLV output buffer. A page contains at most **6**
records. `next_start` is `0xffff` when there are no more entries at/after
`start + returned_count`; otherwise it is `start + returned_count` (the
handler returns `start + 6` when a 7th matching entry exists). `start >= total`
returns `next_start=0xffff, returned_count=0`, length 4. A request with
`start == 0xffff` returns that empty terminal page immediately **after
successful auth validation** without enumerating (and `next_start` is also
clamped to `0xffff` if `start + 6 >= 0xffff`, unreachable for realistic table
sizes).

Typical paging loop: start at `start=0`; after each response use `next_start`
as the next request cursor; stop when `returned_count == 0`, `next_start ==
0xffff`, or a client-side cycle/limit guard trips. The firmware enumerates in
a deterministic order: physical port filter ids `0..16` (mask 1), then trunk
filter ids `0..8` (mask 2), using sweep flag `1` first and repeating the full
sweep with flag `0` only if flag `1` produced zero successful entries across
all 26 interfaces. Any flag=1 success (including entries skipped by `start`)
commits to flag=1.

## Errors and stock firmware behavior

- **Invalid request length (patched firmware):** the handler requires exactly
  10 request bytes and returns error code `2` without writing output or
  modifying `out_len`. `__tlv_get_one` maps nonzero handler returns to the NSDP
  result code (`v & 0xff`), so this produces NSDP result **`0x0200`** with
  blamed TLV `0x0015`. This code is derived from disassembly/protocol
  convention and was not live-tested.
- **Authentication failure (patched p2 firmware):** wrong auth-v2 token returns
  handler code `0x0d` -> NSDP result **`0x0d00`**; active lockout returns
  `0x0e` -> NSDP result **`0x0e00`**. Both are returned directly from the
  auth handler without FDB enumeration or output-buffer changes. Do not probe
  with wrong tokens on a live switch because three failures trigger lockout.
- **Stock V2.6.0.50 (unpatched):** descriptor entry 20 is a write-only dummy
  (`flags=0x02`, no get/set handler). A read has no get handler; get dispatch
  returns `3`, observed/expected as NSDP result **`0x0300`** with blamed TLV
  `0x0015`. Clients must treat this as "FDB not available", not as an inform
  failure.
- **Unsupported/malformed response:** clients validate page length, count
  (0..6), that `4 + 10*count == len`, and cursor consistency. Malformed data
  or NSDP errors are treated as a failed FDB read: keep the last good table,
  log once per error, and recover automatically when reads work again (the
  dragoman backend logs `FDB TLV 0x0015 reads work again`).

## Filter-id mapping and live observations

`fdb_mac_getnext` takes a per-interface filter whose input id is **0-based**:
port filter id `0` returns physical port 1 entries. The raw `ifid` stored in
returned records is **1-based** (`1..16` for physical ports), matching port
numbering in UART CLI and management tooling. The patch tries port ids
`0..16` inclusive and trunk ids `0..8` inclusive; returned iftype/ifid are
copied unchanged. Trunk `iftype=2` entries are returned by firmware if
present, but the current dragoman backend skips them (or optionally logs a
debug note) and attaches `iftype=1` entries to port row `ifid`.

Observed live with a single-uplink topology (2026-12-27):

- TLV returned 48 entries on one check and 52 entries later (table changes
  over time); UART `port 1 fdb count` agreed at the same moment (e.g. 48).
- Full paging produced no duplicate `(iftype, ifid, vlan, mac)` keys.
- All observed records had `iftype=1, ifid=1` (the uplink port) in that lab
  state; trunk entries were not observed.
- Records included raw VLAN 0 and VLAN 1 entries (and other VLANs such as
  2/3/4/10 in the lab), even though only VLAN 1 was configured. VLAN 0
  entries are deliberately preserved, not filtered. Firmware does not
  construct entries or reinterpret VLANs; it reports what the FDB returns.

Filter id `0` is tried like any other id. If hardware ever treats id `0` as a
wildcard, the sweep could return duplicates; the handler has no dedup. The
backend uses a seen-key/duplicate check while paging.

## Backend behavior (dragoman, auth-v2)

- `ModelProfile.fdb=True` only for **GS116Ev2**. GS108PEv2 and unknown models
  never send TLV `0x0015`; they keep the existing empty `mac_table`.
- NSDP exists for all supported models, but only GS116Ev2 is queried for
  `0x0015`. Because most GS108 models never expect this TLV, the client must
  not probe it there.
- Require `client.auth == "auth-v2"`; if not, treat FDB as unavailable (log
  once, keep empty `mac_table`) rather than sending an invalid auth scheme.
- For each page: call `read_salt()` (TLV `0x0017`), compute
  `auth_v2_token(client.password, client.switch_mac, salt)`, then call
  `read_with_value(0x0015, struct.pack(">H", cursor) + token)`. Paging starts
  at cursor `0` and follows `next_start` until terminal / `returned_count==0`
  with cycle and iteration limits.
- If authentication fails (`0x0d00` / `0x0e00`, surfaced by `_raise_result` as
  `PermissionError` and setting `client.auth_blocked=True`), log once and keep
  the last good table (or empty). While `client.auth_blocked` is true, skip
  further TLV `0x0015` requests entirely so a wrong password cannot drive the
  firmware's 3-failure lockout.
- Decoded physical-port entries are returned as
  `{"mac": "aa:bb:cc:dd:ee:ff", "vlan": <vid>, "static": False, "age": 0}`
  and grouped by `ifid` onto port rows. VLAN values are raw (including 0).
- On stock/unpatched firmware `0x0300` / "not supported" / "not applicable",
  the backend leaves `mac_table` empty, logs once, and still reports the switch
  normally.
- On malformed pages, invalid counts/lengths/cursors, or protocol errors, the
  backend retains the last good `mac_table`, logs once per error condition,
  and resumes when reads succeed.
- Access control combines the switch's existing **Plus Utility** NSDP gate
  with the p2 **NSDP auth-v2 token** requirement for TLV `0x0015`; p4 `0xB000`
  writes additionally rely on the stock write parser's auth-v2 TLV `0x001a`
  preamble, p5 hardens that preamble via the auth-v2 guard, and p6 closes the
  parser's unauthenticated lone TLV `0x000b` write special case. NSDP itself
  remains plaintext UDP on the LAN, and p6 does not address all NSDP CVEs
  (see **Known remaining limitations / not fixed by p6** in
  [security-and-licensing.md](security-and-licensing.md#known-remaining-limitations--not-fixed-by-p6)).

## Port-name TLV `0xB000` (p3 read, p4 read/write)

Descriptor entry 21 at `0xc00a4b70` / file offset `0xa4b70` is repurposed from
the stock write-only dummy `0x0016` to:

```text
b000 0040 0300 0000 c0164d00 c0164e30
```

- `id = 0xB000` (GS110EMX-compatible `PORT_NAME`)
- `f2 = 0x0040`
- `flags = 0x03` (read and write allowed)
- `get_type = 0x01` (per-port bulk dispatch)
- `get_handler = 0xc0164d00` (`port_name_tlv_get`, 304 bytes / `0x130`)
- `set_handler = 0xc0164e30` (`port_name_tlv_set`, 500 bytes / `0x1f4`)

p3 used the same descriptor location with `flags = 0x01` and no set handler,
so writes were rejected by stock dispatch and `0xB000` was read-only. p4 adds
the set handler and enables the write flag.

### Read request

- **Bulk read:** `READ_REQUEST` with TLV `0xB000` and length `0`. Because
  `get_type = 0x01`, `__tlv_get_bulk` (`0xc0042fac`) calls the handler once
  per port `1..port_count` (`0xc0031a64`; 16 on GS116Ev2/JGS516PE), passing a
  1-byte request value equal to the port number.
- **Single-port read:** TLV `0xB000` with a 1-byte value equal to the port
  number (`1..16`). The get dispatcher calls the single handler once when the
  request value is non-empty.

The get handler requires request length exactly `1`; any other length returns
handler error code `4` (TLV length error). The port must be `1..port_count`
and at most `16`; invalid ports return handler error code `5` (TLV value
error). Both fail without touching `out_len` or the output buffer. A failed
config read returns handler error code `2` without an empty-[port] fallback.

### Read response

Each returned TLV `0xB000` value is:

```text
u8  port            1..16
u8  description[]   stock web "Port Description" bytes, 0..63 bytes, no NUL
```

- A bulk request returns one TLV per port, 16 TLVs on GS116Ev2/JGS516PE.
- An empty description is a 1-byte TLV containing only the port byte, matching
  the GS110EMX observation (`Tag.PORT_NAME = 0xB000` in the mithro NSDP
  libraries).
- Maximum value length is `1 + 63 = 64` bytes, exactly the `__tlv_get_one`
  output buffer (`0x40` bytes).

### Write request (p4)

An NSDP set request for TLV `0xB000` carries a value of 1..64 bytes:

```text
u8  port            1..16
u8  name[len-1]     0..63 printable ASCII bytes (0x20..0x7e)
```

- Length `1` (`[port]` only) clears the port description.
- Length `2..64` sets a 1..63-byte description. Maximum value length is 64
  bytes (`0x40`), matching the descriptor `f2` and output buffer metadata.
- Invalid value length (`0` or `> 64`) returns handler code `4` (TLV length
  error).
- `port = 0`, `port > port_count`, or `port > 16` returns handler code `5`
  (TLV value error).
- Any name byte outside printable ASCII `0x20..0x7e` returns handler code `5`.
- A failed config read or config write returns handler code `2`.
- The set handler never modifies `out_len` or the 64-byte scratch/output
  buffer; it returns `0` on success (including when the record was already
  identical and the flash write was skipped). The handler emits no response
  value of its own; success is indicated by the NSDP set result derived from
  this zero return.

**Authentication:** the set handler does not parse auth data and no auth-v2
token belongs inside the `0xB000` value. The stock NSDP write parser requires
TLV `0x001a` (auth-v2) earlier in the same NSDP set request and validates it
before invoking descriptor set handlers; since p5 the TLV `0x001a` descriptor
entry 23 routes through the auth-v2 guard at `0xc0165030` (requiring a fresh
TLV `0x0017` salt read first), and p6 additionally rejects a request containing
only TLV `0x000b` (without the `0x001a` preamble) with result `0x0600`. A
request without that valid preamble is rejected by stock firmware before
`port_name_tlv_set` runs. Reads remain unauthenticated like stock read TLVs
and are gated only by the Plus Utility NSDP setting.

Handler return codes map through the NSDP dispatch to the usual error results:
`4` -> NSDP result `0x0400` (length error), `5` -> `0x0500` (value error), and
`2` -> `0x0200` (config failure), blamed on TLV `0xB000`. The mapping follows
the stock dispatch convention and is verified offline. Successful set/clear
writes and reboot persistence were live-tested on GS116Ev2; the error paths
were not live-probed.

### Data source and persistence

The data source is config item **1039 (`0x040f`)**, a 1536-byte blob of
24 × 64-byte NUL-terminated records; port `p` is at `(p - 1) * 64`. The stock
web UI reads and writes the same config item via `0xc004c8dc` (read) and
`0xc004ca0c` (write) and caps the description at 63 characters.

- **Read:** the get handler zeroes the target 64-byte stack record, calls
  `0xc004c8dc(1039, buf, port * 64)`, stops at NUL or 63 bytes, and emits
  `[port][description]`. A failed config read returns handler error `2`.
- **Write:** the set handler zeroes a 1536-byte stack buffer, calls
  `0xc004c8dc(1039, buf, 1536)`, computes the target record, and compares the
  existing NUL-terminated record with the requested name. If identical, it
  skips the write and returns `0` (avoiding unnecessary flash wear). Otherwise
  it zeroes all 64 record bytes, copies the name bytes (leaving the trailing
  NUL), and calls `0xc004ca0c(1039, buf, 1536)`. This is the same config write
  API used by the stock web handler; the stock group-index-1 write callback
  (`0xc0042980`) persists writes to `user_cfg`. Live validation on GS116Ev2
  V2.6.0.50p4 set a spare port description, read it back over NSDP and the
  stock web UI, rebooted and saw it persist; clearing it with a 1-byte value
  also persisted across a reboot, and the original descriptions were restored.
  The stock config write path handles the actual flash erase/program, and each
  change rewrites the full 1536-byte config item; repeated identical writes are
  suppressed by the handler.

Response capacity: at maximum name length, 16 TLVs use
`16 * (4 + 64) = 1088` bytes, below the `0x5c0` (1472-byte) NSDP response
buffer cap and the append guard `current + value_len + 8 <= 0x5c0`.

Stock V2.6.0.50 without the patch has no `0xB000` descriptor and returns
`0x0300` (unsupported TLV, blamed `0xB000`), so clients should treat that as
"port names unavailable" and continue with port numbers. The stock config
backup/restore format also uses tag `0xB000` for port descriptions, but there
the value is only the description string (no port byte); do not confuse that
format with the NSDP wire format.
