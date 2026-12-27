# NSDP TLV `0x0015` FDB protocol

Related: [patching guide](patching-guide.md) · [live testing](live-testing.md) ·
[firmware format](firmware-format.md) · [versioning](versioning.md)

The patch turns the stock dummy TLV `0x0015` (descriptor entry 20 at
`0xc00a4b60`) into a read-only NSDP TLV that returns the switch FDB/MAC table
in pages. Entries are raw: all VLANs and both iftype 1 (physical port) and
iftype 2 (trunk) are included, with no filtering or deduplication in firmware.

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
token at `0xdd01c043`; the existing firmware handler `0xc0045764` (TLV
`0x001a`) validates it, including the failure counter and lockout timer. The
FDB handler builds a local `u16 auth_len = 8` and calls
`0xc0045764(a0=&auth_len, a1=request_value+2)` before using `start` (including
`start == 0xffff`). A nonzero auth return is returned directly without calling
`fdb_mac_getnext` or modifying the output buffer:
- `0x0d` wrong token -> NSDP result **`0x0d00`** with blamed TLV `0x0015`
- `0x0e` lockout -> NSDP result **`0x0e00`** with blamed TLV `0x0015`

**Lockout caveat:** the firmware increments a failure counter on wrong tokens;
three failures trigger a lockout timer. Never send an intentionally wrong token
to a live switch; wrong-token and lockout behavior are verified offline by
Unicorn emulation and fake-responder tests. Because `start == 0xffff` is
checked only after successful auth, unauthenticated requests cannot use the
shortcut either.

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
  with the p2 **NSDP auth-v2 token** requirement for TLV `0x0015`; NSDP itself
  remains plaintext UDP on the LAN (see
  [security-and-licensing.md](security-and-licensing.md)).
