# Live testing and validation

Related: [protocol](protocol.md) · [patching guide](patching-guide.md) ·
[versioning](versioning.md) · [recovery](recovery.md) ·
[security and licensing](security-and-licensing.md)

The patch revisions were live-tested only on **GS116Ev2**. On 2026-12-29,
the p4 `0xB000` write path was live-tested (set, readback, web UI, clear and
reboot persistence), the p5 auth-v2/parser hardening was live-tested (normal
auth-v2 reads/writes still work, while empty and 8-zero-byte `0x001a` writes
after a fresh reboot are rejected without changing the switch name), and p6 was
live-tested (an unauthenticated lone TLV `0x000b` DHCP-mode write is rejected
with result `0x0600` while DHCP mode stays unchanged). Error-path variants
remain offline-verified. **JGS516PE** is expected to be firmware-identical (the
official image is `JGS516PE_GS116Ev2`) but has **not** been tested on any patch
revision on JGS516PE hardware.

Live work is optional and carries bricking risk. Use only the patch image you
built and verified locally, back up the full 4 MiB flash first
([recovery.md](recovery.md)), and never commit console logs, credentials,
cookies, serial numbers, or real MAC lists. Examples below use placeholders
`<switch-ip>`, `<password>`, `<serial-device>`, and `aa:bb:cc:dd:ee:ff`.

## UART console (optional; may require board rework)

**Hardware access note (observed by the author on his GS116Ev2):** the PCB has
unpopulated sites for a UART-to-RS232 converter IC (likely a MAX3232). UART
access therefore may require SMD soldering/board-rework skills and may not be
practical. UART access is probably **not necessary** for normal use. For
experimentation and development, being able to re-program the SPI flash (for
example with an 8-pin SOIC clip or programmer) is likely more useful.

In the reference lab the switch console was on `/dev/ttyUSB2` at **115200
8N1** (no flow control). If a UART console has been wired, connect a 3.3 V
USB-UART adapter, open the device, and reset/power-cycle to watch the boot. The
application CLI prompt is `Switch>`; the loader prompt is `loader>` (enter it
by sending Ctrl-C during the short boot countdown printed as
`Press ctrl+c to enter into command line`).

```text
[serial device] /dev/ttyUSB2, 115200 baud, 8 data bits, no parity, 1 stop bit
[app prompt] Switch>
[loader prompt] loader>
```

All CLI output goes through UART putchar (`0xc0013200`); it is not available
via HTTP.

### Read-only CLI examples

Type these at `Switch>`; they do not change switch configuration:

```text
port 1 status
port 1 statistics
port 1 fdb count
debug dump
packet dump
dhcp dump
```

`port N fdb count` prints `port N learn count is <N>` and counts the learned
MACs for that port. Other useful read-only commands observed in the CLI
include `vlan dump`, `cfg dump`, `igmp dump`, `cpu dump`, `board dump`,
`sys dump`, `fan read`, and `upgrade dump`; avoid mutating families such as
`sys reset/password/ip/dhcp`, `upgrade switchover/select_a/select_b/...`,
`board mac-address/serial-num/...`, `fdb` writes, `vlan`/`trunk`/`mirror`/
`qos`/`ddos`/`interface`/`cfg eraseusr`/`loopback`/`debug` writes, and
`packet clear`/`cpu clear`.

### Enabling FDB tracing

To observe `fdb_mac_getnext` calls while testing TLV `0x0015`, temporarily
enable the FDB debug trace at the CLI:

```text
debug module fdb
debug level trace
```

A TLV read then produces trace lines on UART, one per interface probe, of the
form:

```text
TRACE[FDB-fdb_mac_getnext-257]: count <N> input 0, out 0
```

Restore normal logging and disable the module when finished:

```text
debug level log
no debug module fdb
```

Do not leave trace enabled. Granting module/level debug is temporary debug
configuration; only use it on a bench switch you control.

## Stock web firmware upload

Back up the flash and verify the outer image offline before uploading:

1. Log in to `http://<switch-ip>/` with the admin password (placeholder
   `<password>`) and keep the session cookie local; never commit it.
2. Open **Maintenance → Firmware Upgrade** (`/config/maintenance_firmware_upgrade.htm`).
3. Submit a multipart form upload to
   `/config/maintenance_firmware_upgrade.htm` with **only the file part named
   `UpdateSys`** containing the generated outer image
   (e.g. `patched_update-2.6.0.50p6.bin`). The page's JavaScript disables the
   `UpdateSys_display` text/hidden helper field and the `confirmOK` field
   before submitting, and the stock handler expects only the file part; do not
   send those extra text fields.
4. The stock web handler writes the **inactive** image partition (if image A
   is running it writes image B, and vice versa), updates the control block to
   switch/decompress on the next boot, and reboots. Expect the HTTP connection
   to reset/drop (`ConnectionResetError` is normal) because the switch
   reboots immediately.

Conceptual multipart request shape (fill in your own session and file):

```text
POST /config/maintenance_firmware_upgrade.htm HTTP/1.1
Host: <switch-ip>
Cookie: <session-cookie>
Content-Type: multipart/form-data; boundary=<boundary>

--<boundary>
Content-Disposition: form-data; name="UpdateSys"; filename="patched_update-2.6.0.50p6.bin"
Content-Type: application/octet-stream

<outer image bytes>
--<boundary>--
```

Use a local script/web session helper if available; keep cookies/passwords out
of git. After reboot, check UART for the loader selecting the new image,
`decompressing image is successful` (if the control block requested
decompression), and the boot banner/version. The stock web upgrade validates
outer header fields, HMACs, checksum, product compatibility, and total length
per [firmware-format.md](firmware-format.md); a rejected image never reaches
reboot.

## Verifying port-name TLV `0xB000` read (p3 and later)

With the switch running the p3 or later patched image and Plus Utility-gated NSDP
reads allowed, a bulk read requests TLV `0xB000` with no value. Each response
TLV value is `[u8 port][description bytes]` with no NUL; an empty description
is a 1-byte TLV containing only the port number. The descriptions are the
same strings shown in the stock web UI **Status → Port Status** page (“Port
Description” column).

```sh
cd /path/to/dragoman
python3 - <<'PY'
import os
import sys
sys.path.insert(0, "agent")
from netgear_nsdp import NsdpClient
pw = os.environ["NETGEAR_NSDP_PW"]
c = NsdpClient("<switch-ip>", 63322, 63321, password=pw,
               timeout=2.0, read_retries=2, auth="auth-v2")
for tag, value in c.read([0xB000]):
    assert tag == 0xB000
    port, name = value[0], value[1:]
    print(port, name.decode("ascii"))
# Single-port request (1-byte value)
print(c.read_with_value(0xB000, bytes([1])))
PY
```

Expected:
- bulk request returns one TLV per port (16 on GS116Ev2/JGS516PE), ports
  1..16 in order;
- port descriptions match the web UI, including empty ones as 1-byte TLVs;
- a 63-character web description returns a 64-byte TLV value (port byte +
  63 name bytes);
- a read value with length other than 1 returns NSDP result `0x0400` from the
  p4-p6 get handler with blamed TLV `0xB000`;
- an invalid port (0, >16, or >port_count) returns NSDP result `0x0500`;
- a config read failure returns `0x0200` (offline-verified; do not provoke on
  hardware);
- on stock or p2 firmware, tag `0xB000` returns `0x0300` (unsupported TLV).

### Verifying p4 port-name writes (`0xB000` set)

The p4 write path was live-tested on a GS116Ev2 on 2026-12-29 following this
procedure (active image `2.6.0.50p4` on bank A, `2.6.0.50p3` on bank B).
Those observations apply to p4; p5 and p6 keep the same `0xB000` behavior
(p5 was also live-tested; p6 is pending live validation). Observed p4 results:

- the bulk `0xB000` GET returned all 16 stock web UI port descriptions
  unchanged after flashing p4;
- an authenticated op=3 write with TLV `0x001a` (auth-v2 token) first and
  TLV `0xB000` value `[port][temporary-label]` on an empty spare port returned
  NSDP result `0`, the bulk GET returned the new label, and the stock web UI
  “Port Description” column showed it;
- after a web-UI reboot, the label was still present;
- sending the 1-byte value `[port]` cleared it, the GET returned the 1-byte
  `[port]` TLV, and the web UI field was blank; after a second reboot it was
  still empty;
- the original 16 descriptions were then confirmed byte-for-byte unchanged.

Only run write tests on a bench switch after a full flash backup and after
`make verify` passes. The stock NSDP write parser requires TLV `0x001a`
(auth-v2) earlier in the same set request; the `0xB000` value itself is
`[u8 port][name]` with no auth bytes inside. Use the configured correct
password/token; never send a deliberately wrong token (three wrong tokens
trigger the firmware auth lockout). Start with a non-critical port description
or an empty port.

Procedure (using dragoman's NSDP client or an equivalent authenticated NSDP
set helper):

1. Read TLV `0x0017` salt and compute the auth-v2 token for the switch MAC and
   configured password. Build a set request containing the stock auth-v2 TLV
   `0x001a` preamble followed by TLV `0xB000` value `bytes([port]) + name`
   (printable ASCII 0x20..0x7e, at most 63 bytes). Check that the reply reports
   success and no TLV error; a status handler return of `0` maps to success.
2. Read `0xB000` back over NSDP (bulk and single-port) and check the stock web
   UI **Status → Port Status** "Port Description" column shows the same name.
   Verify other ports and config records are unchanged.
3. Send the identical set value again; the handler should skip the config
   write and still return success (offline-verified; observe no unexpected
   error). Then send a different printable name to confirm an update.
4. Clear the description by sending the 1-byte value `bytes([port])`; read back
   and confirm a 1-byte `[port]` response and a blank web-UI field.
5. Reboot the switch (or power-cycle) and read `0xB000` plus the web UI again
   to confirm the description persisted through the stock `user_cfg` config
   path (expected from `0xc004ca0c` persistence; record actual observations
   separately rather than assuming success).
6. Error-path checks are offline-verified and should not be probed broadly on
   live hardware: invalid lengths (`0`, `65`) -> handler code `4` / NSDP
   `0x0400`; invalid port (`0`, `>16`) or non-printable name byte -> handler
   code `5` / NSDP `0x0500`; config read/write failure -> handler code `2` /
   NSDP `0x0200`. Do not use invalid auth tokens for negative testing on a
   live switch.

## p6 validation (live-tested on GS116Ev2, 2026-12-29)

p6 adds the CVE-2020-35226 write-parser fix at file offset `0x43d3c`
(`14620027` -> `10000027`, branch to `0xc0043ddc`; delay slot `24020006` sets
`v0=6`). `make verify` reports `ALL 1829 CHECKS PASSED` and the p6 outer hash
`916f720b304e25856a90e012de3b6a16534d82add93559fba03cb1f53487dd6a`
(383,841 bytes).

Live-tested on GS116Ev2 by flashing `patched_update-2.6.0.50p6.bin` through
the stock web upgrade (active bank A = `2.6.0.50p6`, bank B = `2.6.0.50p5`):

1. Boot/web/NSDP identity confirmed `2.6.0.50p6` on active bank A, with
   `2.6.0.50p5` on bank B.
2. Stock DHCP-mode read TLV `0x000b` returned `0x00` (static).
3. An unauthenticated NSDP set (`op=3`) request containing only TLV `0x000b`
   with value `0x00` returned NSDP result **`0x0600`** (blamed `0`), with no
   reply TLVs. A subsequent TLV `0x000b` read still returned `0x00` — DHCP mode
   was unchanged.
4. Normal auth-v2 operation still worked: reading TLV `0x0017` salt and then
   sending an authenticated TLV `0x0015` page request returned result `0x0000`
   with a 64-byte FDB page.
5. The authenticated `0x001a` + `0x000b` path was left intact by the p6 branch
   patch (verified offline; no live DHCP change was sent).

## p5 validation (live-tested on GS116Ev2, 2026-12-29; history)

p5 added the auth-v2 guard (`0xc0165030`, descriptor entry 23 set_handler) and
NSDP parser bounds guards (`0xc01650b0`/`0xc01650c4`, patch sites file
`0x43754`/`0x43848`/`0x4384c`). p5 verification reported
`ALL 1825 CHECKS PASSED` and the p5 outer hash
`9b7f977f0e8a9cd2ed1fac7a0c7156d4187d0c4ced7c81d072c7a4c19e8f3095`
(383,839 bytes).

Live-tested on GS116Ev2 by flashing `patched_update-2.6.0.50p5.bin` through
the stock web upgrade (active bank B = `2.6.0.50p5`, bank A = `2.6.0.50p4`).
Observed:

- Immediately after reboot, before any TLV `0x0017` read, an `op=3` write
  with a leading zero-length TLV `0x001a` followed by switch-name TLV `0x0003`
  returned NSDP result `0x0500`, blamed TLV `0x001a`, and the switch name was
  unchanged.
- On the same fresh-boot state, an `op=3` write with 8 zero bytes in TLV
  `0x001a` followed by the same `0x0003` write returned NSDP result `0x0d00`,
  blamed TLV `0x001a`, and the switch name was unchanged.
- For comparison, the same empty-`0x001a` write on the earlier p4 image
  returned result `0x0000` and changed the switch name to a temporary value.
  The name was restored with a normal authenticated auth-v2 write.
- Normal auth-v2 behavior still worked on p5: a TLV `0x0017` salt read
  published the expected token; authenticated FDB TLV `0x0015` reads and
  dragoman `read_state()`/`read_config()` succeeded; a dragoman `push()` set
  and then cleared a spare port description through TLV `0xB000`, both
  confirmed by fresh readback, with `auth_blocked = False`.
- No factory reset or other destructive management action was sent. The p5
  guard’s parser error paths (`0x0400`/`0x0500`/`0x0200`) remain
  offline-verified only. JGS516PE remains untested on hardware.

For future validation, after a full backup flash via the stock web UI (see
above), confirm boot/UART and web UI show `2.6.0.50p6`, confirm NSDP TLV
`0x000d`/`0x000e` reports it, then exercise normal reads and writes as
described in the next sections. Do not send repeated intentionally wrong
tokens to a live switch (three stock failures trigger lockout).

## Verifying via NSDP and dragoman (p2 auth-v2 and later)

With the switch running the p2 or later patched image and Plus Utility-gated
NSDP reads allowed, read TLV `0x0015` with the dragoman NSDP client. Since p5
the auth-v2 guard at `0xc0165030` requires length==8 and a non-zero
published-token sentinel before tail-jumping to stock `0xc0045764` (p6 keeps
this guard); make sure a fresh TLV `0x0017` salt read happens before the first
auth call after boot. **The
request value must be 10 bytes:** `u16 BE start` + the 8-byte auth-v2 token for
the most recent TLV `0x0017` salt. Make sure the client has learned the switch
MAC (for example by reading TLV `0x0004`) before computing the token; a client
with the all-zero MAC produces the wrong token. Use only the configured
correct password; never send an intentionally wrong token to a live switch
(three wrong tokens trigger the firmware auth lockout timer).

Example from the dragoman repository, using its virtualenv and placeholder
credentials (no real password or MACs in the repo):

```sh
cd /path/to/dragoman
python - <<'PY'
import struct
from netgear_nsdp import NsdpClient, decode_fdb_page, auth_v2_token
c = NsdpClient("<switch-ip>", 63322, 63321, password="<password>",
               timeout=1.0, read_retries=2)
if c.auth != "auth-v2":
    raise SystemExit("NSDP auth-v2 is required for TLV 0x0015")
salt = c.read_salt()                 # TLV 0x0017
token = auth_v2_token(c.password, c.switch_mac, salt)
request = struct.pack(">H", 0) + token   # 10 bytes: start + auth-v2 token
vals = [v for t, v in c.read_with_value(0x0015, request) if t == 0x0015]
page_len, records = decode_fdb_page(vals[0])
print("page bytes:", page_len, "records:", len(records))
print(records[:3])   # synthetic/observed rows only; do not commit real MAC lists
PY
```

For each subsequent page, call `read_salt()` again, recompute the token, and
send `u16 BE next_start + token`; the firmware handler calls the existing auth
guard/handler path on every request (including `start=0xffff`). Use `read_fdb_pages()`
for full paging and verify:

- every page has valid length `4 + 10*count`, `count <= 6`;
- paging follows `next_start` until `0xffff`/empty, with a cycle/limit guard;
- no duplicate `(iftype, ifid, vlan, mac)` keys;
- encoded records match `iftype=1`/`ifid=1` (or the port where the MAC was
  learned) and raw VLANs, including VLAN 0/1 if present;
- UART `port N fdb count` matches the TLV count at the same moment (the table
  can change between commands, so allow small drift and re-check);
- version TLVs: `0x000d` (image A outer version), `0x000e` (image B outer
  version), `0x000f` (`0x01` A / `0x02` B). See
  [versioning.md](versioning.md) for selecting the running version.

Backend integration check:

```sh
cd /path/to/dragoman
NETGEAR_NSDP_HOST=<switch-ip> NETGEAR_NSDP_UPLINK=1 \
NETGEAR_NSDP_PW="<password>" python - <<'PY'
from netgear_nsdp import NetgearNsdpBackend
b = NetgearNsdpBackend()
rows, sysd, lldp, env = b.read_state()
print("port rows:", len(rows))
print("total mac entries:", sum(r["mac_table_count"] for r in rows))
for r in rows:
    if r["mac_table"]:
        print("port", r["port_idx"], "count", r["mac_table_count"])
PY
```

On stock firmware (or if NSDP reads are disabled), no TLV `0x0015` rows arrive
and `mac_table` stays empty; `0x0300`/"not supported" is logged once and the
inform still succeeds. On p2 or later, auth failures appear as NSDP `0x0d00`
(wrong/uninitialized token) or `0x0e00` (lockout): wrong-token and
p5/p6 uninitialized-sentinel behavior are verified offline with
Unicorn/fake responders, not by sending bad tokens to a live switch. The
backend only queries `0x0015` on GS116Ev2; GS108 models are never probed.

## FDB semantics on a live network

A bridge FDB records **source MACs reachable through a port**. Therefore:

- All upstream hosts behind the uplink are legitimately learned on the uplink
  port. In the reference lab, TLV records all had `iftype=1, ifid=1` (port 1)
  even though other devices were not directly on port 1. A controller needs
  LLDP/topology to distinguish directly attached devices from upstream ones.
- A port with link up but **zero received packets** has nothing to learn and
  will show no MAC entries. This is expected, not a handler/TLV failure. In
  the reference sample, port 1 had `rxPkts = 4046`, while port 5 had link up
  with `rxPkts = 0`, `txPkts = 3321` and zero learned MACs.
- Learned entries age/change over time (observed counts moved between 48, 52,
  and 53/54 across tests), and VLAN 0 entries may appear raw alongside
  configured VLAN entries. Treat the result as a snapshot of the current FDB.
