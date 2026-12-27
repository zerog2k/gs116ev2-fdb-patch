# Live testing and validation

Related: [protocol](protocol.md) · [patching guide](patching-guide.md) ·
[versioning](versioning.md) · [recovery](recovery.md) ·
[security and licensing](security-and-licensing.md)

The patch was live-tested only on **GS116Ev2**. **JGS516PE** is expected to be
firmware-identical (the official image is `JGS516PE_GS116Ev2`) but has **not**
been tested on JGS516PE hardware.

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
   (e.g. `patched_update-2.6.0.50p2.bin`). The page's JavaScript disables the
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
Content-Disposition: form-data; name="UpdateSys"; filename="patched_update-2.6.0.50p2.bin"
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

## Verifying via NSDP and dragoman (p2 auth-v2)

With the switch running the p2 patched image and Plus Utility-gated NSDP reads
allowed, read TLV `0x0015` with the dragoman NSDP client. **The request value
must be 10 bytes:** `u16 BE start` + the 8-byte auth-v2 token for the most
recent TLV `0x0017` salt. Use only the configured correct password; never send
an intentionally wrong token to a live switch (three wrong tokens trigger the
firmware auth lockout timer).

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
handler on every request (including `start=0xffff`). Use `read_fdb_pages()`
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
inform still succeeds. On p2, auth failures appear as NSDP `0x0d00` (wrong
token) or `0x0e00` (lockout): wrong-token behavior is verified offline with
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
