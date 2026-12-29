# Security, data hygiene, and licensing

Related: [README](../README.md) · [build](build.md) ·
[live testing](live-testing.md) · [recovery](recovery.md)

## Firmware redistribution and official download

**Never commit or redistribute Netgear firmware** or derived firmware images
(extracted inner images, gzip payloads, patched images, flash dumps). This
repository contains only our own patch source, scripts, tests, manifest
metadata, and documentation. Anyone using it must download the official
firmware locally and verify hashes.

Official download (V2.6.0.50):

- URL: `https://www.downloads.netgear.com/files/GDC/GS116EV2/JGS516PE_GS116Ev2_V2.6.0.50.zip`
- Official zip SHA-256:
  `ef7d7a57f402571ec88e0bcd651ab642e7439117270202dffac546d09d5e17b8`
- Extracted stock outer image `JGS516PE_GS116Ev2_V2.6.0.50.bin` SHA-256:
  `e319b4cb71be2a5abb808c5e553eac300939a3ea49b4f94a71279bda108bf592`
  (387,597 bytes)
- Extracted stock inner image `elite.bin` SHA-256:
  `a16c24c7f7ac6f3ee290d8f949d3aa301de253cd10b232cf35b73ac9b75a2c10`
  (1,460,732 bytes)

`scripts/fetch_firmware.py` downloads to untracked `cache/` and refuses hash
mismatches; `--firmware /local/path` lets you build offline from a locally
downloaded official copy while keeping the same hash checks. Current p6
generated-output hashes (pinned in `firmware/manifest.json`): patched inner
`elite.bin` `164a630abea516d4c59b8730df2525a58370df751d3b51ed29c2ef7a51848289`
(1,462,520 bytes, `0x1650f8`) and patched outer
`patched_update-2.6.0.50p6.bin`
`916f720b304e25856a90e012de3b6a16534d82add93559fba03cb1f53487dd6a`
(383,841 bytes, `0x5db61`). The p5 patched inner/outer hashes
`d0bbfda50f15a203068f843f3f56195431cc11508a2c31d66435946a31e12056` /
`9b7f977f0e8a9cd2ed1fac7a0c7156d4187d0c4ced7c81d072c7a4c19e8f3095` are retained
in `scripts/check_no_firmware.py` history. Handler hashes (unchanged in p6):
FDB `9a80d8b91bf46905b00086a9e87ef7aa071491d4f9679e88124b857dcd6b6ea6`, auth-v2
guard `3727d7960c7a219f9046167f0a42b380571aa93605c16517e949e0da59fecfae`,
parser guard `d436f1b59206a7ec8e3fdb9e65dfe125b42684b59cd8b3bcabc9fc72079523b6`,
port-name get `7b7e535abaa1c5d89b21cb670981865f8e4abf55198c60369367674942f8e564`,
port-name set `77ca53a1f9fefcf25cdde495ba680af998f0d1ec8a0505943f0dbad55a292ae2`. Generated files
stay in untracked `build/`/`cache/` and `scripts/check_no_firmware.py` guards
against committing firmware/binaries. The repository is not affiliated with or
endorsed by Netgear; product names and trademarks belong to their owners, and
the firmware contains components with their own licenses.

## NSDP exposure

NSDP is a LAN management protocol transported over **plaintext UDP**. The
switch's **Plus Utility** setting gates non-discovery NSDP operations, and the
p2 patched FDB TLV `0x0015` additionally **requires NSDP auth-v2**: the
10-byte request carries an 8-byte token derived from the NSDP password, switch
MAC, and the most recent TLV `0x0017` salt, validated by the firmware TLV
`0x001a` handler (`0xc0045764`). The p3/p4 port-name TLV `0xB000` reads are
unauthenticated like stock read TLVs (for example `0x0C00`): they are gated
only by the Plus Utility setting and expose the same port descriptions that
the web UI displays. p4 adds `0xB000` writes, which use the **stock NSDP write
path**: the stock write parser requires a valid TLV `0x001a` auth-v2 preamble
earlier in the same set request and validates it before calling the new set
handler; no auth data goes inside the `0xB000` value. Since p5 descriptor entry
23 routes TLV `0x001a` through the auth-v2 guard at `0xc0165030` before stock
`0xc0045764`. p6 additionally removes the stock write-parser special case that
allowed a lone TLV `0x000b` (DHCP-mode) write with no `0x001a` auth preamble
(CVE-2020-35226).
The set handler itself validates port/printable-ASCII input and writes config
item 1039 through `0xc004ca0c`, the same config write API used by the stock
web UI, so successful writes follow stock config persistence and are subject
to the same NSDP exposure. Repeated identical port-name values skip the
config write (`0xc004ca0c` is not called) to avoid unnecessary flash wear, but
any actual change rewrites the full 1536-byte config item and incurs the
stock config layer's flash write/erase cost; avoid tight write loops on
production switches. Neither Plus Utility nor NSDP auth-v2 is transport
encryption; do not expose management NSDP to untrusted networks/VLANs or the
internet, and restrict administrative access to the switch.

### p5 auth-v2 hardening and CVE scope (history)

p5 (V2.6.0.50p5, live-tested on GS116Ev2 on 2026-12-29; error paths remain
offline-verified) added two hardening changes (retained in p6):

1. **CVE-2020-35231-style auth-v2 guard** (`src/nsdp_auth_guard.S`, at
   `0xc0165030`, descriptor entry 23 set_handler): stock `0xc0045764` copied
   `lhu(request_len)` bytes into an 8-byte local buffer without a length check
   and compared 8 bytes against the expected token at `0xdd00c043` without
   checking whether it had been initialized/published. Because the NSDP state
   at `0xdd00c034` is zeroed at boot and only the TLV `0x0017` getter
   (`0xc00454fc`, memcpy at `0xc0045714`) publishes a token, a zero-length
   `0x001a` value or eight zero bytes authenticated before the first `0x0017`
   read. Netgear's V2.6.0.48 release note is vague and stock V2.6.0.50/p4
   still had the bug; p5 adds the guard. The guard requires token length
   exactly 8, treats all-zero expected state as an uninitialized sentinel and
   returns `0x0d` without touching stock state, otherwise tail-jumps to stock
   `0xc0045764` preserving its counter/lockout behavior and ABI.
2. **NSDP TLV parser bounds guards** (`src/nsdp_parser_guard.S`, patch sites
   file `0x43754`, `0x43848`, `0x4384c`; CVE-2020-35224): require a full
   4-byte TLV header within the received frame and reject 16-bit wrap of the
   next-offset sum while preserving the stock error path.

**Not fixed by p5 (unless noted):** p5 did **not** fix all NSDP weaknesses.
At p5 the stock unauthenticated lone DHCP-mode (`0x000b`) write remained (fixed
later in p6); CVE-2020-35221 (weak auth-v2 token derivation), CVE-2020-35229
(token reuse/replay), and other stock paths that may not use the auth-v2
handler at all remain unfixed in p6. The guard also does not make NSDP
confidential or add replay protection; clients must still read TLV `0x0017`
before the first auth-v2 operation after boot, use correct tokens, and avoid
exposing NSDP to untrusted networks.

### p6 lone DHCP-mode write fix (CVE-2020-35226)

p6 (V2.6.0.50p6) is a one-word patch to the stock NSDP write parser around
`0xc0043d18-0xc0043d74` / file offset `0x43d18-0x43d74`:

- Stock behavior: writes whose first TLV is `0x001a` take the authenticated
  auth-v2 path. Otherwise, when the request's total TLV count is `1` and the
  first TLV tag is `0x000b`, stock code dispatched the DHCP-mode set handler
  `0xc0044e30` without authentication. This is CVE-2020-35226.
- Stock bytes at file offset `0x43d3c` / virtual `0xc0043d3c`:
  `14620027` (`bne v1,v0,0xc0043ddc`). Delay slot at `0x43d40`:
  `24020006` (`addiu v0,zero,6`).
- p6 replaces only the branch word with `10000027`
  (`beq zero,zero,0xc0043ddc`). A lone TLV `0x000b` request now falls into the
  existing unauthenticated-write rejection path; the unchanged delay slot sets
  `$v0=6`, producing NSDP result **`0x0600`**. The next instructions at
  `0xc0043ddc` write that status into the response.
- Authenticated TLV `0x001a` + `0x000b` requests still take the earlier
  authenticated path unchanged (subject to the p5/p6 auth-v2 guard), and no
  new handler or handler change is needed. No other unauthenticated NSDP write
  path is known after p5; p6 addresses this remaining parser special case.

p6 was live-tested on GS116Ev2 on 2026-12-29 (active bank A =
`2.6.0.50p6`, bank B = `2.6.0.50p5`): an unauthenticated lone TLV `0x000b`
write containing the switch's current DHCP mode (`0x00`) returned NSDP result
`0x0600`, blamed `0`, and the DHCP mode read back unchanged as `0x00`; a normal
auth-v2 FDB read then succeeded. p5 active-bank/auth-v2 tests were also
live-tested on GS116Ev2 on 2026-12-29. Error paths remain offline-verified.

**Auth lockout caveat:** the firmware increments a failure counter on wrong
auth-v2 tokens and three failures trigger a lockout timer (`0x0e00` lockout
result). This applies to the stock write-parser auth preamble used by p4
`0xB000` writes (routed through the p5/p6 guard where descriptor entry 23 is
used) as well as the p2 FDB TLV. Clients must use only the correct configured
password/token, must not retry with a wrong token, and should skip further
FDB or port-name write queries while `client.auth_blocked` is set. The
p5/p6 guard's zero-sentinel `0x0d` rejections occur before stock auth and
therefore do not increment that counter, but do not rely on that for live
negative testing.
Never commit passwords, salts, tokens, or session cookies; tests use synthetic
placeholder tokens only.

## Known remaining limitations / not fixed by p6

p6 closes CVE-2020-35226, but the firmware still has known NSDP and web-UI
weaknesses. Plus Utility-gated NSDP is **plaintext UDP**; block NSDP from
untrusted L2 hosts/VLANs and from the internet, and restrict switch management
access. Summary (severity/status/mitigations):

- **CVE-2020-35222 — unauthenticated NSDP configuration reads** (NCC CVSS 6.5
  Medium; **not fixed**, architectural). Stock read TLVs and the `0xB000`
  reads are unauthenticated like stock reads; requiring auth would break
  dragoman and stock unauthenticated reads. Mitigation: restrict NSDP
  management to a trusted management network/VLAN and block it from untrusted
  L2 hosts.
- **CVE-2020-35229 — auth token reuse** (NCC CVSS 7.5 High; **not fixed**). p5
  hardened auth-v2 validation but does not invalidate the expected token after
  use, so a captured token can be reused/replayed until the salt/token changes.
  A partial firmware fix is possible, but the token derivation is linear in the
  salt; robust replay protection needs protocol/client changes. Mitigation:
  restrict NSDP to trusted L2 segments, avoid token capture, and re-read TLV
  `0x0017` to publish a fresh salt.
- **CVE-2020-35221 — weak XOR-fold auth-v2 token derivation** (NCC CVSS 7.5
  High; NVD 8.8 High; **not fixed**). The stock derivation XOR-folds
  salt/MAC/password-derived material into 8 bytes; fixing it requires a
  protocol/client change. Mitigation: strong admin password and trusted
  management network.
- **CVE-2020-35225 — oversized write-string stack overflows** in TLV `0x0003`,
  `0x0005`, and additionally `0x0009` and `0x000a` (NCC CVSS 6.4 Medium; NVD
  6.8 Medium; **not fixed**). After p5/p6 these write paths require a valid or
  captured auth-v2 token where the authenticated write path is used (or an
  unauthenticated path that remains); length-clamping wrappers are possible in
  future firmware patches. Mitigation: do not expose NSDP, use unique
  credentials, avoid malformed write TLVs, and restrict the management network.
- **Web UI CVEs — outside NSDP, unaffected by p5/p6:** CVE-2020-35223 (CSRF),
  CVE-2020-35228 (stored XSS), CVE-2020-35227 (IP source overflow), and
  CVE-2020-35230 (integer overflows). Mitigation: restrict web UI access to
  trusted administrators/networks, require admin/session/user interaction, and
  do not follow untrusted links while logged in.
- **Already fixed before/at p6:** CVE-2020-35231 and CVE-2020-35224 in p5;
  CVE-2020-26919 in stock V2.6.0.43; CVE-2020-35220, CVE-2020-35232, and
  CVE-2020-35233 in stock V2.6.0.48.

Live-validation note: p5 active-bank/auth-v2/parser-hardening tests and p6
were live-tested on GS116Ev2 on 2026-12-29. On p6, an unauthenticated lone
TLV `0x000b` write with the current DHCP mode (`0x00`) returned NSDP result
`0x0600` and DHCP mode remained `0x00`; a normal authenticated TLV `0x0015`
read succeeded. JGS516PE remains untested on hardware.

## Physical UART and debug surface

The UART console (`115200 8N1`) gives access to the `Switch>` CLI, including
debug/diagnostic commands and switch configuration changes, and Ctrl-C during
boot gives the `loader>` command line. On the author's GS116Ev2, the PCB has
unpopulated sites for a UART-to-RS232 converter IC (likely a MAX3232), so UART
access itself may require SMD soldering skills; UART access is probably not
necessary for normal use, while direct 8-pin SOIC SPI flash access is useful
for experimentation and development. The web `/config/debug.htm` page calls
the same CLI dispatcher, though CLI output goes only to UART. Physical access
to the serial header therefore can reconfigure or brick the switch; secure the
device physically, avoid leaving a UART adapter connected unattended, and do
not run unreviewed CLI write commands during validation.

## Data hygiene: do not commit sensitive data

Use placeholders such as `aa:bb:cc:dd:ee:ff`, `<serial>`, `<password>`,
`<switch-ip>`, and `<session-cookie>` in documentation, tests, issues, and
commit messages. **Do not commit, paste into issues, or share:**

- passwords, web session cookies, `webpass`, `websession*`
- console/UART logs or raw captures that may contain serial numbers, MACs,
  boot data, or command history
- config backups (`*.cfg`) or dumped flash contents
- real serial numbers, product MACs, or full learned-MAC lists from a live
  network
- generated firmware images, extracted inner images, gzip files, flash dumps

Keep such artifacts in ignored local directories (`.gitignore` covers
`build/`, `cache/`, `dist/`, `out/`, `*.bin`, `*.zip`, `*.gz`, `*.elf`, `*.o`,
`*.cfg`, `webpass`, `websession*`, `console_log*`, `flash-dump*`). Before
pushing, run `make guard` (`scripts/check_no_firmware.py`) and review the
diff for accidental lab identifiers.

## No warranty

This project is experimental, unsupported by Netgear, and provided without any
warranty. Flashing modified firmware carries a real risk of bricking the
switch, data/configuration loss, or violating support terms. You are solely
responsible for backing up the device and for any recovery. See
[recovery.md](recovery.md).

## License

Our own source code and documentation in this repository are licensed under
the **MIT License** (see the repository root `LICENSE` file, copyright 2026
Jens J.). Netgear firmware is not included in this repository, and third-party
tools/libraries listed in [build.md](build.md) remain under their own licenses.
The MIT license does not apply to Netgear firmware, which users must obtain
from Netgear under Netgear's own terms.
