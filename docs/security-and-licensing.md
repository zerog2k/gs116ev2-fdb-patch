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
downloaded official copy while keeping the same hash checks. Current p5
generated-output hashes (pinned in `firmware/manifest.json`): patched inner
`elite.bin` `d0bbfda50f15a203068f843f3f56195431cc11508a2c31d66435946a31e12056`
(1,462,520 bytes, `0x1650f8`) and patched outer
`patched_update-2.6.0.50p5.bin`
`9b7f977f0e8a9cd2ed1fac7a0c7156d4187d0c4ced7c81d072c7a4c19e8f3095`
(383,839 bytes, `0x5db5f`). Handler hashes: FDB
`9a80d8b91bf46905b00086a9e87ef7aa071491d4f9679e88124b857dcd6b6ea6`, auth-v2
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
handler; no auth data goes inside the `0xB000` value. On p5 descriptor entry
23 routes TLV `0x001a` through the auth-v2 guard at `0xc0165030` before stock
`0xc0045764`.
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

### p5 auth-v2 hardening and CVE scope

p5 (V2.6.0.50p5, live-tested on GS116Ev2 on 2026-12-29; error paths remain
offline-verified) adds two hardening changes:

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
   file `0x43754`, `0x43848`, `0x4384c`): require a full 4-byte TLV header
   within the received frame and reject 16-bit wrap of the next-offset sum
   while preserving the stock error path.

**Not fixed by p5:** p5 does **not** fix all NSDP weaknesses. Known remaining
issues include CVE-2020-35221 (weak auth-v2 token derivation), CVE-2020-35229
(token reuse/replay), the stock unauthenticated lone DHCP-mode write, and
other stock paths that may not use the auth-v2 handler at all. The guard also
does not make NSDP confidential or add replay protection; clients must still
read TLV `0x0017` before the first auth-v2 operation after boot, use correct
tokens, and avoid exposing NSDP to untrusted networks.

**Auth lockout caveat:** the firmware increments a failure counter on wrong
auth-v2 tokens and three failures trigger a lockout timer (`0x0e00` lockout
result). This applies to the stock write-parser auth preamble used by p4
`0xB000` writes (routed through the p5 guard where descriptor entry 23 is
used) as well as the p2 FDB TLV. Clients must use only the correct configured
password/token, must not retry with a wrong token, and should skip further
FDB or port-name write queries while `client.auth_blocked` is set. The p5
guard's zero-sentinel `0x0d` rejections occur before stock auth and therefore
do not increment that counter, but do not rely on that for live negative
testing.
Never commit passwords, salts, tokens, or session cookies; tests use synthetic
placeholder tokens only.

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
