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
downloaded official copy while keeping the same hash checks. Generated files
stay in untracked `build/`/`cache/` and `scripts/check_no_firmware.py` guards
against committing firmware/binaries. The repository is not affiliated with or
endorsed by Netgear; product names and trademarks belong to their owners, and
the firmware contains components with their own licenses.

## NSDP exposure

NSDP is a LAN management protocol transported over **unauthenticated,
plaintext UDP**. The switch's **Plus Utility** setting gates non-discovery
NSDP operations, but that is an application-level access gate, not
encryption or strong authentication. The patched TLV `0x0015` exposes the
switch's learned MAC/VLAN/port table to anyone who can send accepted NSDP
requests; do not expose management NSDP to untrusted networks/VLANs or the
internet, and restrict administrative access to the switch.

## Physical UART and debug surface

The UART console (`115200 8N1`) gives access to the `Switch>` CLI, including
debug/diagnostic commands and switch configuration changes, and Ctrl-C during
boot gives the `loader>` command line. The web `/config/debug.htm` page calls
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

## License placeholder

**No license has been selected for our own source code yet.** Add an explicit
`LICENSE` file (for example MIT, Apache-2.0, or GPL-3.0-compatible, depending
on your goals and any obligations from referenced components) before public
distribution. Until a license is chosen, do not assume permission to copy,
modify, or redistribute this repository's original source and documentation.
Third-party tools/libraries listed in [build.md](build.md) remain under their
own licenses.
