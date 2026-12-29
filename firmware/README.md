# Firmware inputs

This directory contains only metadata. **No Netgear firmware or generated
binary image is stored in this repository.**

`manifest.json` pins the official Netgear download URL and the SHA-256 hashes
of:

- the official ZIP archive,
- the outer update image inside the ZIP,
- the decompressed inner `elite.bin` image.

To build the patched firmware, fetch the official ZIP from Netgear (or pass a
local copy of the official ZIP with `make integration FIRMWARE=/path/to.zip`),
verify the pinned hashes, and build locally under the ignored `build/`
directory. The patched version is `2.6.0.50p6` (patch serial 6, auth-required FDB TLV `0x0015`, read/write port-name TLV `0xB000`, p5 auth-v2 guard for TLV `0x001a` fixing the zero/uninitialized-token bypass, p5 NSDP parser header/value bounds guards, and p6 fix for CVE-2020-35226 at stock write-parser offset `0x43d3c` (`14620027` -> `10000027`) closing the unauthenticated lone DHCP-mode TLV `0x000b` write special case). p5 and p6 were live-tested on GS116Ev2 on 2026-12-29: p5 rejects empty/8-zero-byte `0x001a` writes before any `0x0017` publication, and p6 rejects an unauthenticated lone `0x000b` write with NSDP result `0x0600` while DHCP mode stays unchanged; normal auth-v2 reads/writes still work. JGS516PE remains untested on hardware.

Netgear ships one firmware image for the GS116Ev2 and the 16-port PoE sibling JGS516PE. JGS516PE is expected to be firmware-identical, but the patch has **not** been tested on JGS516PE hardware.

See `docs/build.md`, `docs/versioning.md`, and `docs/recovery.md` for build,
versioning, and flashing/recovery guidance.
