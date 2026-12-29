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
directory. The patched version is `2.6.0.50p5` (patch serial 5, auth-required FDB TLV `0x0015`, read/write port-name TLV `0xB000`, auth-v2 guard for TLV `0x001a` fixing the zero/uninitialized-token bypass, and NSDP parser header/value bounds guards). p5 was live-tested on GS116Ev2 on 2026-12-29 (normal auth-v2 reads/writes work; empty and zero-byte `0x001a` writes are rejected before any `0x0017` publication). JGS516PE remains untested on hardware.

Netgear ships one firmware image for the GS116Ev2 and the 16-port PoE sibling JGS516PE. JGS516PE is expected to be firmware-identical, but the patch has **not** been tested on JGS516PE hardware.

See `docs/build.md`, `docs/versioning.md`, and `docs/recovery.md` for build,
versioning, and flashing/recovery guidance.
