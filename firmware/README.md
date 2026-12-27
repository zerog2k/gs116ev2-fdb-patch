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
directory. The patched version is `2.6.0.50p2` (patch serial 2, auth-required FDB TLV).

See `docs/build.md`, `docs/versioning.md`, and `docs/recovery.md` for build,
versioning, and flashing/recovery guidance.
