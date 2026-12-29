#!/bin/sh
# Deterministic build of an NSDP TLV handler.
#
# Usage: scripts/build_handler.sh [OUTPUT_BIN] [SOURCE] [LINK_SCRIPT] [ENTRY]
#   OUTPUT_BIN defaults to build/handler/fdb_tlv_get.bin (relative to repo root)
#   SOURCE defaults to src/fdb_tlv_get.S
#   LINK_SCRIPT defaults to src/link.ld
#   ENTRY defaults to fdb_tlv_get
# Intermediates (.o, .elf, .objdump.txt) are written next to OUTPUT_BIN.
#
# Requires mips-linux-gnu-as/ld/nm/objcopy/objdump and Python 3.
set -eu

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
REPO_ROOT=$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd)
PYTHON=${PYTHON:-python3}

OUT_BIN=${1:-"$REPO_ROOT/build/handler/fdb_tlv_get.bin"}
SRC=${2:-"$REPO_ROOT/src/fdb_tlv_get.S"}
LDSCRIPT=${3:-"$REPO_ROOT/src/link.ld"}
ENTRY=${4:-fdb_tlv_get}

case "$OUT_BIN" in
    /*) ;;
    *) OUT_BIN="$PWD/$OUT_BIN" ;;
esac
OUT_DIR=$(dirname -- "$OUT_BIN")
mkdir -p "$OUT_DIR"

BASE="$OUT_DIR/$ENTRY"
OBJ="$BASE.o"
ELF="$BASE.elf"
RAW="$BASE.raw.bin"

mips-linux-gnu-as -EB -march=mips32 -mabi=32 -o "$OBJ" "$SRC"
mips-linux-gnu-ld -EB -m elf32btsmip --build-id=none -T "$LDSCRIPT" -o "$ELF" "$OBJ"
# Trim the ELF .text alignment padding to the exact function size.
mips-linux-gnu-objcopy -O binary -j .text "$ELF" "$RAW"
size=$(mips-linux-gnu-nm -S --defined-only "$ELF" | awk -v e="$ENTRY" '$4==e{print $2}')
[ -n "$size" ]

"$PYTHON" - "$size" "$RAW" "$OUT_BIN" <<'PY'
import sys

n = int(sys.argv[1], 16)
raw_path, out_path = sys.argv[2], sys.argv[3]
raw = open(raw_path, 'rb').read()
assert len(raw) >= n, (len(raw), n)
assert all(b == 0 for b in raw[n:]), 'unexpected non-zero section padding'
assert n > 0 and n % 4 == 0, n
open(out_path, 'wb').write(raw[:n])
print(f'handler exact size = 0x{n:x} ({n} bytes)')
PY

rm -f "$RAW"
mips-linux-gnu-objdump -d -M no-aliases "$ELF" > "$BASE.objdump.txt"
