#!/bin/bash
# Build the mips test target for the SymX hybrid fuzzer.
#
# QEMU's `mips-linux-user` target is BIG-ENDIAN, so symqemu-mips expects big-endian mips ELF
# files. Use gcc-mips-linux-gnu (the BE toolchain), NOT gcc-mipsel-linux-gnu (LE).
#
# Produces a static mips (BE) ELF that:
#   - has a main() reading a file named "testfile" (used by SymFit concolic: `symqemu-mips test testfile`)
#   - exports LLVMFuzzerTestOneInput (used by libafl_qemu; the fuzzer drops a dummy testfile so
#     entry_break reaches the symbol via main).
#
# Usage: ./build.sh
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OUT="${1:-$SCRIPT_DIR/test_mips}"

CC="${CC:-mips-linux-gnu-gcc}"
if ! command -v "$CC" >/dev/null 2>&1; then
    echo "[error] cross compiler '$CC' not found. Install: apt-get install -y gcc-mips-linux-gnu" >&2
    exit 1
fi
echo "[build] using CC=$CC (big-endian mips)"

"$CC" -O0 -g -static -no-pie -o "$OUT" "$SCRIPT_DIR/test.c"
echo "[build] wrote $OUT"
file "$OUT"
