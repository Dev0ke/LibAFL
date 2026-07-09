#!/bin/bash
# Build the x86_64 test target for the SymX hybrid fuzzer.
# Produces a single standalone static binary that:
#   - has a main() reading a file named "testfile" (used by SymFit concolic: `symqemu test testfile`)
#   - exports LLVMFuzzerTestOneInput (used by libafl_qemu; the fuzzer drops a dummy testfile so
#     entry_break reaches the symbol via main).
#
# Usage: ./build_x86_64.sh
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OUT="${1:-$SCRIPT_DIR/test}"

CC="${CC:-gcc}"
echo "[build] using CC=$CC"

"$CC" -O0 -g -static -no-pie -o "$OUT" "$SCRIPT_DIR/test.c"
echo "[build] wrote $OUT"
file "$OUT"

