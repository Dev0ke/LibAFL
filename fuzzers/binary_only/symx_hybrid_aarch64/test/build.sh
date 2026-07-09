#!/bin/bash
# Build the aarch64 (arm64) test target — requires aarch64-linux-gnu-gcc.
# Used for the parameterized arm64 mode (needs symqemu-aarch64 built first).
# Produces a standalone binary with main() reading "testfile"; the libafl_qemu fuzzer
# drops a dummy testfile so entry_break reaches LLVMFuzzerTestOneInput.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OUT="${1:-$SCRIPT_DIR/test_aarch64}"

CC="${CC:-aarch64-linux-gnu-gcc}"
if ! command -v "$CC" >/dev/null 2>&1; then
    echo "[error] cross compiler '$CC' not found. Install gcc-aarch64-linux-gnu." >&2
    exit 1
fi
echo "[build] using CC=$CC"

"$CC" -O0 -g -static -no-pie -o "$OUT" "$SCRIPT_DIR/test.c"
echo "[build] wrote $OUT"
file "$OUT"
