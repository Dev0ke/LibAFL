# symx_hybrid_mips — Hybrid Coverage + Concolic Fuzzer for closed-source mips (BE) binaries

A [LibAFL](https://github.com/AFLplusplus/LibAFL) hybrid fuzzer for **big-endian mips** binaries,
combining `libafl_qemu` (built for `mips`+`be`) coverage fuzzing with `libafl_symx` concolic
generation driving `symqemu-mips`.

## Architecture

See [`../symx_hybrid/README.md`](../symx_hybrid/README.md) for the shared design. This fuzzer
shares the architecture-agnostic core in [`../symx_hybrid_common/runner.rs`](../symx_hybrid_common/runner.rs)
via `#[path]`-inclusion.

## mips specifics

- **Big-endian**: `symqemu-mips` is QEMU's `mips-linux-user` target, which is BE. Build targets
  with `gcc-mips-linux-gnu` (NOT `mipsel`). libafl_qemu is built with the `mips`+`be` features.
- **Concolic solver caveat**: SymFit's mips symbolic solver has a known bitvector width mismatch
  bug (`Sorts (_ BitVec 64) and (_ BitVec 32) are incompatible`) on the QEMU 9.0 port (in
  progress). The concolic stage will therefore produce few/no new inputs on mips until that
  upstream issue is fixed. The fuzzer still runs coverage-guided fuzzing correctly.

## Prerequisites

1. **Rust**: 1.92+.
2. **Cross-toolchain** (only to build the test target): `apt-get install -y gcc-mips-linux-gnu`
   (big-endian; NOT `gcc-mipsel-linux-gnu`).
3. **SymFit mips build**:
   ```bash
   cd <symx_repo>
   CFLAGS="-I/opt/llvm12/include" CXXFLAGS="-I/opt/llvm12/include" \
   SYMFIT_TARGET_LIST=mips-linux-user ./build.sh symfit-symsan
   ```
   (the LLVM include path is needed for `external/symsan/runtime/dfsan_interface.h`.)

## Build & Run

```bash
# 1. Build the BE mips test target.
cd test && ./build.sh && cd ..

# 2. Build the fuzzer (no CROSS_CC / no mips rust target needed; ASAN guest disabled).
cargo build

# 3. Run.
cargo run -- \
  --target ./test/test_mips \
  --symx-build /root/project/symx/build \
  --seeds ./seeds --output ./out \
  --timeout-ms 1000 --symx-timeout-ms 5000 --iters 100 --cores 1
```

If `symqemu-mips` is missing, the concolic stage logs a warning and skips; coverage-only
fuzzing proceeds.
