# symx_hybrid_aarch64 — Hybrid Coverage + Concolic Fuzzer for closed-source arm64 binaries

A [LibAFL](https://github.com/AFLplusplus/LibAFL) hybrid fuzzer for **aarch64 (arm64)** binaries,
combining `libafl_qemu` (built for `aarch64`) coverage fuzzing with `libafl_symx` concolic
generation driving `symqemu-aarch64`.

## Architecture

See [`../symx_hybrid/README.md`](../symx_hybrid/README.md) for the shared design. This fuzzer
shares the architecture-agnostic core in [`../symx_hybrid_common/runner.rs`](../symx_hybrid_common/runner.rs)
via `#[path]`-inclusion.

## aarch64 specifics

- The harness uses libafl_qemu's arch-agnostic `ArchExtras` (argument passing = X0/X1).
- SymFit's aarch64 symqemu may want a CPU model (e.g. `-cpu max,sve-max-vq=1`); pass it via
  `SymxConfig.extra_qemu_args` with `forward_qemu_args=true` (requires a newer `fgtest` that
  forwards extra args; the local argc==4 `fgtest` drops them with a warning).
- This fuzzer does NOT enable the C ASAN guest (which needs a cross-compiled rust guest); it
  uses `asan_rust` + `usermode` only.

## Prerequisites

1. **Cross-toolchain**: `apt-get install -y gcc-aarch64-linux-gnu`
2. **Rust aarch64 target**: `rustup target add aarch64-unknown-linux-gnu`
3. **SymFit aarch64 build**:
   ```bash
   cd <symx_repo>
   CFLAGS="-I/opt/llvm12/include" CXXFLAGS="-I/opt/llvm12/include" \
   SYMFIT_TARGET_LIST=aarch64-linux-user ./build.sh symfit-symsan
   ```
4. **Rust**: 1.92+.

## Build & Run

```bash
# 1. Build the aarch64 test target.
cd test && ./build.sh && cd ..

# 2. Build the fuzzer.
CROSS_CC=aarch64-linux-gnu-gcc cargo build

# 3. Run hybrid fuzzing.
CROSS_CC=aarch64-linux-gnu-gcc cargo run -- \
  --target ./test/test_aarch64 \
  --symx-build /root/project/symx/build \
  --seeds ./seeds --output ./out \
  --timeout-ms 1000 --symx-timeout-ms 8000 --symx-every 1 \
  --symx-max-new 16 --iters 100 --cores 1
```

The fuzzer finds the `1,3,3,7` magic-byte crash (concolic-solved) on aarch64, same as x86_64.

If `symqemu-aarch64` is missing, the concolic stage logs a warning and skips; coverage-only
fuzzing proceeds.
