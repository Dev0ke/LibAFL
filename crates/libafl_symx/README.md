# libafl_symx

SymX / SymFit QEMU concolic execution backend for [LibAFL](https://github.com/AFLplusplus/LibAFL) hybrid fuzzing of closed-source binaries.

This crate provides a [`SymxConcolicStage`](src/stage.rs) that integrates the [SymFit](https://github.com/bitsecurerlab/symfit) symbolic-execution framework (a SymCC-derived QEMU-based concolic engine, a.k.a. `symx`) into a LibAFL hybrid fuzzing loop.

## Why

Unlike the historical source-level SymCC integration (which requires the target's source code), this backend drives the **binary-level SymSan/SymFit QEMU** emulator (`symqemu-<arch>` launched by the `fgtest` driver). This means it works on **closed-source** binaries for architectures such as `x86_64`, `aarch64`, and `mips`.

## How it works

SymFit has no forkserver and no FFI, and runs one-input-per-process (double fork). Therefore the stage spawns `fgtest symqemu-<arch> <target> <input>` as a child process for the currently scheduled corpus input. SymFit solves branch constraints with Z3 in the parent (`fgtest`) and writes new test cases as `id-0-0-*` files into the configured output directory. The stage then deduplicates them (by SHA-1) and feeds the novel ones back into the LibAFL corpus via `Evaluator::evaluate_input`.

## Architecture support

- `x86_64`: fully tested.
- `aarch64` / `mips`: parameterized — build the corresponding `symqemu-<arch>` first with
  `SYMFIT_TARGET_LIST=...,aarch64-linux-user,mips-linux-user ./build.sh symfit-symsan`.

## Usage

See `fuzzers/binary_only/symx_hybrid` for a complete hybrid fuzzer combining `libafl_qemu` coverage fuzzing with this concolic stage.

```rust
use libafl_symx::{SymxArch, SymxConfig, SymxConcolicStage};

let mut config = SymxConfig::new("/path/to/symx/build", SymxArch::X86_64, "/path/to/target");
config.run_every = 1;          // run concolic every N-th scheduled input
config.timeout_ms = 5000;
config.ensure_dirs()?;         // creates work/output dirs, inits the coverage map
let stage = SymxConcolicStage::<_, BytesInput, _, _>::new(config);
// add `stage` to your fuzzer's stages tuple
```

See the [LibAFL concolic book chapter](https://aflplus.plus/libafl-book/advanced_features/concolic.html) for the conceptual background.
