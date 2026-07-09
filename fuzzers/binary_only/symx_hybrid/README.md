# symx_hybrid — Hybrid Coverage + Concolic Fuzzer for Closed-Source Binaries

A [LibAFL](https://github.com/AFLplusplus/LibAFL) hybrid fuzzer that combines:

- **Coverage-guided fuzzing** of closed-source binaries via [`libafl_qemu`](../../../../crates/libafl_qemu) (in-process QEMU user-mode emulation, edge coverage, snapshots).
- **Concolic test-case generation** via [`libafl_symx`](../../../../crates/libafl_symx), which drives the [SymFit](https://github.com/bitsecurerlab/symfit) (SymX) QEMU-based symbolic execution engine (`symqemu-<arch>` + `fgtest`) as a child process to solve branch constraints with Z3 and feed novel inputs back into the corpus.
- **LibAFL built-in scheduling & mutation**: `IndexesLenTimeMinimizerScheduler` + `PowerQueueScheduler` (FAST), `HavocMutator` + `StdMOptMutator` + token mutations, `CalibrationStage`, `AflStatsStage`.

This mirrors the [LibAFL concolic book chapter](https://aflplus.plus/libafl-book/advanced_features/concolic.html) design, but uses the **binary-level SymSan/SymFit QEMU** backend instead of source-level SymCC, so it works on **closed-source** `arm64`/`mips`/`x86_64` binaries.

## Architecture

```
StdFuzzer fuzz_loop
  scheduler: IndexesLenTimeMinimizerScheduler(PowerQueueScheduler(FAST))
  executor:  QemuExecutor (libafl_qemu, EdgeCoverageModule, SnapshotModule)
  stages:    (CalibrationStage,
              SymxConcolicStage   <- spawns fgtest symqemu target input, ingests id-0-0-*
              StdPowerMutationalStage(StdMOptMutator(havoc+tokens)),
              AflStatsStage)
```

Two QEMUs cooperate: `libafl_qemu` runs high-frequency coverage fuzzing in-process; `symqemu-<arch>` runs low-frequency concolic solving per scheduled input.

## Prerequisites

1. **Rust** 1.92+ (the workspace MSRV for `ptcov`).
2. **SymFit (SymX) built** at `<symx_repo>/build`:
   ```bash
   cd <symx_repo>
   SYMFIT_TARGET_LIST=x86_64-linux-user ./build.sh symfit-symsan
   # for arm64/mips add: ...,aarch64-linux-user,mips-linux-user
   ```
   This produces `build/symsan/bin/fgtest` and `build/symfit-symsan/<arch>-linux-user/symqemu-<arch>`.
3. **Target binary**: a static ELF that exports `LLVMFuzzerTestOneInput(const u8*, usize)` AND has a `main()` reading a file named `testfile` (see `test/test.c`). Build with `test/build_x86_64.sh`.

## Build & Run (x86_64, tested)

```bash
# 1. Build the test target (static x86_64 ELF).
cd test && ./build_x86_64.sh && cd ..

# 2. Build the fuzzer.
cargo build --features x86_64

# 3. Run hybrid fuzzing.
cargo run --features x86_64 -- \
  --target ./test/test \
  --symx-build /root/project/symx/build \
  --arch x86_64 \
  --seeds ./seeds \
  --output ./out \
  --timeout-ms 500 \
  --symx-timeout-ms 5000 \
  --symx-every 1 \
  --symx-max-new 16 \
  --iters 200 \
  --cores 1

# Results land in ./out/queue (corpus) and ./out/crashes (solutions).
```

The fuzzer finds the `1,3,3,7` magic-byte crash (RAX=`0xdeadbeef`) — a branch that is trivial for the concolic engine but hard for pure random fuzzing.

## arm64 / mips (parameterized)

The `--arch aarch64` / `--arch mips` selects both the `libafl_qemu` target feature and the `symqemu-<arch>` binary. They require:

1. Building the matching `symqemu-<arch>`:
   ```bash
   SYMFIT_TARGET_LIST=x86_64-linux-user,aarch64-linux-user,mips-linux-user ./build.sh symfit-symsan
   ```
   (QEMU 9.0 port is in progress; aarch64/mips may need extra work.)
2. A cross-compiled static target. For arm64 (`aarch64-linux-gnu-gcc` is required):
   ```bash
   cd test && ./build_aarch64.sh && cd ..
   ```
   mips requires a mips cross-toolchain (not preinstalled here).
3. Build the fuzzer with the matching feature:
   ```bash
   cargo build --features aarch64   # or mips
   ```

If the `symqemu-<arch>` binary is missing, the concolic stage logs a warning and skips, so coverage-only fuzzing still proceeds.

## Options

| Flag | Default | Description |
|---|---|---|
| `--target` | (required) | Target binary for libafl_qemu (must export `LLVMFuzzerTestOneInput`) |
| `--symx-target` | = `--target` | Standalone target for SymFit (with `main()` reading `testfile`) |
| `--symx-build` | (required) | SymX build directory (`<symx_repo>/build`) |
| `--arch` | `x86_64` | `x86_64` / `aarch64` / `mips` |
| `--seeds` | (required) | Initial seed directory |
| `--output` | `./out` | Output directory (`queue/`, `crashes/` created here) |
| `--timeout-ms` | `1000` | Per-input QEMU execution timeout |
| `--symx-timeout-ms` | `2000` | Per-input SymFit concolic child timeout |
| `--symx-every` | `1` | Run concolic stage every N-th scheduled input |
| `--symx-max-new` | `64` | Max new concolic inputs ingested per run |
| `--iters` | `0` | Fuzz iterations (0 = forever) |
| `--cores` | `all` | CPU cores |
| `--tokens` | (none) | Token file for mutators |

## How concolic ingestion works

For each (or every Nth) scheduled corpus input, `SymxConcolicStage`:
1. Writes the input to `<work_dir>/testfile`.
2. Spawns `fgtest symqemu-<arch> <target> <testfile>` with `SYMCC_INPUT_FILE`, `SYMCC_OUTPUT_DIR`, `SYMCC_AFL_COVERAGE_MAP`, `TAINT_OPTIONS=output_dir=...`.
3. Waits (with timeout) for `fgtest` to solve branch constraints with Z3 and write `id-0-0-*` files.
4. Deduplicates them by SHA-1 and calls `Evaluator::evaluate_input` on each novel one — LibAFL's feedback/scheduler decide whether they join the corpus.

See `crates/libafl_symx/README`-less module docs for the component API.
