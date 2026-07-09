//! SymX Hybrid Fuzzer — aarch64 (arm64) variant.
//!
//! Coverage-guided fuzzing of closed-source aarch64 binaries (via `libafl_qemu` built for
//! aarch64) combined with concolic test-case generation (via `libafl_symx` driving
//! `symqemu-aarch64`).
//!
//! The shared fuzzer core lives in `../symx_hybrid_common/runner.rs` (included via `#[path]`);
//! it is architecture-agnostic. aarch64-specific notes:
//!   - The harness uses libafl_qemu's arch-agnostic `ArchExtras` (arg passing = X0/X1).
//!   - SymFit's aarch64 symqemu may need a CPU model (e.g. `-cpu max,sve-max-vq=1`); pass it via
//!     SymxConfig.extra_qemu_args with forward_qemu_args=true (requires a newer fgtest that
//!     forwards extra args; the local argc==4 fgtest drops them).

#[cfg(target_os = "linux")]
#[path = "../../symx_hybrid_common/runner.rs"]
mod runner;

#[cfg(target_os = "linux")]
pub fn main() {
    if let Err(e) = runner::fuzz(libafl_symx::SymxArch::AArch64) {
        eprintln!("Fuzzer failed: {e:?}");
        std::process::exit(1);
    }
}

#[cfg(not(target_os = "linux"))]
pub fn main() {
    panic!("libafl_qemu is only supported on linux!");
}
