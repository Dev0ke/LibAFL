//! SymX Hybrid Fuzzer — x86_64 variant.
//!
//! Coverage-guided fuzzing of closed-source x86_64 binaries (via `libafl_qemu` built for
//! x86_64) combined with concolic test-case generation (via `libafl_symx` driving
//! `symqemu-x86_64`).
//!
//! The shared fuzzer core lives in `../symx_hybrid_common/runner.rs` (included via `#[path]`);
//! it is architecture-agnostic and compiles against this crate's x86_64 libafl_qemu backend.

#[cfg(target_os = "linux")]
#[path = "../../symx_hybrid_common/runner.rs"]
mod runner;

#[cfg(target_os = "linux")]
pub fn main() {
    if let Err(e) = runner::fuzz(libafl_symx::SymxArch::X86_64) {
        eprintln!("Fuzzer failed: {e:?}");
        std::process::exit(1);
    }
}

#[cfg(not(target_os = "linux"))]
pub fn main() {
    panic!("libafl_qemu is only supported on linux!");
}
