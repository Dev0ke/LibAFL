//! SymX Hybrid Fuzzer — mips variant (big-endian).
//!
//! Coverage-guided fuzzing of closed-source mips big-endian binaries (via `libafl_qemu` built
//! for mips+be) combined with concolic test-case generation (via `libafl_symx` driving
//! `symqemu-mips`, which is QEMU's mips-linux-user = BE target).
//!
//! The shared fuzzer core lives in `../symx_hybrid_common/runner.rs` (included via `#[path]`);
//! it is architecture-agnostic. mips-specific notes:
//!   - symqemu-mips is BIG-ENDIAN; build targets with `gcc-mips-linux-gnu -static` (NOT mipsel).
//!   - The harness uses libafl_qemu's arch-agnostic `ArchExtras` (arg passing = $a0/$a1).
//!   - SymFit's mips symqemu requires `CONFIG_2nd_ccache` in its build (handled by build.sh).

#[cfg(target_os = "linux")]
#[path = "../../symx_hybrid_common/runner.rs"]
mod runner;

#[cfg(target_os = "linux")]
pub fn main() {
    if let Err(e) = runner::fuzz(libafl_symx::SymxArch::Mips) {
        eprintln!("Fuzzer failed: {e:?}");
        std::process::exit(1);
    }
}

#[cfg(not(target_os = "linux"))]
pub fn main() {
    panic!("libafl_qemu is only supported on linux!");
}
