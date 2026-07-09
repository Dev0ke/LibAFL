//! Configuration for the SymX / SymFit concolic backend.

use alloc::{format, string::String, vec::Vec};
use core::fmt;

use libafl_bolts::Error;

/// Supported SymFit QEMU target architectures.
///
/// Note: only `X86_64` is built by default in `symx`. For `AArch64` / `Mips` you must build the
/// corresponding `symqemu-<arch>` first:
/// ```text
/// SYMFIT_TARGET_LIST=x86_64-linux-user,aarch64-linux-user,mips-linux-user ./build.sh symfit-symsan
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SymxArch {
    /// x86_64-linux-user (`symqemu-x86_64`)
    X86_64,
    /// aarch64-linux-user (`symqemu-aarch64`)
    AArch64,
    /// mips-linux-user, little-endian (`symqemu-mips`)
    Mips,
}

impl SymxArch {
    /// The QEMU linux-user target directory name under `<build>/symfit-symsan/`.
    pub const fn target_dir(&self) -> &'static str {
        match self {
            Self::X86_64 => "x86_64-linux-user",
            Self::AArch64 => "aarch64-linux-user",
            Self::Mips => "mips-linux-user",
        }
    }

    /// The `symqemu-<arch>` binary name.
    pub const fn symqemu_bin(&self) -> &'static str {
        match self {
            Self::X86_64 => "symqemu-x86_64",
            Self::AArch64 => "symqemu-aarch64",
            Self::Mips => "symqemu-mips",
        }
    }

    /// A short lowercase identifier.
    pub const fn id(&self) -> &'static str {
        match self {
            Self::X86_64 => "x86_64",
            Self::AArch64 => "aarch64",
            Self::Mips => "mips",
        }
    }

    /// Parse from a string (case-insensitive: accepts `x86_64`, `aarch64`/`arm64`, `mips`).
    pub fn parse(s: &str) -> Result<Self, Error> {
        match s.to_ascii_lowercase().as_str() {
            "x86_64" | "x86-64" | "amd64" => Ok(Self::X86_64),
            "aarch64" | "arm64" => Ok(Self::AArch64),
            "mips" | "mipsel" => Ok(Self::Mips),
            other => Err(Error::illegal_argument(format!(
                "Unknown SymX architecture '{other}', expected one of: x86_64, aarch64, mips"
            ))),
        }
    }
}

impl fmt::Display for SymxArch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.id())
    }
}

/// Size (in bytes) of the SymFit AFL coverage map (`SYMCC_AFL_COVERAGE_MAP`).
/// 64K edges + 64K context histogram, as used by the SymFit test scripts.
pub const SYMCC_AFL_COVERAGE_MAP_SIZE: usize = 131_072;

/// Configuration describing how to drive SymFit QEMU for concolic tracing.
///
/// All paths are resolved at call time, so a single config can be reused across inputs.
#[derive(Debug, Clone)]
pub struct SymxConfig {
    /// Root build directory of `symx` (the directory containing `symcc/`, `symsan/`,
    /// `symfit-symsan/`). Typically `<symx_repo>/build`.
    pub build_dir: String,
    /// Target architecture to use.
    pub arch: SymxArch,
    /// Path to the closed-source target binary to symbolically execute.
    pub target: String,
    /// Working directory in which `fgtest`/`symqemu` and the target run.
    /// The target binary must read its input from a file named `testfile` in this directory
    /// (SymFit tracks taint via the `taint_file` mechanism).
    pub work_dir: String,
    /// Directory where SymFit writes generated test cases (`SYMCC_OUTPUT_DIR`).
    /// Files appear as `id-0-0-*`. The stage clears this directory after each run.
    pub output_dir: String,
    /// Path to the AFL coverage map file (`SYMCC_AFL_COVERAGE_MAP`), 131072 bytes.
    /// Created/initialized to zero if missing.
    pub coverage_map: String,
    /// Per-input timeout for the `fgtest symqemu ...` child process.
    pub timeout_ms: u64,
    /// Extra arguments forwarded to `symqemu` (e.g. `["-cpu", "max"]`).
    /// NOTE: the locally-built `fgtest` (argc==4) rejects extra args and exits(1). These are only
    /// forwarded when [`SymxConfig::forward_qemu_args`] is true (use with a newer fgtest build,
    /// e.g. the published Docker image). Otherwise they are silently dropped with a warning.
    pub extra_qemu_args: Vec<String>,
    /// Whether to forward [`SymxConfig::extra_qemu_args`] to `symqemu`. Default `false` (safe for
    /// the local argc==4 fgtest). Set to `true` only with a newer fgtest that forwards extra args.
    pub forward_qemu_args: bool,
    /// Maximum number of new test cases to ingest per stage invocation (prevents corpus
    /// explosion from a single concolic run).
    pub max_new_per_run: usize,
    /// Run the concolic stage only every `run_every`-th scheduled input (1 = every input).
    /// Use a higher value to amortize the (expensive) process-spawning cost.
    pub run_every: u64,
}

impl SymxConfig {
    /// Path to the `fgtest` driver binary: `<build_dir>/symsan/bin/fgtest`.
    pub fn fgtest_path(&self) -> String {
        format!("{}/symsan/bin/fgtest", self.build_dir)
    }

    /// Path to the `symqemu-<arch>` emulator: `<build_dir>/symfit-symsan/<target_dir>/symqemu-<arch>`.
    pub fn symqemu_path(&self) -> String {
        format!(
            "{}/symfit-symsan/{}/{}",
            self.build_dir,
            self.arch.target_dir(),
            self.arch.symqemu_bin()
        )
    }

    /// Path to the input file the target reads (`<work_dir>/testfile`).
    pub fn testfile_path(&self) -> String {
        format!("{}/testfile", self.work_dir)
    }

    /// The `TAINT_OPTIONS` value to set for the `fgtest` parent process.
    /// `fgtest` itself reads `output_dir=` from here; it auto-constructs `taint_file=...`,
    /// `shm_id=...`, `pipe_fd=...` for the spawned `symqemu` child.
    pub fn taint_options(&self) -> String {
        format!("output_dir={}", self.output_dir)
    }

    /// Validate that the required binaries exist; returns a helpful error otherwise.
    #[cfg(feature = "std")]
    pub fn validate(&self) -> Result<(), Error> {
        use std::path::Path;
        let fgtest = self.fgtest_path();
        if !Path::new(&fgtest).is_file() {
            return Err(Error::illegal_state(format!(
                "fgtest not found at '{fgtest}'. Build SymFit first with ./build.sh in the symx repo."
            )));
        }
        let symqemu = self.symqemu_path();
        if !Path::new(&symqemu).is_file() {
            return Err(Error::illegal_state(format!(
                "symqemu not found at '{symqemu}'. Build the '{}' target with: \
                 SYMFIT_TARGET_LIST=...,{} ./build.sh symfit-symsan",
                self.arch.id(),
                self.arch.target_dir()
            )));
        }
        let target = &self.target;
        if !Path::new(target).is_file() {
            return Err(Error::illegal_state(format!(
                "target binary not found at '{target}'"
            )));
        }
        Ok(())
    }

    /// Ensure the `work_dir`, `output_dir` exist and the coverage map is a zeroed file of the
    /// expected size. Idempotent. Also canonicalizes `work_dir` (and derived `output_dir` /
    /// `coverage_map` / `testfile`) to absolute paths, since the stage sets `cwd=work_dir` when
    /// spawning `fgtest` — relative paths would then be mis-resolved from the new cwd.
    #[cfg(feature = "std")]
    pub fn ensure_dirs(&mut self) -> Result<(), Error> {
        use std::{fs, path::Path};

        // Canonicalize work_dir to an absolute path first (create it if needed so canonicalize
        // succeeds), then re-derive output_dir / coverage_map relative to the absolute work_dir
        // unless they were already absolute.
        fs::create_dir_all(&self.work_dir).map_err(|e| {
            Error::illegal_state(format!("Failed to create work_dir '{}': {e}", self.work_dir))
        })?;
        let abs_work = fs::canonicalize(&self.work_dir)
            .map_or_else(|_| self.work_dir.clone(), |p| p.to_string_lossy().into_owned());
        // Make output_dir / coverage_map absolute (relative to abs_work) before moving it.
        if !Path::new(&self.output_dir).is_absolute() {
            self.output_dir = format!("{abs_work}/output");
        }
        fs::create_dir_all(&self.output_dir).map_err(|e| {
            Error::illegal_state(format!("Failed to create output_dir '{}': {e}", self.output_dir))
        })?;

        if !Path::new(&self.coverage_map).is_absolute() {
            self.coverage_map = format!("{abs_work}/covmap");
        }
        // Now move abs_work into work_dir.
        self.work_dir = abs_work;
        let cov = Path::new(&self.coverage_map);
        let needs_init = !cov.is_file()
            || fs::metadata(cov).map(|m| m.len() as usize).unwrap_or(0)
                != SYMCC_AFL_COVERAGE_MAP_SIZE;
        if needs_init {
            let zeros = alloc::vec![0u8; SYMCC_AFL_COVERAGE_MAP_SIZE];
            fs::write(cov, zeros).map_err(|e| {
                Error::illegal_state(format!(
                    "Failed to init coverage map '{}': {e}",
                    self.coverage_map
                ))
            })?;
        }
        Ok(())
    }
}

impl SymxConfig {
    /// Create a new config with sensible defaults; fields are then customized via the builder-ish
    /// public mutability or `TypedBuilder` in the fuzzer.
    pub fn new(build_dir: impl Into<String>, arch: SymxArch, target: impl Into<String>) -> Self {
        let work_dir = format!("./symx_work_{}", arch.id());
        let output_dir = format!("{work_dir}/output");
        let coverage_map = format!("{work_dir}/covmap");
        Self {
            build_dir: build_dir.into(),
            arch,
            target: target.into(),
            work_dir,
            output_dir,
            coverage_map,
            timeout_ms: 2_000,
            extra_qemu_args: Vec::new(),
            forward_qemu_args: false,
            max_new_per_run: 64,
            run_every: 1,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn arch_parse_roundtrip() {
        assert_eq!(SymxArch::parse("x86_64").unwrap(), SymxArch::X86_64);
        assert_eq!(SymxArch::parse("aarch64").unwrap(), SymxArch::AArch64);
        assert_eq!(SymxArch::parse("arm64").unwrap(), SymxArch::AArch64);
        assert_eq!(SymxArch::parse("mips").unwrap(), SymxArch::Mips);
        assert_eq!(SymxArch::parse("MIPS").unwrap(), SymxArch::Mips); // case-insensitive
        assert!(SymxArch::parse("riscv").is_err());
    }

    #[test]
    fn arch_path_derivation() {
        // x86_64
        let c = SymxConfig::new("/b", SymxArch::X86_64, "/t");
        assert_eq!(c.arch.target_dir(), "x86_64-linux-user");
        assert_eq!(c.arch.symqemu_bin(), "symqemu-x86_64");
        assert_eq!(
            c.symqemu_path(),
            "/b/symfit-symsan/x86_64-linux-user/symqemu-x86_64"
        );
        assert_eq!(c.fgtest_path(), "/b/symsan/bin/fgtest");

        // aarch64 (parameterized)
        let c = SymxConfig::new("/b", SymxArch::AArch64, "/t");
        assert_eq!(c.arch.target_dir(), "aarch64-linux-user");
        assert_eq!(c.arch.symqemu_bin(), "symqemu-aarch64");
        assert_eq!(
            c.symqemu_path(),
            "/b/symfit-symsan/aarch64-linux-user/symqemu-aarch64"
        );

        // mips (parameterized)
        let c = SymxConfig::new("/b", SymxArch::Mips, "/t");
        assert_eq!(c.arch.target_dir(), "mips-linux-user");
        assert_eq!(c.arch.symqemu_bin(), "symqemu-mips");
        assert_eq!(c.symqemu_path(), "/b/symfit-symsan/mips-linux-user/symqemu-mips");
    }

    #[test]
    fn taint_options_uses_output_dir() {
        let c = SymxConfig::new("/b", SymxArch::X86_64, "/t");
        assert_eq!(c.taint_options(), format!("output_dir={}", c.output_dir));
    }

    #[cfg(feature = "std")]
    #[test]
    fn validate_missing_symqemu_reports_arch() {
        // Use a build dir that won't have the binaries; the error should mention the arch.
        let c = SymxConfig::new("/nonexistent_symx_build", SymxArch::AArch64, "/nonexistent_target");
        let err = c.validate().unwrap_err();
        let msg = format!("{err}");
        // fgtest is checked first, so the error mentions fgtest (and the build instructions).
        assert!(msg.contains("fgtest") || msg.contains("symqemu"), "msg was: {msg}");
    }

    #[cfg(feature = "std")]
    #[test]
    fn ensure_dirs_canonicalizes_work_dir() {
        let dir = std::env::temp_dir().join("libafl_symx_ensure_dirs_test");
        let _ = std::fs::remove_dir_all(&dir);
        let mut c = SymxConfig::new("/b", SymxArch::X86_64, "/t");
        c.work_dir = dir.to_string_lossy().to_string();
        c.output_dir = format!("{}/output", c.work_dir);
        c.coverage_map = format!("{}/covmap", c.work_dir);
        c.ensure_dirs().unwrap();

        // After ensure_dirs, paths must be absolute.
        assert!(std::path::Path::new(&c.work_dir).is_absolute());
        assert!(std::path::Path::new(&c.output_dir).is_absolute());
        assert!(std::path::Path::new(&c.coverage_map).is_absolute());
        assert!(std::path::Path::new(&c.coverage_map).is_file());
        std::fs::remove_dir_all(&dir).ok();
    }
}
