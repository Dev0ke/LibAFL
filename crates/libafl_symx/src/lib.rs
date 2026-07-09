//! `libafl_symx` — SymX / SymFit QEMU concolic execution backend for LibAFL.
//!
//! This crate provides a [`SymxConcolicStage`](stage::SymxConcolicStage) that integrates the
//! [SymFit](https://github.com/bitsecurerlab/symfit) symbolic-execution framework (a SymCC-derived
//! QEMU-based concolic engine, a.k.a. `symx`) into a LibAFL hybrid fuzzing loop.
//!
//! Unlike the historical source-level SymCC integration (which requires the target's source code),
//! this backend drives the **binary-level SymSan/SymFit QEMU** emulator (`symqemu-<arch>` launched
//! by the `fgtest` driver). This means it works on **closed-source** binaries for architectures
//! such as `x86_64`, `aarch64` and `mips`.
//!
//! # How it works
//!
//! SymFit has no forkserver and no FFI, and runs one-input-per-process (double fork). Therefore the
//! stage spawns `fgtest symqemu-<arch> <target> <input>` as a child process for the currently
//! scheduled corpus input. SymFit solves branch constraints with Z3 in the parent (`fgtest`) and
//! writes new test cases as `id-0-0-*` files into the configured output directory. The stage then
//! deduplicates them (by SHA-1) and feeds the novel ones back into the LibAFL corpus via
//! [`Evaluator::evaluate_input`](libafl::fuzzer::Evaluator::evaluate_input).
//!
//! # Example
//!
//! See `fuzzers/binary_only/symx_hybrid` for a complete hybrid fuzzer that combines
//! `libafl_qemu`'s coverage-guided fuzzing with this concolic stage.
//!
//! # Architecture support
//!
//! - `x86_64`: fully tested.
//! - `aarch64` / `mips`: parameterized — build the corresponding `symqemu-<arch>` first with
//!   `SYMFIT_TARGET_LIST=...,aarch64-linux-user,mips-linux-user ./build.sh symfit-symsan`.

#![cfg_attr(not(feature = "std"), no_std)]
#![allow(rustdoc::broken_intra_doc_links)]
// Pedantic lint allowances — this crate drives an external process and the style lints
// (must_use on internal builders, doc backticks, single-char names in a SHA-1 impl) add noise
// without catching real bugs.
#![allow(
    clippy::must_use_candidate,
    clippy::doc_markdown,
    clippy::needless_pass_by_value,
    clippy::module_name_repetitions,
    clippy::similar_names,
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_lossless,
    clippy::ptr_as_ptr,
    clippy::return_self_not_must_use,
)]

extern crate alloc;

pub mod collector;
pub mod config;
pub mod stage;

pub use collector::{collect_new_outputs, sha1};
pub use config::{SymxArch, SymxConfig};
pub use stage::SymxConcolicStage;
