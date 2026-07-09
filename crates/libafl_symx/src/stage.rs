//! The SymX concolic tracing stage.
//!
//! [`SymxConcolicStage`] is the bridge between a LibAFL coverage-guided fuzzer and the SymFit
//! (SymX) QEMU-based concolic engine. For each (or every Nth) scheduled corpus input, it spawns
//! `fgtest symqemu-<arch> <target> <input>` as a child process, lets SymFit solve branch
//! constraints with Z3 and write new test cases to the output directory, then deduplicates and
//! feeds the novel ones back into the corpus via [`Evaluator::evaluate_input`].

use alloc::{borrow::{Cow, ToOwned}, collections::BTreeSet, format, string::ToString, vec::Vec};
use core::{fmt::Debug, marker::PhantomData};

use libafl_bolts::Named;
use libafl::{
    Error, HasNamedMetadata,
    corpus::HasCurrentCorpusId,
    fuzzer::Evaluator,
    inputs::{HasMutatorBytes, Input},
    stages::{Restartable, RetryCountRestartHelper, Stage},
    state::{HasCorpus, HasCurrentTestcase, HasExecutions, MaybeHasClientPerfMonitor},
};

use crate::{collector::collect_new_outputs, config::SymxConfig};

/// A concolic tracing stage that drives SymFit QEMU (`symqemu-<arch>` + `fgtest`) as a child
/// process and ingests the generated test cases into the LibAFL corpus.
///
/// This mirrors the historical `ConcolicTracingStage` + `SimpleConcolicMutationalStage` design, but
/// adapted to SymFit's process-spawning execution model (no forkserver, no FFI).
///
/// # Type parameters
/// - `EM` — the event manager type.
/// - `I`  — the input type (must be bytes-like, e.g. `BytesInput`).
/// - `S`  — the fuzzer state.
/// - `Z`  — the fuzzer type (must implement [`Evaluator`]).
pub struct SymxConcolicStage<EM, I, S, Z> {
    name: Cow<'static, str>,
    config: SymxConfig,
    seen: BTreeSet<[u8; 20]>,
    call_count: u64,
    #[allow(dead_code)]
    phantom: PhantomData<(EM, I, S, Z)>,
}

impl<EM, I, S, Z> Debug for SymxConcolicStage<EM, I, S, Z> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SymxConcolicStage")
            .field("name", &self.name)
            .field("arch", &self.config.arch.id())
            .field("call_count", &self.call_count)
            .field("seen", &self.seen.len())
            .finish()
    }
}

impl<EM, I, S, Z> SymxConcolicStage<EM, I, S, Z> {
    /// Create a new stage from a [`SymxConfig`].
    pub fn new(config: SymxConfig) -> Self {
        let stage_id = unsafe {
            let ret = SYMX_STAGE_ID;
            SYMX_STAGE_ID += 1;
            ret
        };
        Self {
            name: Cow::Owned(SYMX_STAGE_NAME.to_owned() + ":" + stage_id.to_string().as_ref()),
            config,
            seen: BTreeSet::new(),
            call_count: 0,
            phantom: PhantomData,
        }
    }

    /// Mutable access to the underlying config (e.g. to tweak `run_every` at runtime).
    pub fn config_mut(&mut self) -> &mut SymxConfig {
        &mut self.config
    }

    /// Number of novel test cases ingested so far (for introspection / stats).
    pub fn ingested(&self) -> usize {
        self.seen.len()
    }
}

#[cfg(feature = "std")]
impl<E, EM, I, S, Z> Stage<E, EM, S, Z> for SymxConcolicStage<EM, I, S, Z>
where
    Z: Evaluator<E, EM, I, S>,
    I: Input + HasMutatorBytes + Clone + From<Vec<u8>>,
    S: HasExecutions
        + HasCorpus<I>
        + HasCurrentTestcase<I>
        + HasCurrentCorpusId
        + MaybeHasClientPerfMonitor,
{
    fn perform(
        &mut self,
        fuzzer: &mut Z,
        executor: &mut E,
        state: &mut S,
        manager: &mut EM,
    ) -> Result<(), Error> {
        self.call_count = self.call_count.wrapping_add(1);
        // Throttle: only run the (expensive) concolic process every Nth scheduled input.
        if self.config.run_every > 1 && !self.call_count.is_multiple_of(self.config.run_every) {
            return Ok(());
        }

        log::debug!(
            "SymxConcolicStage: perform #{} arch={} target={}",
            self.call_count,
            self.config.arch.id(),
            self.config.target
        );

        let input = state.current_input_cloned()?;
        let testfile = self.config.testfile_path();

        // 1) Write the current corpus input to the taint file the target reads.
        let input_bytes = input.mutator_bytes();
        log::debug!(
            "SymxConcolicStage: writing {} byte(s) to '{testfile}' (cwd will be '{}')",
            input_bytes.len(),
            self.config.work_dir
        );
        std::fs::write(&testfile, input_bytes).map_err(|e| {
            Error::illegal_state(format!(
                "SymxConcolicStage: failed to write testfile '{testfile}': {e}"
            ))
        })?;

        // 2) Spawn `fgtest symqemu-<arch> <target> <testfile>` with the SymFit env vars.
        let fgtest = self.config.fgtest_path();
        let symqemu = self.config.symqemu_path();
        let target = self.config.target.clone();
        let output_dir = self.config.output_dir.clone();
        let coverage_map = self.config.coverage_map.clone();
        let taint_options = self.config.taint_options();

        let mut cmd = std::process::Command::new(&fgtest);
        log::debug!(
            "SymxConcolicStage: cmd = {fgtest} {symqemu} {target} {testfile} (cwd={})",
            self.config.work_dir
        );
        cmd.arg(&symqemu)
            .arg(&target)
            .arg(&testfile)
            .env("SYMCC_INPUT_FILE", &testfile)
            .env("SYMCC_OUTPUT_DIR", &output_dir)
            .env("SYMCC_AFL_COVERAGE_MAP", &coverage_map)
            .env("TAINT_OPTIONS", &taint_options)
            .current_dir(&self.config.work_dir)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(if log::log_enabled!(log::Level::Debug) {
                std::process::Stdio::inherit()
            } else {
                std::process::Stdio::null()
            });

        // Extra args: the locally-built `fgtest` checks argc==4 and exits(1) on any extra args,
        // so by default we DO NOT forward them (forwarding would silently break concolic runs).
        // Only forward when the caller explicitly opts in via `forward_qemu_args`.
        if !self.config.extra_qemu_args.is_empty() && self.config.forward_qemu_args {
            log::debug!(
                "SymxConcolicStage: forwarding extra symqemu args {:?}",
                self.config.extra_qemu_args
            );
            for a in &self.config.extra_qemu_args {
                cmd.arg(a);
            }
        } else if !self.config.extra_qemu_args.is_empty() {
            log::warn!(
                "SymxConcolicStage: {} extra_qemu_args present but NOT forwarded (local fgtest \
                 rejects extra args). Set forward_qemu_args=true with a newer fgtest to enable.",
                self.config.extra_qemu_args.len()
            );
        }

        let mut child = match cmd.spawn() {
            Ok(c) => {
                log::debug!(
                    "SymxConcolicStage: spawned fgtest pid={} for input #{}",
                    c.id(),
                    self.call_count
                );
                c
            }
            Err(e) => {
                log::error!(
                    "SymxConcolicStage: failed to spawn fgtest '{fgtest}': {e}. Skipping this input."
                );
                return Ok(()); // non-fatal: keep fuzzing
            }
        };

        // 3) Wait with timeout (poll try_wait to avoid an extra dependency).
        let deadline = std::time::Instant::now() + core::time::Duration::from_millis(self.config.timeout_ms);
        loop {
            match child.try_wait() {
                Ok(Some(_status)) => break,
                Ok(None) => {
                    if std::time::Instant::now() > deadline {
                        log::warn!(
                            "SymxConcolicStage: fgtest timed out after {}ms, killing",
                            self.config.timeout_ms
                        );
                        let _ = child.kill();
                        let _ = child.wait();
                        break;
                    }
                    std::thread::sleep(core::time::Duration::from_millis(10));
                }
                Err(e) => {
                    log::error!("SymxConcolicStage: error waiting for fgtest: {e}");
                    break;
                }
            }
        }

        // 4) Collect novel test cases and feed them back into the corpus.
        let novel = match collect_new_outputs(&output_dir, &mut self.seen, self.config.max_new_per_run)
        {
            Ok(v) => v,
            Err(e) => {
                log::error!(
                    "SymxConcolicStage: failed to collect outputs from '{output_dir}': {e}"
                );
                return Ok(());
            }
        };

        if novel.is_empty() {
            log::debug!(
                "SymxConcolicStage: no new concolic inputs produced for input #{}",
                self.call_count
            );
            return Ok(());
        }

        log::info!(
            "SymxConcolicStage: ingesting {} new concolic input(s) for arch={}",
            novel.len(),
            self.config.arch.id()
        );

        for bytes in novel {
            let new_input: I = bytes.into();
            // evaluate_input runs the input through the executor/feedback and adds it to the
            // corpus if it is interesting (and to solutions if it satisfies the objective).
            let _ = fuzzer.evaluate_input(state, executor, manager, &new_input);
        }

        Ok(())
    }
}

impl<EM, I, S, Z> Restartable<S> for SymxConcolicStage<EM, I, S, Z>
where
    S: HasNamedMetadata + HasCurrentCorpusId,
{
    fn should_restart(&mut self, state: &mut S) -> Result<bool, Error> {
        RetryCountRestartHelper::no_retry(state, &self.name)
    }

    fn clear_progress(&mut self, state: &mut S) -> Result<(), Error> {
        RetryCountRestartHelper::clear_progress(state, &self.name)
    }
}

impl<EM, I, S, Z> Named for SymxConcolicStage<EM, I, S, Z> {
    fn name(&self) -> &Cow<'static, str> {
        &self.name
    }
}

/// Counter for unique stage ids.
static mut SYMX_STAGE_ID: usize = 0;
/// Base name of the stage.
pub static SYMX_STAGE_NAME: &str = "symx_concolic";
