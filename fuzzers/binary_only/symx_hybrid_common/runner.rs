//! Shared hybrid fuzzer core: libafl_qemu coverage fuzzing + libafl_symx concolic stage.
//!
//! This file is `#[path]`-included by each per-architecture fuzzer crate
//! (`symx_hybrid` for x86_64, `symx_hybrid_aarch64`, `symx_hybrid_mips`). It compiles in the
//! including crate's context, so `libafl_qemu`'s `cfg(cpu_target = "...")` resolves to that
//! fuzzer's selected architecture. The harness itself is architecture-agnostic: libafl_qemu's
//! `ArchExtras` / `Regs` / `write_function_argument` abstract over per-arch calling conventions
//! (x86_64 RDI/RSI, aarch64 X0/X1, mips $a0/$a1).
//!
//! Call [`fuzz`] with the fuzzer's default [`SymxArch`]; the `--arch` CLI flag can override it
//! (but should match the crate's built libafl_qemu backend, else QEMU cannot emulate the target).

#![allow(clippy::too_many_lines, clippy::type_complexity, dead_code, unused_imports)]

use core::time::Duration;
use std::{fs, path::PathBuf, process};

use clap::Parser;
use libafl::{
    corpus::{Corpus, InMemoryOnDiskCorpus, OnDiskCorpus},
    events::{
        launcher::Launcher, ClientDescription, EventConfig, LlmpRestartingEventManager,
        SendExiting,
    },
    executors::ExitKind,
    feedback_and_fast, feedback_or, feedback_or_fast,
    feedbacks::{CrashFeedback, MaxMapFeedback, TimeFeedback, TimeoutFeedback},
    fuzzer::{Fuzzer, StdFuzzer},
    inputs::{BytesInput, HasTargetBytes, Input},
    monitors::MultiMonitor,
    mutators::{havoc_mutations, tokens_mutations, StdMOptMutator, Tokens},
    observers::{CanTrack, HitcountsMapObserver, TimeObserver, VariableMapObserver},
    schedulers::{powersched::PowerSchedule, IndexesLenTimeMinimizerScheduler, PowerQueueScheduler},
    stages::{
        calibrate::CalibrationStage, power::StdPowerMutationalStage, AflStatsStage, IfStage,
        StdMutationalStage,
    },
    state::{HasCorpus, HasSolutions, StdState},
    Error, HasMetadata,
};
use libafl_bolts::{
    core_affinity::Cores,
    os::unix_signals::Signal,
    ownedref::OwnedMutSlice,
    rands::StdRand,
    shmem::{ShMemProvider, StdShMemProvider},
    tuples::{tuple_list, Merge, Prepend},
    AsSlice,
};
use libafl_qemu::{
    elf::EasyElf,
    modules::{AsanGuestModule, SnapshotModule, StdEdgeCoverageModule},
    ArchExtras, Emulator, GuestAddr, GuestReg, MmapPerms, Qemu, QemuExecutor, QemuExitReason,
    QemuMappingsViewer, QemuRWError, QemuShutdownCause, Regs,
};
use libafl_symx::{SymxArch, SymxConfig, SymxConcolicStage};
use libafl_targets::{edges_map_mut_ptr, EDGES_MAP_DEFAULT_SIZE, MAX_EDGES_FOUND};

#[cfg(all(not(miri), debug_assertions))]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

/// CLI options. `--arch` defaults to the fuzzer's built-in default (passed to [`fuzz`]).
#[derive(Parser, Debug)]
#[command(
    name = "symx_hybrid",
    about = "Hybrid coverage + concolic fuzzer for closed-source binaries (libafl_qemu + symx)"
)]
pub struct FuzzerOptions {
    /// Path to the target binary. It must export `LLVMFuzzerTestOneInput(const u8*, usize)` AND
    /// have a `main()` that reads a file named `testfile` (the fuzzer drops a dummy `testfile` so
    /// libafl_qemu's entry-break reaches the symbol via main; SymFit's concolic run uses the same
    /// binary with the real input as `testfile`).
    #[arg(long, required = true)]
    target: PathBuf,

    /// Standalone target for SymFit concolic (with `main()` reading `testfile`). Defaults to
    /// `--target`; set this only if the libafl_qemu and SymFit targets differ.
    #[arg(long)]
    symx_target: Option<PathBuf>,

    /// SymX/SymFit build directory (contains `symsan/bin/fgtest` and
    /// `symfit-symsan/<arch>-linux-user/symqemu-<arch>`).
    #[arg(long, required = true)]
    symx_build: PathBuf,

    /// Target architecture. Should match this fuzzer's built libafl_qemu backend.
    #[arg(long, value_parser = parse_arch)]
    arch: Option<SymxArch>,

    /// Initial seed directory.
    #[arg(long, required = true)]
    seeds: PathBuf,

    /// Output directory (queue/crashes subdirs are created here).
    #[arg(long, default_value = "./out")]
    output: PathBuf,

    /// Per-input execution timeout (milliseconds) for the QEMU fuzzer.
    #[arg(long, default_value_t = 1000_u64)]
    timeout_ms: u64,

    /// Per-input timeout (milliseconds) for the SymFit concolic child process.
    #[arg(long, default_value_t = 2000_u64)]
    symx_timeout_ms: u64,

    /// Run the concolic stage every N-th scheduled input (1 = every input).
    #[arg(long, default_value_t = 1_u64)]
    symx_every: u64,

    /// Maximum new concolic inputs to ingest per concolic run.
    #[arg(long, default_value_t = 64_usize)]
    symx_max_new: usize,

    /// Number of fuzzing iterations before exiting (0 = run forever).
    #[arg(long, default_value_t = 0_u64)]
    iters: u64,

    /// CPU cores to use.
    #[arg(long, default_value = "all", value_parser = Cores::from_cmdline)]
    cores: Cores,

    /// Broker port.
    #[arg(long = "port", default_value_t = 1337_u16)]
    port: u16,

    /// Enable verbose client output.
    #[arg(short, long)]
    verbose: bool,

    /// Extra token file (one token per line) fed to the mutators.
    #[arg(long)]
    tokens: Option<PathBuf>,
}

fn parse_arch(s: &str) -> Result<SymxArch, Error> {
    SymxArch::parse(s)
}

pub const MAX_INPUT_SIZE: usize = 1_048_576; // 1MB

pub type ClientState =
    StdState<InMemoryOnDiskCorpus<BytesInput>, BytesInput, StdRand, OnDiskCorpus<BytesInput>>;

/// Entry point. `default_arch` is the architecture this fuzzer crate was built for
/// (used when `--arch` is not passed on the CLI).
pub fn fuzz(default_arch: SymxArch) -> Result<(), Error> {
    env_logger::init();
    let options = FuzzerOptions::parse();

    if options.verbose {
        log::set_max_level(log::LevelFilter::Debug);
    }

    // Resolve the effective arch: CLI override, else the crate's default.
    let arch = options.arch.unwrap_or(default_arch);
    if arch != default_arch {
        log::warn!(
            "--arch {arch} differs from this fuzzer's built backend ({default_arch}); \
             libafl_qemu may fail to emulate the target. Build the matching fuzzer crate instead."
        );
    }

    let program = std::env::args().next().unwrap();
    log::info!("Program: {program}");
    log::info!("Target: {:?}  arch={arch}", options.target);
    log::info!(
        "SymX build: {:?}  concolic-every={}",
        options.symx_build, options.symx_every
    );

    // Canonicalize to absolute paths: SymxConcolicStage sets cwd=work_dir when spawning fgtest,
    // so a relative target path would not resolve from there.
    let target = options.target.clone();
    let symx_target = options.symx_target.clone().unwrap_or_else(|| options.target.clone());
    let target_abs = std::fs::canonicalize(&target).unwrap_or_else(|_| target.clone());
    let symx_target_abs = std::fs::canonicalize(&symx_target).unwrap_or_else(|_| symx_target.clone());
    let symx_build_abs =
        std::fs::canonicalize(&options.symx_build).unwrap_or_else(|_| options.symx_build.clone());

    // Validate symx up-front (non-fatal: coverage-only fuzzing proceeds if symx missing).
    let mut symx_probe = SymxConfig::new(
        symx_build_abs.to_string_lossy().to_string(),
        arch,
        symx_target_abs.to_string_lossy().to_string(),
    );
    symx_probe.timeout_ms = options.symx_timeout_ms;
    symx_probe.max_new_per_run = options.symx_max_new;
    symx_probe.run_every = options.symx_every;
    if let Err(e) = symx_probe.validate() {
        eprintln!("[symx] configuration warning: {e}");
        eprintln!("[symx] concolic stage will skip; coverage-only fuzzing will proceed.");
    }

    let queue_dir = options.output.join("queue");
    let crashes_dir = options.output.join("crashes");
    fs::create_dir_all(&queue_dir)
        .map_err(|e| Error::illegal_state(format!("queue dir: {e}")))?;
    fs::create_dir_all(&crashes_dir)
        .map_err(|e| Error::illegal_state(format!("crashes dir: {e}")))?;
    fs::create_dir_all(&options.seeds)
        .map_err(|e| Error::illegal_state(format!("seeds dir: {e}")))?;

    let seed_files: Vec<PathBuf> = fs::read_dir(&options.seeds)
        .map_err(|e| Error::illegal_state(format!("read seeds: {e}")))?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .collect();
    log::info!("Loaded {} seed file(s).", seed_files.len());

    let symx_build = symx_build_abs;
    let symx_timeout_ms = options.symx_timeout_ms;
    let symx_max_new = options.symx_max_new;
    let symx_every = options.symx_every;
    let tokens_path = options.tokens.clone();
    let iters = options.iters;
    let timeout = Duration::from_millis(options.timeout_ms);
    let output_dir = options.output.clone();

    let mut run_client = |state: Option<_>,
                          mut mgr: LlmpRestartingEventManager<_, _, _, _, _>,
                          client_description: ClientDescription| {
        // ---- Coverage observer + edge module ----
        let mut edges_observer = unsafe {
            HitcountsMapObserver::new(VariableMapObserver::from_mut_slice(
                "edges",
                OwnedMutSlice::from_raw_parts_mut(edges_map_mut_ptr(), EDGES_MAP_DEFAULT_SIZE),
                &raw mut MAX_EDGES_FOUND,
            ))
            .track_indices()
        };

        let edge_coverage_module = StdEdgeCoverageModule::builder()
            .map_observer(edges_observer.as_mut())
            .build()?;

        let snapshot_module = SnapshotModule::with_filters(AsanGuestModule::snapshot_filters());

        let modules = tuple_list!(edge_coverage_module).prepend(Some(snapshot_module));

        let qemu_args = vec![program.clone(), target_abs.to_string_lossy().to_string()];

        // The target's main() reads a file named "testfile" before calling
        // LLVMFuzzerTestOneInput. entry_break runs QEMU from _start to the symbol, so main
        // executes first and needs testfile to exist. Drop a dummy so the initial run-to-break
        // succeeds; afterwards the harness drives the symbol directly (PC is reset each run).
        let _ = std::fs::write("testfile", b"\x00");

        let emulator = Emulator::empty()
            .qemu_parameters(qemu_args.clone())
            .modules(modules)
            .build()?;
        let qemu = emulator.qemu();

        // Resolve LLVMFuzzerTestOneInput.
        let mut elf_buffer = Vec::new();
        let elf = EasyElf::from_file(qemu.binary_path(), &mut elf_buffer)?;
        let test_one_input_ptr = elf
            .resolve_symbol("LLVMFuzzerTestOneInput", qemu.load_addr())
            .ok_or_else(|| {
                Error::illegal_state(format!(
                    "Symbol LLVMFuzzerTestOneInput not found in {target_abs:?}"
                ))
            })?;
        log::info!("LLVMFuzzerTestOneInput @ {test_one_input_ptr:#x}");
        qemu.entry_break(test_one_input_ptr);

        let mappings = QemuMappingsViewer::new(&qemu);
        log::info!("Mappings:\n{mappings:#?}");

        let pc: GuestReg = qemu.read_reg(Regs::Pc).unwrap();
        log::info!("Break at PC = {pc:#x}");
        let ret_addr: GuestAddr = qemu.read_return_address().unwrap();
        qemu.set_breakpoint(ret_addr);

        let input_addr = qemu.map_private(0, MAX_INPUT_SIZE, MmapPerms::ReadWrite)?;
        let stack_ptr = qemu.read_reg(Regs::Sp).unwrap();

        // The harness is arch-agnostic: write_function_argument maps to the correct
        // argument-passing register per arch (RDI/RSI on x86_64, X0/X1 on aarch64, $a0/$a1 on mips).
        let reset = |qemu: Qemu, buf: &[u8], len: GuestReg| -> Result<(), QemuRWError> {
            unsafe {
                qemu.write_mem(input_addr, buf)?;
                qemu.write_reg(Regs::Pc, test_one_input_ptr as GuestReg)?;
                qemu.write_reg(Regs::Sp, stack_ptr)?;
                qemu.write_return_address(ret_addr)?;
                qemu.write_function_argument(0, input_addr as GuestReg)?;
                qemu.write_function_argument(1, len)?;
                match qemu.run() {
                    Ok(QemuExitReason::Breakpoint(_)) => {}
                    Ok(QemuExitReason::End(QemuShutdownCause::HostSignal(
                        Signal::SigInterrupt,
                    ))) => process::exit(0),
                    _ => {}
                }
                Ok(())
            }
        };

        let mut harness =
            |emulator: &mut Emulator<_, _, _, _, _, _, _>, _state: &mut _, input: &BytesInput| {
                let qemu = emulator.qemu();
                let target = input.target_bytes();
                let mut buf = target.as_slice();
                let mut len = buf.len();
                if len > MAX_INPUT_SIZE {
                    buf = &buf[0..MAX_INPUT_SIZE];
                    len = MAX_INPUT_SIZE;
                }
                let _ = reset(qemu, buf, len as GuestReg);
                ExitKind::Ok
            };

        // ---- Feedbacks / objective ----
        let time_observer = TimeObserver::new("time");
        let map_feedback = MaxMapFeedback::with_name("map_feedback", &edges_observer);
        let map_objective = MaxMapFeedback::with_name("map_objective", &edges_observer);

        let calibration = CalibrationStage::new(&map_feedback);

        // Stats stage borrows map_feedback; build it BEFORE the feedback_or! move below.
        let stats_stage = IfStage::new(
            |_, _, _, _| Ok(false),
            tuple_list!(
                AflStatsStage::builder()
                    .map_feedback(&map_feedback)
                    .build()?
            ),
        );

        let mut feedback = feedback_or!(map_feedback, TimeFeedback::new(&time_observer));
        let mut objective = feedback_and_fast!(
            feedback_or_fast!(CrashFeedback::new(), TimeoutFeedback::new()),
            map_objective
        );

        // ---- State ----
        let cd_id = client_description.id();
        let mut state = state.unwrap_or_else(|| {
            StdState::new(
                StdRand::new(),
                InMemoryOnDiskCorpus::no_meta(output_dir.join("queue").join(cd_id.to_string()))
                    .unwrap(),
                OnDiskCorpus::new(output_dir.join("crashes").join(cd_id.to_string())).unwrap(),
                &mut feedback,
                &mut objective,
            )
            .unwrap()
        });

        let scheduler = IndexesLenTimeMinimizerScheduler::new(
            &edges_observer,
            PowerQueueScheduler::new(&mut state, &edges_observer, PowerSchedule::fast()),
        );

        // ---- Tokens ----
        let mut tokens = Tokens::new();
        if let Some(tp) = &tokens_path {
            if let Err(e) = tokens.add_from_file(tp) {
                log::warn!("Failed to read tokens file {tp:?}: {e}");
            }
        }
        state.add_metadata(tokens);

        // ---- Mutators / power stage (LibAFL built-in scheduling + mutation) ----
        // StdMOptMutator takes a mutators *tuple* (havoc + tokens).
        let mopt = StdMOptMutator::new(&mut state, havoc_mutations().merge(tokens_mutations()), 7, 5)?;
        let power: StdPowerMutationalStage<_, _, BytesInput, _, _, _> =
            StdPowerMutationalStage::new(mopt);

        // ---- SymX concolic stage ----
        let mut symx_config = SymxConfig::new(
            symx_build.to_string_lossy().to_string(),
            arch,
            symx_target_abs.to_string_lossy().to_string(),
        );
        let client_work = format!("{}/symx_work_{}_{}", output_dir.display(), arch.id(), cd_id);
        symx_config.work_dir = client_work.clone();
        symx_config.output_dir = format!("{client_work}/output");
        symx_config.coverage_map = format!("{client_work}/covmap");
        symx_config.timeout_ms = symx_timeout_ms;
        symx_config.max_new_per_run = symx_max_new;
        symx_config.run_every = symx_every;
        if let Err(e) = symx_config.ensure_dirs() {
            log::warn!("symx ensure_dirs failed: {e}");
        }
        let symx_stage: SymxConcolicStage<_, BytesInput, _, _> =
            SymxConcolicStage::new(symx_config);

        let mut stages = tuple_list!(calibration, symx_stage, power, stats_stage);

        let mut fuzzer = StdFuzzer::new(scheduler, feedback, objective);
        let observers = tuple_list!(edges_observer, time_observer);
        let mut executor = QemuExecutor::new(
            emulator,
            &mut harness,
            observers,
            &mut fuzzer,
            &mut state,
            &mut mgr,
            timeout,
        )?;

        if state.must_load_initial_inputs() {
            state
                .load_initial_inputs_by_filenames(&mut fuzzer, &mut executor, &mut mgr, &seed_files)
                .unwrap_or_else(|e| log::warn!("Failed to load initial corpus: {e}"));
            log::info!("Corpus size: {}", state.corpus().count());
        }

        if iters > 0 {
            fuzzer.fuzz_loop_for(&mut stages, &mut executor, &mut state, &mut mgr, iters)?;
        } else {
            fuzzer.fuzz_loop(&mut stages, &mut executor, &mut state, &mut mgr)?;
        }

        mgr.send_exiting()?;
        Err(Error::ShuttingDown)
    };

    let launcher = Launcher::builder()
        .shmem_provider(StdShMemProvider::new().map_err(|e| {
            Error::illegal_state(format!("shared memory: {e}"))
        })?)
        .broker_port(options.port)
        .configuration(EventConfig::from_build_id())
        .monitor(MultiMonitor::new(|s| println!("{s}")))
        .run_client(&mut run_client)
        .cores(&options.cores)
        .build();

    match launcher.launch() {
        Ok(()) => Ok(()),
        Err(Error::ShuttingDown) => {
            println!("Run finished successfully.");
            Ok(())
        }
        Err(err) => Err(err),
    }
}
