# LibAFL SymX 混合模糊测试 — 使用手册

本文档详细说明如何使用 `libafl_symx` 组件与 `symx_hybrid` 系列模糊测试器（fuzzer），对**闭源二进制**进行 concolic（混合符号执行）辅助的覆盖引导模糊测试。

支持架构：**x86_64**（已完整测试）、**aarch64 / arm64**（已完整测试）、**mips（大端）**（可构建运行，concolic 生成受上游 symx 限制）。

---

## 目录

- [1. 概述与架构](#1-概述与架构)
- [2. 环境配置](#2-环境配置)
  - [2.1 操作系统与基础工具](#21-操作系统与基础工具)
  - [2.2 Rust 工具链](#22-rust-工具链)
  - [2.3 交叉编译工具链](#23-交叉编译工具链)
  - [2.4 构建 SymX / SymFit](#24-构建-symx--symfit)
  - [2.5 LLVM 开发头文件](#25-llvm-开发头文件)
- [3. 快速开始](#3-快速开始)
  - [3.1 x86_64（推荐入门）](#31-x86_64推荐入门)
  - [3.2 aarch64 / arm64](#32-aarch64--arm64)
  - [3.3 mips（大端）](#33-mips大端)
- [4. 命令行参数](#4-命令行参数)
- [5. 工作原理](#5-工作原理)
- [6. 测试目标程序要求](#6-测试目标程序要求)
- [7. 故障排查](#7-故障排查)

---

## 1. 概述与架构

`libafl_symx` 是 LibAFL 的 concolic 后端组件，驱动 [SymFit（SymX）](https://github.com/bitsecurerlab/symfit) —— 一个基于 SymCC 改进、构建在修改版 QEMU 之上的**二进制级**符号执行引擎。

与传统源码级 SymCC 不同，SymX 通过 **SymSan/SymFit QEMU**（`symqemu-<arch>` + `fgtest` 驱动）在运行时对二进制做动态符号化插桩，因此**无需目标源码**即可对闭源 `x86_64` / `aarch64` / `mips` 二进制进行 concolic 求解。

### 混合模糊测试架构

```
┌─────────────────────── LibAFL StdFuzzer (fuzz_loop) ────────────────────────┐
│  调度器: IndexesLenTimeMinimizerScheduler(PowerQueueScheduler(FAST))         │
│  反馈:   MaxMapFeedback(edges) OR TimeFeedback                              │
│  目标:   (Crash OR Timeout) AND map_objective                               │
│  执行器: QemuExecutor (libafl_qemu, EdgeCoverageModule, SnapshotModule)     │
│  阶段元组:                                                                    │
│    ( CalibrationStage,                                                        │
│      SymxConcolicStage   ← 派生 fgtest/symqemu 生成新种子并回填              │
│      StdPowerMutationalStage(StdMOptMutator(havoc + tokens))                 │
│      AflStatsStage )                                                         │
└──────────────────────────────────────────────────────────────────────────────┘
            │ 每轮选中的语料输入
            ▼
   SymxConcolicStage.perform():
     1) 写当前输入到临时 testfile
     2) spawn: fgtest symqemu-<arch> <target> <testfile>
        env: SYMCC_INPUT_FILE / SYMCC_OUTPUT_DIR / SYMCC_AFL_COVERAGE_MAP / TAINT_OPTIONS
     3) 等待退出（带超时）
     4) 扫描 <OUTPUT_DIR>/id-0-0-* → SHA-1 去重 → evaluate_input 回填语料
     5) 清空 output 目录
```

**两个 QEMU 各司其职**：`libafl_qemu` 高频跑覆盖模糊；`symqemu-<arch>` 低频做 concolic 求解生种。

### 三个独立的架构 fuzzer

`libafl_qemu` 的架构 feature 互斥（一个二进制只能编一个架构后端），因此每个架构一个独立 fuzzer crate，共享架构无关的核心代码：

| Fuzzer 目录 | 架构 | Cargo feature | symqemu 二进制 |
|---|---|---|---|
| `fuzzers/binary_only/symx_hybrid` | x86_64 | `x86_64` | `symqemu-x86_64` |
| `fuzzers/binary_only/symx_hybrid_aarch64` | aarch64 | `aarch64` | `symqemu-aarch64` |
| `fuzzers/binary_only/symx_hybrid_mips` | mips（大端） | `mips` + `be` | `symqemu-mips` |

共享核心：`fuzzers/binary_only/symx_hybrid_common/runner.rs`（通过 `#[path]` 引入各 fuzzer）。

---

## 2. 环境配置

### 2.1 操作系统与基础工具

**仅支持 Linux**（libafl_qemu 依赖）。建议 Ubuntu 22.04+ / Debian 12+。

基础工具：
```bash
sudo apt-get update
sudo apt-get install -y build-essential cmake ninja-build pkg-config git curl \
                       python3 zlib1g-dev libglib2.0-dev libpixman-1-dev
```

验证：
```bash
gcc --version && cmake --version && ninja --version
```

### 2.2 Rust 工具链

需要 **Rust 1.92+**（工作区依赖 `ptcov` 要求 1.92）。

安装 rustup：
```bash
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y
source "$HOME/.cargo/env"
```

安装所需 rust target（交叉编译 libafl_qemu 的 ASAN guest 需要）：
```bash
rustup toolchain install 1.92.0
rustup default 1.92.0
rustup target add x86_64-unknown-linux-gnu        # x86_64 fuzzer
rustup target add aarch64-unknown-linux-gnu       # aarch64 fuzzer
# mips 的 rust-std 官方未提供 1.92 预编译；mips fuzzer 禁用了 rust ASAN guest，
# 因此不需要 mips rust target（见 3.3 节说明）。
```

验证：
```bash
rustc --version    # 应显示 1.92.0
rustup target list --installed
```

### 2.3 交叉编译工具链

仅 x86_64 用本机 `gcc`；aarch64 / mips 需交叉编译器：

```bash
# aarch64（arm64）
sudo apt-get install -y gcc-aarch64-linux-gnu

# mips 大端（注意：symqemu-mips 是大端，必须用 BE 工具链，不是 mipsel）
sudo apt-get install -y gcc-mips-linux-gnu
```

验证：
```bash
aarch64-linux-gnu-gcc --version
mips-linux-gnu-gcc --version
```

### 2.4 构建 SymX / SymFit

这是最重的一步：构建 SymFit QEMU（含 SymCC pass + SymSan runtime + Z3 求解器）。

克隆 symx 仓库并构建：
```bash
git clone https://github.com/bitsecurerlab/symfit.git symx
cd symx
git submodule update --init --recursive
```

**默认只构建 x86_64**。要支持多架构，用 `SYMFIT_TARGET_LIST` 指定：
```bash
# x86_64 + aarch64 + mips 三个架构
SYMFIT_TARGET_LIST=x86_64-linux-user,aarch64-linux-user,mips-linux-user ./build.sh symfit-symsan
```

> **重要**：aarch64 / mips 的 symqemu 编译需要 LLVM 开发头文件（见 2.5 节），否则会报
> `fatal error: llvm/IR/Instruction.def: No such file or directory`。

构建产物（在 `<symx_repo>/build/`）：
- `symsan/bin/fgtest` — concolic 驱动器（实际启动的进程）
- `symfit-symsan/x86_64-linux-user/symqemu-x86_64`
- `symfit-symsan/aarch64-linux-user/symqemu-aarch64`
- `symfit-symsan/mips-linux-user/symqemu-mips`

验证构建：
```bash
ls -la build/symsan/bin/fgtest
ls -la build/symfit-symsan/*/symqemu-*
build/symsan/bin/fgtest    # 应打印 "Usage: ... target input"
```

### 2.5 LLVM 开发头文件

aarch64 / mips 的 symqemu 编译时，`external/symsan/runtime/dfsan_interface.h` 会 `#include <llvm/IR/Instruction.def>`，需要 LLVM 开发头在 include 路径中。

**方案 A**（推荐，简单）：用环境变量传入已有 LLVM 的 include 目录。例如已装 `/opt/llvm12`：
```bash
CFLAGS="-I/opt/llvm12/include" CXXFLAGS="-I/opt/llvm12/include" \
SYMFIT_TARGET_LIST=aarch64-linux-user,mips-linux-user ./build.sh symfit-symsan
```

**方案 B**：安装系统 LLVM 开发包：
```bash
sudo apt-get install -y libclang-dev llvm-dev
# 然后正常 build，头文件会在 /usr/lib/llvm-*/include
```

> x86_64 的 symqemu 在多数 symx 仓库中已预构建好，不需要此步。

---

## 3. 快速开始

以下假设：
- LibAFL 仓库在 `/root/project/LibAFL`
- symx 仓库构建在 `/root/project/symx/build`（按 2.4 节完成）

### 3.1 x86_64（推荐入门）

**第 1 步：构建测试目标二进制**

测试目标在 `fuzzers/binary_only/symx_hybrid/test/test.c`，导出 `LLVMFuzzerTestOneInput` 且 `main()` 读 `testfile`，包含 `1,3,3,7` 魔数分支（concolic 易解、随机难）。

```bash
cd /root/project/LibAFL/fuzzers/binary_only/symx_hybrid
cd test && ./build_x86_64.sh && cd ..
# 产出 test/test（静态 x86_64 ELF）
```

**第 2 步：构建 fuzzer**
```bash
cd /root/project/LibAFL/fuzzers/binary_only/symx_hybrid
cargo build
```

**第 3 步：运行混合模糊测试**
```bash
cargo run -- \
  --target ./test/test \
  --symx-build /root/project/symx/build \
  --seeds ./seeds \
  --output ./out \
  --timeout-ms 500 \
  --symx-timeout-ms 5000 \
  --symx-every 1 \
  --symx-max-new 16 \
  --iters 200 \
  --cores 1
```

**第 4 步：查看结果**
```bash
# 语料库
find out/queue -type f ! -name '.*' | wc -l
# 崩溃（解决方案）
find out/crashes -type f ! -name '.*' | wc -l
# 崩溃输入内容
xxd out/crashes/* | head
```

**预期结果**：应发现 1 个崩溃，其输入以 `01 03 03 07` 开头 —— 即 concolic 引擎求解出的魔数分支（纯随机模糊极难命中）。这证明 concolic + 覆盖混合端到端打通。

日志中应看到 concolic 回填信息（加 `RUST_LOG=libafl_symx=info`）：
```
SymxConcolicStage: ingesting N new concolic input(s) for arch=x86_64
```

**一行冒烟测试**（用 just）：
```bash
just smoke    # 30 轮，自动构建目标并运行
just bench    # 200 轮 release
just results  # 打印语料/崩溃数
```

### 3.2 aarch64 / arm64

**第 1 步：构建 aarch64 测试目标**
```bash
cd /root/project/LibAFL/fuzzers/binary_only/symx_hybrid_aarch64
cd test && ./build.sh && cd ..
# 产出 test/test_aarch64（静态 aarch64 ELF，用 aarch64-linux-gnu-gcc）
```

**第 2 步：构建 aarch64 fuzzer**（需要 aarch64 rust target + 交叉编译器）
```bash
cd /root/project/LibAFL/fuzzers/binary_only/symx_hybrid_aarch64
CROSS_CC=aarch64-linux-gnu-gcc cargo build
```

**第 3 步：运行**
```bash
CROSS_CC=aarch64-linux-gnu-gcc cargo run -- \
  --target ./test/test_aarch64 \
  --symx-build /root/project/symx/build \
  --seeds ./seeds \
  --output ./out \
  --timeout-ms 1000 \
  --symx-timeout-ms 8000 \
  --symx-every 1 \
  --symx-max-new 16 \
  --iters 100 \
  --cores 1
```

**预期结果**：同样找到 `01 03 03 07` 魔数崩溃（concolic 在 arm64 上求解成功）。

> **注意**：aarch64 fuzzer 的 `Cargo.toml` 用 `default-features = false` + `usermode, asan_rust`，
> 不启用 C ASAN guest（避免交叉编译 rust guest 的复杂依赖）。

### 3.3 mips（大端）

> **关键**：`symqemu-mips` 是 QEMU 的 `mips-linux-user` 目标 = **大端（BE）**。必须用
> `gcc-mips-linux-gnu`（BE 工具链）构建目标，**不是** `gcc-mipsel-linux-gnu`（LE）。
> libafl_qemu 的 `mips` feature 单独是 LE，需配合 `be` feature —— fuzzer 的 `Cargo.toml`
> 已配好 `mips = ["libafl_qemu/mips", "libafl_qemu/be"]`。

**第 1 步：构建大端 mips 测试目标**
```bash
cd /root/project/LibAFL/fuzzers/binary_only/symx_hybrid_mips
cd test && ./build.sh && cd ..
# 产出 test/test_mips（静态大端 mips ELF）
file test/test_mips   # 应显示 "MSB executable, MIPS"
```

**第 2 步：构建 mips fuzzer**
```bash
cd /root/project/LibAFL/fuzzers/binary_only/symx_hybrid_mips
CROSS_CC=mips-linux-gnu-gcc cargo build
```

**第 3 步：运行**
```bash
CROSS_CC=mips-linux-gnu-gcc cargo run -- \
  --target ./test/test_mips \
  --symx-build /root/project/symx/build \
  --seeds ./seeds \
  --output ./out \
  --timeout-ms 1000 \
  --symx-timeout-ms 5000 \
  --iters 50 \
  --cores 1
```

**已知限制（mips）**：SymFit 的 mips 符号求解器在 QEMU 9.0 移植版上存在位宽不匹配 bug
（`Sorts (_ BitVec 64) and (_ BitVec 32) are incompatible`），concolic 阶段在 mips 上
基本不产生新输入。fuzzer 仍能正常跑覆盖引导模糊，concolic 阶段会优雅跳过。
详见 `fuzzers/binary_only/symx_hybrid_mips/README.md`。

---

## 4. 命令行参数

三个 fuzzer 共享同一套 CLI（定义在 `symx_hybrid_common/runner.rs`）：

| 参数 | 默认值 | 说明 |
|---|---|---|
| `--target <PATH>` | （必填） | 目标二进制。须导出 `LLVMFuzzerTestOneInput(const u8*, usize)` 且 `main()` 读 `testfile`（fuzzer 会自动放一个 dummy `testfile` 让 entry_break 跑到符号） |
| `--symx-target <PATH>` | = `--target` | SymFit concolic 用的独立目标（有 `main()` 读 `testfile`）。一般与 `--target` 相同 |
| `--symx-build <DIR>` | （必填） | symx 构建目录（含 `symsan/bin/fgtest` 和 `symfit-symsan/<arch>-linux-user/symqemu-<arch>`） |
| `--arch <ARCH>` | 各 fuzzer 内置默认 | `x86_64` / `aarch64` / `mips`。应与 fuzzer 编译的 libafl_qemu 后端一致（不一致会警告） |
| `--seeds <DIR>` | （必填） | 初始种子目录 |
| `--output <DIR>` | `./out` | 输出目录（自动建 `queue/`、`crashes/` 子目录） |
| `--timeout-ms <N>` | `1000` | 单次 QEMU 执行超时（毫秒） |
| `--symx-timeout-ms <N>` | `2000` | 单次 SymFit concolic 子进程超时（毫秒） |
| `--symx-every <N>` | `1` | 每 N 个调度输入跑一次 concolic（>1 可摊薄进程派生开销） |
| `--symx-max-new <N>` | `64` | 单次 concolic 回填新输入上限（防爆语料） |
| `--iters <N>` | `0` | 模糊迭代数（0 = 永久跑） |
| `--cores <SPEC>` | `all` | CPU 核（如 `1`、`0-3`、`all`） |
| `--port <PORT>` | `1337` | broker 端口 |
| `-v` / `--verbose` | 关 | 开启调试日志 |
| `--tokens <FILE>` | 无 | 变异器用的 token 文件（每行一个） |

---

## 5. 工作原理

### concolic 回填流程

`SymxConcolicStage`（`crates/libafl_symx/src/stage.rs`）对每个（或每 N 个）调度输入：

1. **写 testfile**：把当前语料输入写到 `<work_dir>/testfile`（绝对路径，因 fgtest 会切 cwd）。
2. **派生进程**：`fgtest symqemu-<arch> <target> <testfile>`，带环境变量：
   - `SYMCC_INPUT_FILE` = testfile 路径
   - `SYMCC_OUTPUT_DIR` = 输出目录
   - `SYMCC_AFL_COVERAGE_MAP` = 131072 字节覆盖图
   - `TAINT_OPTIONS` = `output_dir=<输出目录>`
3. **等待退出**（带超时，超时则 kill）。
4. **收集**：扫描 `<OUTPUT_DIR>/id-0-0-*`，SHA-1 去重，读入字节数组。
5. **回填**：对每个新输入调 `Evaluator::evaluate_input` —— LibAFL 的反馈/调度器决定是否入语料/解决方案。
6. **清理**：删除 `id-0-0-*` 文件，留干净目录给下次。

### 关键设计点

- **进程派生而非 FFI**：SymFit 无 forkserver、无稳定 C ABI，每个输入 fork 两次跑完即退，故集成只能靠 spawn 子进程。
- **路径绝对化**：`SymxConfig::ensure_dirs()` 把 `work_dir` 规范化为绝对路径，避免 fgtest 切 cwd 后相对路径被误解析（这是踩过的坑）。
- **`extra_qemu_args` 默认不转发**：本地 `fgtest`（argc==4）会拒绝多余参数并 exit(1)，故默认丢弃；需转发（如 `-cpu max`）时设 `SymxConfig.forward_qemu_args = true`（配合新版 fgtest）。
- **优雅降级**：缺 `symqemu-<arch>` 时 `SymxConfig::validate()` 报错并提示构建命令，concolic 阶段跳过，fuzzer 退化为纯覆盖模糊。

### LibAFL 内置调度与变异

fuzzer 用 LibAFL 内置组件，非自研：
- 调度：`IndexesLenTimeMinimizerScheduler` + `PowerQueueScheduler`(FAST)
- 变异：`HavocMutator` + `StdMOptMutator` + `tokens_mutations`
- 阶段：`CalibrationStage`、`StdPowerMutationalStage`、`AflStatsStage`、`SymxConcolicStage`

---

## 6. 测试目标程序要求

用 `libafl_qemu` 跑覆盖模糊 + 用 symx 跑 concolic，**同一个二进制**需满足两点：

1. **导出 `LLVMFuzzerTestOneInput(const unsigned char *buf, size_t len)`** —— libafl_qemu 在此符号处 entry_break，直接调用它跑输入。
2. **有 `main()`，读名为 `testfile` 的文件后调用 `LLVMFuzzerTestOneInput`** —— SymFit concolic 通过 `taint_file` 机制把 `testfile` 的字节标为符号输入。

参考模板（见 `fuzzers/binary_only/symx_hybrid/test/test.c`）：
```c
int LLVMFuzzerTestOneInput(const unsigned char *buf, size_t len) {
    // 被测逻辑（含难分支，让 concolic 发挥）
    if (len >= 4 && buf[0]==1 && buf[1]==3 && buf[2]==3 && buf[3]==7) { /* crash */ }
    return 0;
}

int main(void) {
    unsigned char buf[4096];
    FILE *f = fopen("testfile", "rb");
    if (!f) return 1;
    size_t n = fread(buf, 1, sizeof(buf), f);
    fclose(f);
    return LLVMFuzzerTestOneInput(buf, n);
}
```

**构建要求**：静态链接、no-pie，带调试符号（利于符号解析与回溯）。
```bash
# x86_64
gcc -O0 -g -static -no-pie -o test test.c
# aarch64
aarch64-linux-gnu-gcc -O0 -g -static -no-pie -o test_aarch64 test.c
# mips（大端）
mips-linux-gnu-gcc -O0 -g -static -no-pie -o test_mips test.c
```

> 闭源二进制：若目标已导出 `LLVMFuzzerTestOneInput`（如 libFuzzer 兼容 harness）且有 `main`
> 读文件，可直接用。否则需逆向定位函数地址并在 fuzzer 中调整 entry_break（本手册示例假设
> 符号可用）。

---

## 7. 故障排查

### 构建期

| 报错 | 原因 / 解决 |
|---|---|
| `rustc 1.91.0 is not supported ... ptcov requires rustc 1.92.0` | 升级：`rustup default 1.92.0` |
| `unwinding panics are not supported without std`（libafl_asan_libc） | 该 crate 需 nightly + `-Zbuild-std`；用 `--exclude libafl_asan_libc` 跳过（fuzzer 不依赖它） |
| `can't find crate for core` / `target may not be installed` | 缺 rust target：`rustup target add aarch64-unknown-linux-gnu`（mips 见 3.3，禁 ASAN guest） |
| `CROSS_CC is not set, default to cc` 警告 + ASAN guest 编译失败 | 设 `CROSS_CC=<交叉编译器>` 再 cargo build |
| `fatal error: llvm/IR/Instruction.def: No such file or directory`（symx 构建 aarch64/mips） | 按 2.5 节传 `CFLAGS=-I<llvm>/include` |
| `Invalid ELF image for this architecture`（symx 跑 mips） | symqemu-mips 是大端；目标用 `mips-linux-gnu-gcc`（BE），不是 mipsel |

### 运行期

| 现象 | 原因 / 解决 |
|---|---|
| `[symx] configuration warning: symqemu not found at ...` | 对应架构 symqemu 未构建。按提示 `SYMFIT_TARGET_LIST=...,<arch>-linux-user ./build.sh symfit-symsan`；fuzzer 会退化为纯覆盖模糊 |
| `SymxConcolicStage: no new concolic inputs produced` | concolic 跑了但没生新输入。检查：①symqemu 是否对目标架构稳定（mips 有位宽 bug）②`--symx-timeout-ms` 是否太短 ③加 `-v`/`RUST_LOG=libafl_symx=debug` 看 fgtest stderr |
| `Failed to open input file: No such file or directory` | testfile 路径问题。组件已把 work_dir 绝对化；若仍出现，确认 `--target` 是绝对路径或 fuzzer 能解析 |
| `Symbol LLVMFuzzerTestOneInput not found` | 目标未导出该符号。用 `nm <target> | grep LLVMFuzzerTestOneInput` 确认；闭源二进制需逆向处理 |
| `Fuzzer-respawning ... crashed in a crash handler` | 目标真崩溃（segfault/bus）被当 solution 捕获后 fuzzer 重启 —— 这是**预期行为**，崩溃在 `out/crashes/` |
| fuzzer 启动即崩（PC 指向非预期地址） | harness 的 PC/SP/返回地址重置在某些架构上可能与 libafl_qemu 后端交互异常；mips 上已知 harness 重启机制受限 |

### 调试技巧

```bash
# 开 concolic 阶段日志
RUST_LOG=libafl_symx=info cargo run -- ... 

# 看 fgtest 完整 stderr（含求解过程）
RUST_LOG=libafl_symx=debug cargo run -- ...

# 手动验证 symx concolic 是否工作（不经 fuzzer）
cd /tmp && mkdir -p work/output && cd work
printf '\x00' > testfile && truncate -s 131072 covmap
export SYMCC_INPUT_FILE=$PWD/testfile SYMCC_OUTPUT_DIR=$PWD/output \
       SYMCC_AFL_COVERAGE_MAP=$PWD/covmap TAINT_OPTIONS="output_dir=$PWD/output"
/root/project/symx/build/symsan/bin/fgtest \
  /root/project/symx/build/symfit-symsan/<arch>-linux-user/symqemu-<arch> \
  /path/to/target ./testfile
ls output/id-*    # 应有 id-0-0-* 文件
```

---

**仓库**：https://github.com/Dev0ke/LibAFL（分支 `symx-hybrid-fuzzer`）
**组件 crate**：`crates/libafl_symx/`
**fuzzer**：`fuzzers/binary_only/symx_hybrid{,_aarch64,_mips}/` + 共享 `symx_hybrid_common/`
