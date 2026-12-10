# Kavach-NPU: Honest Architecture & Implementation Status Report

**Document Version:** 1.1.0  
**Project Version:** `v0.3.0-alpha`  
**Date:** December 2026  
**Repository:** [https://github.com/vikash236/Kavach-NPU](https://github.com/vikash236/Kavach-NPU)  
**Audit Context:** Technical audit remediation + Linux Tier-1 port Phases 1–5 (XDNA 1 `amdxdna`, native sensors, least-privilege broker, and hardware crossover evaluation).

---

## 1. Executive Summary

This document provides a strictly verifiable, technical account of the current implementation state of **Kavach-NPU**. It delineates what is genuinely implemented and validated by unit and integration tests versus what is architectural design, software baseline simulation, or currently under active development.

### Audit Remediation Summary (Completed September 2026)
1. **Key Rotation & Signing Hygiene (Step 0):** Removed the hardcoded `DEV_SEED` constant from `kavach-core`. Rotated reference public key to `reference-model-2026-b` and re-signed the active bundle. Replaced deterministic keygen in `kavach-pack` with `OsRng`. Updated all consumers across the workspace.
2. **Hardware Claims Correction (Step 1):** Corrected claims implying that live inference executes directly on physical NPU silicon. Clarified in code documentation, benchmarks, and architectural guides that active sessions execute a verified **deterministic CPU baseline scoring engine** (< 10 µs SLA) over quantized INT8 tensors, while direct ONNX Runtime / Vitis AI Execution Provider hardware offloading remains an architectural design target.
3. **Hardware-Independent Testability (Step 2):** Marked machine-specific hardware tests (`test_npu_path_resolution`, `test_npu_hardware_info_probe`) with `#[ignore]` so clean CI environments run reliably without requiring local `npu_runtime/` binary dependencies. Added automated software fallback tests.
4. **Appropriate Semantic Versioning (Step 3):** Re-versioned the workspace to `v0.3.0-alpha` across all crates to accurately reflect the pre-production, reference implementation phase.

---

## 2. Verifiable Implementation Status Matrix

| Component | Status | Implementation File | Verification Test Suite |
| :--- | :--- | :--- | :--- |
| **Model Verification** | ✅ **Implemented & Verified** | `crates/kavach-core/src/manifest.rs`<br>`crates/kavach-core/src/keys.rs` | `tests/bundle_verification.rs`<br>`manifest::tests::*` (Ed25519, SHA-256, rollback rejection) |
| **NPU Hardware Probe** | ✅ **Implemented (Linux & Windows)** | `crates/kavach-core/src/npu_backend.rs` | `NpuHardwareInfo::probe()` (`amdxdna` `/dev/accel/accel*` + `/opt/xilinx/xrt/version.json` on Linux; PnP/WMI on Windows) |
| **Multi-Head Threat Scorer** | ✅ **CPU Baseline Active** | `crates/kavach-core/src/npu_backend.rs`<br>`crates/kavach-core/src/npu.rs` | `npu_backend::tests::*`, `benches/npu_baseline.rs` (18.6–33.2 ns/head, ~80.2 ns/tick on Ryzen 7 7840HS) |
| **Physical XDNA 1 XRT Smoke & Crossover** | ✅ **Verified (`[0000:06:00.1]`)** | `tools/npu-xrt-smoke/xrt_smoke.cpp`<br>`docs/benchmarks/linux-xdna1-crossover.md` | `make -C tools/npu-xrt-smoke run`, `xrt-smi validate` (`121–124 µs` XRT sync floor vs. `80.2 ns` CPU — retains CPU baseline) |
| **Anti-Ransomware Tripwire** | ✅ **Implemented & Verified** | `crates/kavach-tripwire/src/entropy.rs`<br>`crates/kavach-tripwire/src/sliding_window.rs` | `entropy::tests::*`<br>`sliding_window::tests::*` (Shannon block entropy, burst tracker) |
| **C2 Beacon Detector** | ✅ **Implemented & Verified** | `crates/kavach-beacon/src/lib.rs` | `benches/beacon.rs`<br>32-packet delta and jitter variance feature extraction |
| **Linux Telemetry Collectors & Preflight** | ✅ **Implemented & Verified** | `crates/kavach-sensors/src/linux_fanotify.rs`<br>`crates/kavach-sensors/src/linux_ebpf.rs`<br>`crates/kavach-sensors/src/linux_journal.rs`<br>`crates/kavach-sensors/src/linux_preflight.rs` | `kavach-ebpf/bpf/kavach_probes.bpf.c`, `cargo xtask build-ebpf`, `kavach-npu preflight` |
| **Linux Least-Privilege Broker & Systemd** | ✅ **Implemented & Verified** | `crates/kavach-broker/src/lib.rs`<br>`crates/kavach-core/src/wire_v2.rs`<br>`src/service.rs` | `pidfd_open` + `/proc/<pid>/stat` anti-PID-reuse, `inet kavach` `nftables` (`flags timeout;`), `systemd-analyze verify` |
| **Linux Event & Journald Subscriber** | ✅ **Implemented & Verified** | `crates/kavach-events/src/events.rs`<br>`crates/kavach-sensors/src/linux_journal.rs` | `events::tests::*`, `linux_journal::tests::*` |
| **Windows Legacy Modules (Tier-2)** | ✅ **Gated (`#[cfg(windows)]`)** | `crates/kavach-firewall/src/*`<br>`crates/kavach-wsl/src/*`<br>`src/service.rs` | `#[cfg(windows)]` isolated, workspace compiles cleanly on Linux without regressions |
| **Threat Injection Tooling** | ✅ **Implemented & Verified** | `tools/threat-injector/src/main.rs` | Synthetic entropy generator, burst simulator, lab mode scenarios |
| **Model Bundle Packaging** | ✅ **Implemented & Verified** | `tools/kavach-pack/src/main.rs` | `onnx_builder::tests::*` (bundle manifest generation, signing, verification) |

---

## 3. Detailed Component Deep-Dive

### 3.1 Genuinely Implemented & Production-Quality Components

#### 1. Cryptographic Model Contracts & Verification (`kavach-core`)
- **Ed25519 Signatures:** Model manifests (`manifest.json`) are signed with Ed25519 signatures and verified in constant time before any bundle is accepted.
- **SHA-256 Bundle Integrity:** The hash of the companion `.onnx` graph is verified against the signed manifest. Tampered graphs are rejected immediately.
- **Anti-Rollback Protection:** Monotonic `rollback_generation` counters prevent downgrade attacks against older, potentially vulnerable model bundles.
- **Fail-Safe Degraded Mode:** If a bundle fails signature, hash, or rollback verification, the session safely degrades to `DEGRADED_OBSERVER` mode, preventing unverified models from influencing enforcement actions while continuing telemetry logging.

#### 2. Anti-Ransomware Tripwire Engine (`kavach-tripwire`)
- **Block-Level Shannon Entropy:** Evaluates mathematical Shannon entropy ($H \ge 7.95 \text{ bits/byte}$) on 4KB file blocks to detect high-entropy cryptographic writes.
- **Sparse Intermittent Scanning:** Computes differential entropy across sparse blocks to detect sophisticated ransomware (such as LockBit 3.0 / BlackCat) that skips intermediate blocks.
- **Sliding-Window Burst Tracker:** Tracks file modification bursts within rolling 50ms windows. When the suspension threshold (e.g., 3 high-entropy file writes) is breached, triggers mitigation alerts.

#### 3. Autonomous WFP Firewall Broker (`kavach-firewall`)
- **Kernel-Level Filtering:** Interacts with the Windows Filtering Platform (WFP) to dynamically inject layer-3/layer-4 packet drop filters (`FwpmFilterAdd0`).
- **Fail-Safe Crash Recovery:** Uses `FWPM_FILTER_FLAG_CLEAR_ACTION_ON_SHUTDOWN` so network connectivity is automatically restored if the service stops or terminates abnormally.
- **Anti-Replay Defense:** Verdict dispatch enforces monotonic timestamps and TTL checks (60s cache) to prevent replay of historical containment verdicts.

#### 4. WSL2 Cross-Boundary Virtualization Sentinel (`kavach-wsl` & `kavach-wsl-guest`)
- **AF_VSOCK Transport:** Establishes cross-VM communication between the Hyper-V host and Linux guest (Kali/Ubuntu) without exposing external network ports.
- **Microsecond Clock Synchronization:** Implements strict RTT thresholding (< 50ms) to ensure guest and host timestamps correlate accurately.
- **Cross-Mount Translation:** Accurately translates `/mnt/c/` path references to Windows host drive paths, identifying unauthorized host file modifications originating from Linux processes.

#### 5. Windows SCM Background Service (`src/service.rs`)
- **Native Service Integration:** Registers with the Windows Service Control Manager (SCM) to run as a 24/7 background daemon under `NT AUTHORITY\SYSTEM`.
- **Heartbeat & Event Loops:** Maintains continuous 100ms execution ticks with clean shutdown signaling.

#### 6. Real ONNX Runtime & Hardware Acceleration (`kavach-core::npu_backend`)
- **Feature-Gated Hardware Offload:** Integrated `ort = "2.0.0-rc.13"` behind the `--features npu-hardware` flag. The default build remains 100% pure Rust with zero external binary or C++ runtime dependencies.
- **Safe Dynamic Library Loading:** Built-in safe loader (`init_ort_runtime`) with zero `unsafe` blocks, searching local `npu_runtime/` and system paths.
- **Reference Model Protobuf Generator:** Pure Rust Protobuf generator emitting valid ONNX IR v9 / opset 21 ModelProto graphs with MatMul weights calibrated to exact numerical parity with the baseline engine.
- **Execution Provider Cascade:** `OrtBackendSession` cascades dynamically through Vitis AI EP (AMD XDNA NPU) $\to$ DirectML EP (DirectX 12 GPU on AMD Radeon 780M) $\to$ CPU EP $\to$ native SIMD CPU baseline arithmetic.
- **Empirical Hardware Benchmarks:** Real hardware measurements on AMD Ryzen 7 7840HS:
  - Head 1 (I/O Tripwire): 497.10 µs (< 1,200 µs SLA, 58.6% margin)
  - Head 2 (Net Beacon): 454.62 µs (< 2,500 µs SLA, 81.8% margin)
  - Head 3 (Audit Lineage): 427.22 µs (< 800 µs SLA, 46.6% margin)

---

### 3.2 Architectural Targets & In-Development Features

#### 1. Deep Learning Neural Weights & Training Pipeline (`kavach-train`, `kavach-core::stage2`, ADR 013/014)
- **Current State:** Canonical Pure-Rust Stage-2 inference (`QuantizedMlp`, feature extraction, and bounded `Stage2RuntimeVerifier`) lives in `crates/kavach-core/src/stage2.rs` (zero `unsafe`, zero code duplication with `kavach-train`). Ed25519-signed `Stage2WeightsRef` bundle (`models/active/kavach_stage2_int8.json`, signed with rotated `reference-model-2026-c`, currently at `rollback_generation: 4`) verifies cleanly via `verify_bundle_dir_with_stage2` and activates `stage2_active: true` inside `FanotifyTripwireEvaluator` and `EbpfTelemetryProcessor`, failing closed to Stage-1 deterministic rules on tampering or missing bundles. Phase 3A isolated `fanotify`/`raw_tp/tcp_probe` container captures (`kavach-train/datasets/phase3-lab-traces-v1.json`, `30` sessions: `72` Head 2A + `54` Head 2B) are explicitly tagged with `SampleProvenance::IsolatedLabCapture` (separate from both `HostBenignWorkload` and `ControlledSyntheticAttack`): Head 2A dataset splits (`train=107`, `val=99`, `test=105`) comprise `host_benign=113`, `lab_benign=18`, `lab_attack=54`, `synth_benign=36`, `synth_attack=90`, and Head 2B includes `head2b_host=27`, `head2b_lab_benign=27`, `head2b_lab_attack=27` alongside controlled synthetic sequences. `Head 2A` (`threshold = 0.42`) achieves held-out `recall = 1.000`, `precision = 0.960`, `fpr = 0.035` (catching `18/18` `1:1`/`1:3` sparse-stripe + full-encryption samples and `0/6` held-out `gzip` archive FPs in `~3.77 µs`), and `Head 2B` (`threshold = 0.52`) achieves held-out `recall = 1.000`, `precision = 1.000`, `fpr = 0.000` (`0/9` real `bnet_*` keepalive/LSP/TLS FPs, `9/9` `c1–c3` C2 detection in `~9.4 µs`).
- **ADR 013 Go/No-Go Verdict (`docs/benchmarks/stage2-cpu-evaluation.md`):** Both Stage-2 models (and a synthetic `671,808`-MAC `head2b_heavy_int8` probe at **`44.69 µs`**) fall well below the ~124 µs XDNA 1 XRT sync floor (`go_no_go_for_step_a_npu_kernel = false`), so Kavach runs Stage 2 on CPU rather than prematurely compiling custom XDNA 1 `.xclbin` kernels.
- **Planned Target:** Expand isolated-container capture coverage (`IsolatedLabCapture` via `kavach-sensors` `fanotify`/`eBPF`) to replace the remaining procedural synthetic attack shares (`synth_attack=90` on Head 2A and synthetic Head 2B attack sequences), and only open Step A (XDNA 1 `mlir-aie` offload) if a future Stage-3 workload exceeds the ADR 013 `>= 250 µs` sync / `>= 100 µs/item` `B=64` CPU crossover gate.

#### 3. Linux Kernel eBPF Telemetry & Physical XDNA 1 Verification
- **Current State:** CO-RE `aya` `raw_tp` eBPF probes (`kavach-ebpf/bpf/kavach_probes.bpf.c`, built via `cargo xtask build-ebpf`) and isolated `fanotify`/`journald` collectors (`kavach-sensors`) are implemented and verified alongside least-privilege `systemd` units and `kavach-broker` containment (`docs/adr/011-ebpf-telemetry-boundary.md`, `docs/adr/012-linux-broker-containment.md`).
- **Exec Path Wire Contract (`320`-byte frame):** Per ADR 011 Amendment 1, `struct kavach_bpf_event` expands `comm_or_path` from 32 bytes to 256 bytes (`320`-byte fixed ring event, `512 KiB` ringbuf), preserving full nested paths (such as long `/home/<user>/.cache/...` prefixes up to 255 bytes) with zero `unsafe` parsing.
- **Benchmarking & Hardware Dispatch:** Physical XDNA 1 (`aie2`) execution via XRT 2.25.37 is verified (`tools/npu-xrt-smoke`, `docs/benchmarks/linux-xdna1-crossover.md`), while `NativeCpuBaseline` remains active until future multi-layer quantized models exceed the ~125 µs XRT dispatch floor.
- **Linux Live Soak Overhead Note (Phase 2, 26m 22s):** Measured steady-state live RSS at `20.93 MiB` (`35.0 MiB` cgroup peak vs `< 75 MB` target), upstream `PF_KTHREAD` exclusion + periodicity gating reduced baseline noise to `1` pre-recalibration alert, and `< 0.3%` CPU target vs measured `0.379%` 1-core (`0.024%` host-wide across 16 CPUs, polling-tick bound over 50–100 ms collector/observer loops) reflects an ambiguity in single-core vs multi-core denominator framing that future reports must state explicitly.

---

## 4. Known Security & Repository Items

### 4.1 Private Key in Git History
- **Item:** An early development private key (`keys/dev_root.key`) was committed in historical commit `2bacd26` (Phase 7).
- **Remediation:**
  - `.gitignore` was updated to permanently exclude `keys/*.key`, `keys/*.key.hex`, `keys/*.pub`, and `keys/*.pub.hex`.
  - The signing key infrastructure was rotated in Step 0: `DEV_SEED` constant was removed, and active model bundles were re-signed with reference key `reference-model-2026-b`.
  - On 2026-12-10, `PINNED_REFERENCE_PUBLIC_KEY` and `expected_key_id` were rotated to `reference-model-2026-c` (`rollback_generation: 2`, bumped to `3` on Head 2B port-443 recalibration and `4` after Phase 3B real-corpus retraining) for Stage-2 deployment because the `2026-b` offline signing key was absent from `keys/` (new private `keys/sign.key*` remains gitignored cleanly).
  - All historical commits containing `keys/dev_root.*` were completely purged from git history using `git-filter-repo` (`--invert-paths --force`). No secret material remains in repository commit history.

### 4.2 Release Tagging (`v0.3.0-alpha`)
- **Remediation:** The legacy `v1.0.0` tag was completely deleted locally and from remote `origin`. A new git tag `v0.3.0-alpha` was created and pushed to match the honest semantic versioning of the workspace.

---

## 5. Verification Commands

To independently reproduce and verify this status report on any machine:

```powershell
# 1. Verify workspace compilation and test suite (97+ tests, 0 failures)
cargo test --workspace

# 2. Run unit tests with ignored hardware tests if npu_runtime/ is present
cargo test --workspace -- --ignored

# 3. Inspect system status report contract
cargo run -- status

# 4. Probe physical NPU hardware presence and driver
cargo run -- npu-check
```
