# ADR 013: Two-Stage Detection Cascade & Pure-Rust Stage-2 Model Architecture (`kavach-train`, CPU-First)

**Status:** Accepted (Operator Selected Pure-Rust Zero-Python Baseline; Step B Implementation Authorized)  
**Date:** 2026-12-09  
**Authors:** Kavach-NPU Engineering  
**Components Affected:** `kavach-train/`, `crates/kavach-core/src/npu_backend.rs`, `tools/kavach-pack/`  
**Extends:** ADR 001 (Model Provenance), ADR 004 (Model Integrity), ADR 007 (Hardware NPU Inference), ADR 010 (Linux Port)

---

## 1. Context & Empirical Constraint

Phase 5 benchmarks on `[0000:06:00.1] RyzenAI-npu1` (`aie2`, XRT `2.25.37`) established two hard bounds in [`docs/benchmarks/linux-xdna1-crossover.md`](../benchmarks/linux-xdna1-crossover.md):
1. **XRT / `amdxdna` Dispatch Floor:** Even an empty kernel (`nop.elf`) requires **`~120–125 µs`** per synchronous invocation (`99.85 µs` minimum) or **`~42.5 µs/item`** amortized at pipelined batch size `B=64`.
2. **Stage-1 CPU Speed:** Kavach-NPU's current three linear INT8 heads (`[1, 10, 4]`, `[1, 32, 4]`, `[1, 16, 4]`) evaluate in **`80.19 ns`** total on Ryzen 7 7840HS CPU (`NativeCpuBaseline`).

Host inspection confirmed system `python3` has no `torch`, `onnx`, `onnxruntime`, or `numpy` packages installed, and operator sign-off selected a **Pure-Rust, zero-Python baseline** inside `kavach-train` (zero external Python runtimes, zero `unsafe` blocks).

---

## 2. Decision: Two-Stage Cascade & Pure-Rust `kavach-train` Architecture

```
Telemetry Events (fanotify / eBPF / journald)
   │
   ▼
Stage 1: CPU Fast Filter (~80 ns, always active)
   ├── Benign majority ──▶ Drop / update rolling baseline (zero XRT/allocator cost)
   └── Escalated suspicious burst OR periodic batched window (B = 16..64)
          │
          ▼
Stage 2: Pure-Rust INT8 Multi-Layer Verifier (`kavach-train`)
   ├── Evaluated on CPU (`safe` auto-vectorized Rust INT8 MatMul/Conv1d)
   └── Offload to XDNA 1 (Step A + C) ONLY IF CPU time clears crossover gate
```

### 2.1 Stage 1 Remains Permanent on CPU
- Existing Shannon block-entropy, sliding-window bursts, C2 flow CV/jitter, and suspicious audit sequences remain permanently on CPU (`NativeCpuBaseline`).

### 2.2 Stage-2 Pure-Rust Models (`kavach-train`, Zero `unsafe`)
Stage 2 targets separation problems where Stage-1 scalar thresholds trigger false positives (e.g., `rustc`, `.a`/`.o` ELF builds, `zstd` archives, media vs. ransomware encryption or slow-jitter C2 vs. normal polling):
- **Head 2A — File-Sample Byte-Structure Verifier:** Takes raw 4 KiB write windows (`[B, 4096]`), extracts a 256-dimensional byte-structure feature vector (normalized 64-bin byte histogram + block-quadrant entropy deltas + byte transitions/ASCII ratios), and evaluates a symmetric INT8 quantized multi-layer perceptron (`i8` weights, `i8` activations, `i32` accumulators with explicit per-layer scale) producing `[0.0, 1.0]`.
- **Head 2B — Temporal Flow & Exec Sequence Verifier:** Takes `[B, 64, 16]` sequential telemetry windows and evaluates a symmetric INT8 1D temporal convolution + dense classifier (`i8` weights, `i32` accumulators) producing `[0.0, 1.0]`.
- **Artifact Export:** Exports reproducible JSON weight + scale bundles, canonical `DatasetManifestV1`, and `EvaluationReportV1` (with canonical SHA-256 compatible with `kavach-core` / `kavach-pack` Ed25519 manifest workflows).

---

## 3. Non-Negotiable Rules for Step B Execution

1. **No XDNA 1 Kernel Work Until Step B Proves Crossover:** Do **not** install `mlir-aie`, `peano`, or author `.xclbin` kernels until Stage 2 exists in `kavach-train` with measured CPU latency, MAC counts, and held-out recall/FPR results.
2. **Honest Host-Split Provenance (ADR 001):**
   - Training/validation/test splits must enforce zero host/source overlap (`split_validator` rejects any shared `source_group` across train and test).
   - Every sample carries explicit provenance (`HostBenignWorkload` vs. `ControlledSyntheticAttack`), so benchmarks never conflate synthetic evaluation with captured real-world malware corpora.
   - Zero raw secrets or external PII written into git.
3. **SIMD-Vectorized CPU Baseline:** CPU timing benchmarks must measure release-mode safe Rust (including explicit auto-vectorized chunked `i32` dot products compiled with release optimizations) rather than claiming synthetic slowdowns.

---

## 4. Explicit Go/No-Go Gate for Step A (NPU Kernel Compilation)

Step A (standalone future kernel ADR + `mlir-aie`/IRON `.xclbin`) may begin **only if** all three criteria pass in Step B benchmarks on this machine (`Ryzen 7 7840HS`):

| Criterion | Threshold Required to Enter Step A | Rationale |
| :--- | :--- | :--- |
| **Quality & False-Positive Rate** | Held-out benign-edge-case FPR (`cargo build` / compressed archives / ELF objects) and attack recall beat Stage-1 scalar baseline | Accelerating an uncalibrated model adds zero security value |
| **Optimized CPU Compute Latency** | **Release CPU Stage-2 latency >= 250 µs** (sync `B=1`) or **>= 100 µs/item** (batched `B=64`) | Must leave >= 2x headroom above XRT's measured `~124 µs` sync / `~42.5 µs` pipelined launch floor |
| **Artifact Completeness** | Quantized INT8 layer shapes, exact MAC counts, FP32-vs-INT8 parity delta, and canonical evaluation SHA-256 recorded | Ensures any future kernel ADR compiles exact verified tensor shapes |

If Stage 2 clears quality gates in `< 100 µs` on Zen 4 CPU, Kavach-NPU retains pure-Rust CPU execution for Stage 2 as well without unnecessary kernel-toolchain complexity.

---

## 5. Failure Modes & Degraded Fallbacks

- **Manifest / Integrity Failure:** Observer/Broker fall back to `DEGRADED_OBSERVER`; Stage-1 deterministic rules remain active cleanly.
- **Stage-2 Queue / Latency Overflow:** Bounded escalation queue drops overflow frames with `coverage_degraded` telemetry rather than stalling ingestion.
