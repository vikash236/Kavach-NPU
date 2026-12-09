# ADR 013: Two-Stage Detection Cascade & Stage-2 Quantized Model Design (`kavach-train`, CPU-First)

**Status:** Proposed (**Awaiting Review Sign-Off Before Any Stage-2 Implementation Code**)  
**Date:** 2026-12-09  
**Authors:** Kavach-NPU Architecture Review  
**Components Affected:** `kavach-train/`, `crates/kavach-core/src/npu_backend.rs`, `tools/kavach-pack/`  
**Extends:** ADR 001 (Model Provenance), ADR 004 (Model Integrity), ADR 007 (Hardware NPU Inference), ADR 010 (Linux Port)

---

## 1. Context & Empirical Constraint

Phase 5 benchmarks on `[0000:06:00.1] RyzenAI-npu1` (`aie2`, XRT `2.25.37`) established two hard bounds in [`docs/benchmarks/linux-xdna1-crossover.md`](../benchmarks/linux-xdna1-crossover.md):
1. **XRT / `amdxdna` Dispatch Floor:** Even an empty kernel (`nop.elf`) requires **`~120–125 µs`** per synchronous invocation (`99.85 µs` minimum) or **`~42.5 µs/item`** amortized at pipelined batch size `B=64`.
2. **Stage-1 CPU Speed:** Kavach-NPU's current three linear INT8 heads (`[1, 10, 4]`, `[1, 32, 4]`, `[1, 16, 4]`) evaluate in **`80.19 ns`** total on Ryzen 7 7840HS CPU (`NativeCpuBaseline`).

Therefore, compiling custom XDNA 1 (`mlir-aie` / IRON) kernels *now* would build hardware compiler infrastructure for models that do not exist (`kavach-train/src/lib.rs` is currently a 10-line contract stub). Per **Step B before Step A**, we must design, train, quantize, and benchmark Stage 2 **on CPU first** before deciding whether any AIE2 kernel compilation is justified.

---

## 2. Decision: Two-Stage Cascade Architecture

```
Telemetry Events (fanotify / eBPF / journald)
   │
   ▼
Stage 1: CPU Fast Filter (~80 ns, always active)
   ├── Benign majority ──▶ Drop / update rolling baseline (zero XRT/allocator cost)
   └── Escalated suspicious burst OR periodic batched window (B = 16..64)
          │
          ▼
Stage 2: Deep INT8 QDQ Verifier (`kavach-train` model)
   ├── Run on CPU (`AVX-VNNI` / ORT CPU EP) during Step B & evaluation
   └── Offload to XDNA 1 (Step A + C) ONLY IF CPU time clears crossover gate
```

### 2.1 Stage 1 Remains Permanent on CPU
- Existing Shannon block-entropy, sliding-window bursts, C2 flow CV/jitter, and suspicious audit sequences remain on CPU (`NativeCpuBaseline`). Stage 2 never replaces Stage 1 on per-event hot paths.

### 2.2 Stage-2 Model Scope (`kavach-train` CPU Prototype)
Stage 2 handles the higher-compute classification cases that Stage 1 linear thresholds struggle to separate (e.g., encrypted ransomware drops vs. `rustc` / `zstd` / backup compression, slow-jitter C2 beacons vs. telemetry/SaaS polling):
- **Head 2A — File-Sample Byte-Structure Verifier:** Static INT8 quantized 1D Conv + MLP over escalated 4 KiB write samples (`[B, 1, 4096]` byte sequence or `[B, 16, 256]` block byte-distribution windows + process metadata features) trained to separate legitimate build/compression entropy from ransomware encryption artifacts.
- **Head 2B — Temporal Flow & Exec Sequence Verifier:** Static INT8 quantized 1D Dilated TCN + MLP over sliding window telemetry (`[B, 64, 16]` packet inter-arrival/size/state + process ancestry features).
- **Serialization & Verification:** Exported to static symmetric INT8 QDQ ONNX, hashed and signed with Ed25519 via `tools/kavach-pack` (ADR 004), paired with an ADR-001 dataset manifest and evaluation report.

---

## 3. Non-Negotiable Rules for Step B Execution

1. **No XDNA 1 Kernel Work Until Step B Proves Crossover:** Do **not** install `mlir-aie`, `peano`, or write `.xclbin` kernels until Stage 2 exists as an exported ONNX QDQ model with measured CPU latency and accuracy.
2. **Honest Host-Split Provenance (ADR 001):**
   - Training/validation/test splits must separate builds/hosts/campaigns chronologically—no random row leakage.
   - Include mandatory benign edge-case evaluation on local developer workloads (`rustc`/`cargo`, `zstd`, `tar`, `git`, `ollama` model reads).
   - No raw customer telemetry or secrets committed to git; `kavach-train` holds schema contracts, reproducible PyTorch training/export scripts, and evaluation harness code.
3. **Mandatory AVX-VNNI Comparison:** Benchmarks deciding whether Stage 2 earns NPU offload must compare against **optimized SIMD CPU** (e.g., ONNX Runtime CPU Execution Provider using AVX-VNNI on Zen 4), not unvectorized scalar loops.

---

## 4. Explicit Go/No-Go Gate for Step A (NPU Kernel Compilation)

Step A (separate future ADR + `mlir-aie`/IRON `.xclbin` work) may start **only if** all three criteria pass in Step B evaluation on this machine (`Ryzen 7 7840HS`):

| Criterion | Threshold Required to Enter Step A | Rationale |
| :--- | :--- | :--- |
| **Quality & False-Positive Rate** | Held-out ransomware/C2 recall beats Stage-1 baseline with zero regression on benign build workloads (`cargo build` / `zstd` FPR <= Stage 1) | No point accelerating a noisy model on NPU |
| **Optimized CPU Compute Latency** | **Single/batched CPU EP latency >= 250 µs** (sync) or **>= 100 µs/item** (batched `B=64`) | Must leave >= 2x headroom above XRT's measured `~124 µs` sync / `~42.5 µs` pipelined launch floor |
| **Artifact Completeness** | Exported static INT8 ONNX + canonical `kavach-train` evaluation JSON SHA-256 + exact tensor shape spec frozen | Ensures Step A compiles one concrete kernel shape rather than guessing |

If optimized CPU execution handles Stage 2 in `< 100 µs` with acceptable CPU utilization, Kavach-NPU will **retains CPU execution for Stage 2 as well** and document that outcome without building unnecessary NPU compiler complexity.

---

## 5. Failure Modes & Degraded Fallbacks

- **Model/Bundle Verification Failure:** Broker and Observer fall back to `DEGRADED_OBSERVER` (Stage-1 detection continues; unverified Stage-2 weights never drive containment).
- **Stage-2 Timeout / Queue Saturation:** Bounded Stage-2 worker queue drops excess escalation frames with a `coverage_degraded` telemetry counter while Stage 1 continues alerting deterministically.
- **Standalone Review Gate:** Implementation in `kavach-train/` begins only after this ADR is explicitly moved from `Proposed` to `Accepted` in review.
