# ADR 015: Stage-3 Batched NPU-Worthy Inspection Workload & `MLIR-AIE 1.5` Offload Gate

**Status:** Proposed (Awaiting Operator Sign-Off Before CPU Prototype or Step A)  
**Date:** 2026-12-09  
**Authors:** Kavach-NPU Engineering  
**Components Affected:** `kavach-train/`, `crates/kavach-core/src/npu_backend.rs`, `tools/npu-xrt-smoke/` *(future Step A `.xclbin` if CPU crossover clears)*  
**Extends:** ADR 007 (Hardware NPU Inference), ADR 013 (Stage-2 Cascade & Go/No-Go Gate), ADR 014 (Stage-2 Runtime Cascade)

---

## 1. Context & Empirical Hardware Reality

Benchmarks measured directly on this **AMD Ryzen 7 7840HS** host (`Zen 4` CPU + `RyzenAI-npu1` Phoenix `XDNA 1` / `aie2`, `XRT 2.25.37`, `amdxdna 2.25.260102.56`) established clear performance boundaries across both Quiet and Performance power profiles:

| Layer | MACs / Dispatch | Quiet CPU Latency | Perf CPU Latency | XRT `amdxdna` Floor (`linux-xdna1-crossover.md`) | Decision |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Stage 1 (3 heads)** | `< 1k` | `~79–82 ns` | `~35 ns` | `~124 µs` sync (`42.5 µs/op` `B=64`) | Permanent CPU |
| **Stage 2 Head 2A** | `41,024` | `3.77 µs` | `1.72–1.81 µs` | `~124 µs` sync | Permanent CPU |
| **Stage 2 Head 2B** | `139,328` | `9.29 µs` | `4.25–4.49 µs` | `~124 µs` sync | Permanent CPU |
| **Synthetic `128³` GEMM** | `2,097,152` | `163.2 µs` | `147.0 µs` | `~124 µs` sync + tile compute | Borderline (`~1×`) |

**Why Stage 3 Exists:** Neither Stage 1 nor Stage 2 justifies waking `/dev/accel/accel0`. XDNA 1 (`npu1`, 4-column `aie2`) achieves **`~5.0–6.76 TOPS` (`~2,500–3,380 GMAC/s`)** on INT8 tiled GEMM via `mlir-aie` (`IRON` + `OpenFIFO` + `AIEVec`) vs. **`~13–15 GMAC/s`** single-thread Quiet CPU INT8 (`~200×` MAC throughput ratio once amortized past XRT's `~124 µs` launch floor). Therefore, NPU offload yields genuine speed & power wins **only** for batched Stage-3 workloads exceeding **`~10M–50M` INT8 MACs per single XRT dispatch (`>= 1 ms` CPU)**, where CPU threads would otherwise stall during heavy write/network storms.

---

## 2. Proposed Decision: Stage-3 Candidate Workloads & Strict Gate Sequence

### 2.1 Candidate Stage-3 Workloads (CPU-Prototyped First in `kavach-train`)
Stage 3 runs **only** asynchronously on batched escalations from Stage 2 / periodic sweeps—never blocking `fanotify`/`eBPF` hot rings:

1. **Stage-3A — Batched Multi-Flow Cross-Correlation Encoder (`B=64` active flows, `seq=64`, `d_model=256`, 3-layer INT8 MLP/Conv/Proj block):**
   - Shape: `[64, 1024] -> 512 -> 512 -> 256 -> 1` or `[64, 64, 256]` projections (`~20M–64M` MACs total per batched tick).
   - Expected CPU time (Quiet single-thread): **`~1.5–4.5 ms`**.
   - Expected XDNA 1 (`npu1`) dispatch (`1` batched `.xclbin` call): **`~124 µs` launch + `~10–30 µs` tile compute ≈ `150–200 µs` (`~10×–25×` faster, `< 0.8 W` average duty)**.
2. **Stage-3B — Deep 64 KiB Suspicious Binary / `/.cache/` / `memfd` Window Classifier (`16` pages × `4096` bytes batched, `[16, 256] -> 1024 -> 512 -> 256 -> 1`):**
   - Triggered only when Stage 2 flags an unknown unsigned payload or low-jitter flow without killing latency on benign builds.

### 2.2 Toolchain Readiness Verified (`MLIR-AIE 1.5` + `llvm-aie`, Read-Only Check)
- `Xilinx/mlir-aie` **`v1.5.0`** ships **`mlir_aie-1.5.0-cp314-cp314-manylinux_2_35_x86_64.whl`**, matching host **Python `3.14.4`** natively (plus `cp311`–`cp313`).
- `Xilinx/llvm-aie` (`nightly`) ships **`llvm_aie-21.0.0.*-py3-none-manylinux_2_27_x86_64.manylinux_2_28_x86_64.whl`**, aligning with host `/usr/lib/llvm-21/bin/llvm-objcopy` and `XRT 2.25.37` / `amdxdna 2.25.260102.56`.
- Kernel installs remain strictly **outside** default `cargo build --workspace` inside an isolated `ironenv` (`tools/npu-xrt-smoke` + feature-gated `npu-hardware`).

### 2.3 Mandatory Governance Gate Before Writing `.xclbin` Kernels (Step A)
1. **ADR 015 Acceptance First:** No Stage-3 code or kernel compilation begins until this ADR is explicitly accepted.
2. **CPU-First Stage-3 Prototype (`kavach-train`):** Build & calibrate Stage-3 weights in Pure-Rust (or exported ONNX/INT8 matrices), prove non-trivial detection lift on real host/detonation telemetry, and measure **>= 500 µs** Quiet CPU time per batch.
3. **Standalone `Step A` Kernel Bring-Up:** Start in `tools/npu-xrt-smoke` with a single verified `256×256` / `1024×1024` `MLIR-AIE 1.5` (`IRON`) INT8 MatMul kernel on `0000:06:00.1`, proving numerical parity (`max_diff <= 1 LSB` quantized output) and end-to-end latency `< CPU / 3` before integrating into `kavach-core::npu_backend`.

---

## 3. Non-Negotiable Safety & Fallback Invariants

- **Zero CPU/Ring Blocking:** If `/dev/accel/accel0` (`render` group) is unavailable, busy, or `EACCES`, `Stage-3` degrades safely (`CoverageDegraded`) without dropping `Stage-1`/`Stage-2` coverage or delaying `observer` ticks.
- **Observer Mode Untouched:** Stage-3 detections emit telemetry/alerts only unless `active-containment` and signed broker manifests authorize containment.
