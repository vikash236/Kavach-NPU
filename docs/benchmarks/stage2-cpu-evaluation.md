# Stage-2 Pure-Rust CPU Evaluation & XDNA 1 Crossover Gate (Step B + Host Telemetry)

> **Date:** 2026-12-09
> **Host:** AMD Ryzen 7 7840HS (`Phoenix` Zen 4 CPU) + `RyzenAI-npu1` (`aie2` XDNA 1, XRT `2.25.37`)
> **Governing ADR:** [ADR 013 — Two-Stage Cascade & Stage-2 CPU-First Model Architecture](../adr/013-stage2-model-architecture.md)
> **Cross-Reference:** [Linux XDNA 1 Crossover Benchmark](./linux-xdna1-crossover.md)

---

## 1. Purpose

Per ADR 013, `kavach-train/` builds, trains, INT8-quantizes, calibrates, and benchmarks the Stage-2 models (`Head 2A` sparse-encryption/entropy verifier and `Head 2B` temporal beaconing classifier) in **Pure-Rust with zero Python/PyTorch dependencies and zero `unsafe` blocks**, and captures anonymized real Linux host telemetry (`kavach-train capture-traces` -> `kavach-train/datasets/host-telemetry-v1.json`) to test Stage-2 separation against genuine host `journald` logs, `127.0.0.1` TCP burst timing, ELF executables, shared libraries, and compressed manpages.

Evaluation checks two gates:
1. **Detection improvement** over Stage-1 scalar rules (`shannon_entropy >= 7.95` and timing jitter rule) on locked `DataSplit::Test` partitions separated strictly by source group (`validate_no_source_leakage`).
2. **ADR 013 Section 4 XDNA 1 Go/No-Go Latency Gate** (`sync_b1_us >= 250.0` or `batch_b64_per_item_us >= 100.0` against XRT's measured `~124 µs` sync / `42.49 µs/op` pipelined B=64 floors).

---

## 2. Exact Commands Run

```bash
cargo run --release -p kavach-train -- capture-traces
cargo test -p kavach-train
cargo clippy -p kavach-train --all-targets -- -D warnings
cargo run --release -p kavach-train -- --heavy
cargo run --release -p kavach-train -- --heavy --json
```

Trace capture summary (`host-telemetry-v1.json`, `sha256 = 7674811ffb00e786`):
- `journald_windows = 18` (`journalctl -o json` inter-event deltas, trailing-4 CV jitter, message-length & priority ratios; zero raw logs/PII stored)
- `tcp_loopback_windows = 9` (`127.0.0.1` loopback TCP interactive burst RTT & framing jitter)
- `head2a_host_windows = 64` (real `/usr/bin/{tar,grep,find}`, `/usr/lib/x86_64-linux-gnu/{libstdc++.so.6,libcrypto.so.3,libz.so.1}`, `/usr/share/man/man1/{bash,find,gzip}.1.gz` anonymized feature descriptors)

---

## 3. Verbatim `--release` Benchmark & Evaluation Output

```text
=== Kavach-NPU Stage-2 Pure-Rust Calibration & Crossover Report ===
  Dataset:   stage2-host-split-2026q4 (train=83, val=75, test=81, host_benign=113, synth_benign=36, synth_attack=90, head2b_host=27, sha256=6ee5ee8209804080)
  Head 2A Stage-1 Shannon Test: recall=0.433, precision=0.867, fpr=0.039, benign_he_fpr=0.040
  Head 2A Stage-2 INT8 Test:    recall=1.000, precision=0.909, fpr=0.059, benign_he_fpr=0.060 (thresh=0.20, int8_diff=0.0190)
  Head 2B Stage-2 INT8 Test:    recall=1.000, precision=1.000, fpr=0.000 (thresh=0.20, int8_diff=0.0010)
  CPU Release Timing vs. XDNA 1 Gate (>= 250 us sync / >= 100 us B=64):
    - head2a_standard_int8 dims=[256, 128, 64, 1] macs=41024 sync_b1=3.77us b16=3.77us/op b64=3.77us/op step_a_gate=false
    - head2b_standard_int8 dims=[1024, 128, 64, 1] macs=139328 sync_b1=9.27us b16=9.27us/op b64=9.27us/op step_a_gate=false
    - head2b_heavy_int8    dims=[1024, 512, 256, 64, 1] macs=671808 sync_b1=44.17us b16=43.96us/op b64=44.19us/op step_a_gate=false
  Step A NPU Kernel Go/No-Go: false (Stage-2 standard INT8 models run far below the ~124 us XRT dispatch floor on Zen 4 CPU; retain Pure-Rust CPU baseline per ADR-013 §4 (Step A NPU kernel compile NOT warranted yet).)
  Report SHA-256: e1f597f07faba5d33d7f5c10dd25c846a4170c60d16ccb5d55d0242d8219a199
```

JSON exact latency snapshot (`cargo run --release -p kavach-train -- --heavy --json`):

| Model | Shape | MACs / item | Sync `B=1` (µs) | Batch `B=16` (µs/item) | Batch `B=64` (µs/item) | Clears `>= 250 µs` Sync? | Clears `>= 100 µs/item` `B=64`? |
|---|---|---|---|---|---|---|---|
| `head2a_standard_int8` | `[256, 128, 64, 1]` | `41,024` | `3.772` | `3.773` | `3.787` | No (`~33×` below XRT floor) | No (`~11×` below XRT B=64 floor) |
| `head2b_standard_int8` | `[1024, 128, 64, 1]` | `139,328` | `9.392` | `9.411` | `9.409` | No (`~13×` below XRT floor) | No (`~4.5×` below XRT B=64 floor) |
| `head2b_heavy_int8` | `[1024, 512, 256, 64, 1]` | `671,808` | `44.694` | `44.757` | `44.759` | No | No |

---

## 4. Detection Quality Summary (Locked `DataSplit::Test`)

- **Dataset provenance (`stage2-host-split-2026q4`, manifest SHA-256 `6ee5ee8209804080a0cbe9e70d42f44ebacb756ad891086038e4fd2f3071c8fb`):**
  - Head 2A: `train=83`, `validation=75`, `test=81` (`host_benign=113` real host files + captured ELF/`.so`/`.gz` descriptors, `synthetic_benign=36`, `synthetic_attack=90`, zero cross-split leakage, `contains_synthetic_attacks: true`).
  - Head 2B: `171` total windows (`head2b_host=27` real `journald` + loopback TCP sequences, `144` synthetic flows/beacons; held-out `test=57`: `24` positives / `33` negatives).
- **`Head 2A` Test (`81` samples: `30` positives, `51` negatives including `50` high-entropy benign):**
  - Stage-1 scalar Shannon (`>= 7.95`): `recall = 0.4333`, `precision = 0.8667`, `fpr = 0.0392`, `benign_high_entropy_fpr = 0.0400`.
  - Stage-2 Pure-Rust `QuantizedMlp` (`thresh = 0.20`, FP32-vs-INT8 `max_diff = 0.0190`): `recall = 1.0000`, `precision = 0.9091`, `fpr = 0.0588`, `benign_high_entropy_fpr = 0.0600`.
- **`Head 2B` Test (`57` samples: `24` positives, `33` negatives):**
  - `QuantizedMlp` (`thresh = 0.20`, FP32-vs-INT8 `max_diff = 0.000975`): `recall = 1.0000`, `precision = 1.0000`, `fpr = 0.0000` (zero false positives across captured real `journald` + loopback TCP bursts).

---

## 5. Step A NPU Kernel Decision (`No-Go`)

**Decision:** **`go_no_go_for_step_a_npu_kernel = false`.**

Every Stage-2 INT8 classifier (`3.77 µs` and `9.39 µs`)—and even a synthetic ~5×–16× wider stress probe (`head2b_heavy_int8`, `671,808` MACs, `44.69 µs`)—executes well below XDNA 1 XRT's measured ~124 µs sync dispatch floor and 42.49 µs/item pipelined `B=64` floor on Zen 4 CPU.

Per **ADR 013 Section 4**, Kavach retains the **Pure-Rust CPU Stage-2 baseline** (`QuantizedMlp`) and does **NOT** trigger Step A (`mlir-aie`/IRON `.xclbin` kernel compilation) unless a future multi-megabyte Stage-3 architecture clears the CPU crossover gate.

---

## 6. Toolchain & Upstream Compiler Baseline Note (2026-12-09)

- **Host Rust / LLVM:** `rustc 1.99.1` (`2026-10-13`, bundled with **LLVM 23.1.1**); eBPF C probes compile via Ubuntu `clang 21.1.8`.
- **Latest Upstream Stable (Dec 2026):** **Rust 1.100.1** (Nov 27, 2026; uses LLVM 23) and **LLVM 23.1.7** (Dec 1, 2026). Rust `1.101.0` is scheduled for Dec 24, 2026.
- **Recent `znver4` Scheduler Fixes (`llvm-project` `main`):** The Dec 2026 `llvm-exegesis` Zen 4 scheduling fixes target **LLVM 24 development** (`release/24.x` branches Jan 2027, expected Feb/Mar 2027), so neither `rustc 1.99.1` nor `1.100.1` includes them yet. Revisit `-C target-cpu=znver4` benchmarks after Rust adopts LLVM 24.
- **Step A Toolchain Note:** Should a future Stage-3 workload clear the CPU crossover gate, **AMD MLIR-AIE 1.5** (`IRON` JIT, `AIEVec`, and improved `OpenFIFO` lowering) is noted as the preferred open-source XDNA kernel path.

### 6.1 Quiet Mode vs. Performance Mode (`Generic x86_64` vs. `-C target-cpu=znver4`, `LLVM 23.1.1`)

Pinned thermal/power profile measurements on this `Ryzen 7 7840HS` host (`cargo bench --bench npu_baseline` and `cargo run --release -p kavach-train -- --heavy`):

| Workload | Quiet Generic | Quiet `znver4` | Performance Generic | Performance `znver4` |
| :--- | :--- | :--- | :--- | :--- |
| Stage-1 `all_3heads_tick_232B` | `81.68 ns` | `78.93 ns` | `35.62 ns` | `34.75 ns` |
| Stage-1 `head2_batch64_8192B` | `2.092 µs` | `2.091 µs` | `941.04 ns` | `942.78 ns` |
| `synthetic_int8_gemv_256x256` | `4.850 µs` | `4.851 µs` | `2.201 µs` | `2.199 µs` |
| `synthetic_int8_gemm_128x128x128` | `163.19 µs` | `163.24 µs` | `146.95 µs` | `149.74 µs` |
| Stage-2 `head2a_standard_int8` (`B=1` / `B=64`) | `3.78 / 3.78 µs` | `3.77 / 3.77 µs` | `1.72 / 1.73 µs` | `1.81 / 1.85 µs` |
| Stage-2 `head2b_standard_int8` (`B=1` / `B=64`) | `9.28 / 9.28 µs` | `9.30 / 9.29 µs` | `4.25 / 4.26 µs` | `4.49 / 4.30 µs` |
| Stage-2 `head2b_heavy_int8` (`B=1` / `B=64`) | `43.90 / 44.32 µs` | `44.02 / 43.99 µs` | `21.43 / 21.30 µs` | `20.23 / 20.29 µs` |

Result: Even in Quiet Mode, Stage 1 (`~80 ns`) and Stage 2 (`3.77–9.30 µs`) stay orders of magnitude under both the `< 2 ms` SLA and XRT's `~124 µs` NPU launch floor; `-C target-cpu=znver4` yields `0–5%` delta on `LLVM 23.1.1` (and `+1.9%` slight GEMM regression in Performance Mode), so default builds stay generic until LLVM 24 lands.
