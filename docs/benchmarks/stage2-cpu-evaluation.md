# Stage-2 Pure-Rust CPU Evaluation & XDNA 1 Crossover Gate (Step B)

> **Date:** 2026-12-09
> **Host:** AMD Ryzen 7 7840HS (`Phoenix` Zen 4 CPU) + `RyzenAI-npu1` (`aie2` XDNA 1, XRT `2.25.37`)
> **Governing ADR:** [ADR 013 — Two-Stage Cascade & Stage-2 CPU-First Model Architecture](../adr/013-stage2-model-architecture.md)
> **Cross-Reference:** [Linux XDNA 1 Crossover Benchmark](./linux-xdna1-crossover.md)

---

## 1. Purpose

Per ADR 013 (committed standalone in `14bf0ba` before Step B code was written), Step B builds, trains, INT8-quantizes, calibrates, and benchmarks the Stage-2 models (`Head 2A` sparse-encryption/entropy verifier and `Head 2B` temporal beaconing classifier) in **Pure-Rust with zero Python/PyTorch dependencies and zero `unsafe` blocks** (`kavach-train/`), then evaluates both:

1. **Detection improvement** over Stage-1 scalar rules (`shannon_entropy >= 7.95` and timing jitter rule) on locked `DataSplit::Test` partitions separated strictly by source group (`validate_no_source_leakage`).
2. **ADR 013 Section 4 XDNA 1 Go/No-Go Latency Gate** (`sync_b1_us >= 250.0` or `batch_b64_per_item_us >= 100.0` against XRT's measured `~124 µs` sync / `42.49 µs/op` pipelined B=64 floors).

---

## 2. Exact Commands Run

```bash
cargo test -p kavach-train
cargo clippy -p kavach-train --all-targets -- -D warnings
cargo run --release -p kavach-train -- --heavy
cargo run --release -p kavach-train -- --heavy --json
```

---

## 3. Verbatim `--release` Benchmark & Evaluation Output

```text
=== Kavach-NPU Stage-2 Pure-Rust Calibration & Crossover Report ===
  Dataset:   stage2-host-split-2026q4 (train=59, val=53, test=63, sha256=cd2663530a2412ff)
  Head 2A Stage-1 Shannon Test: recall=0.433, precision=0.867, fpr=0.061, benign_he_fpr=0.062
  Head 2A Stage-2 INT8 Test:    recall=1.000, precision=0.938, fpr=0.061, benign_he_fpr=0.062 (thresh=0.56, int8_diff=0.0016)
  Head 2B Stage-2 INT8 Test:    recall=1.000, precision=1.000, fpr=0.000 (thresh=0.20, int8_diff=0.0005)
  CPU Release Timing vs. XDNA 1 Gate (>= 250 us sync / >= 100 us B=64):
    - head2a_standard_int8 dims=[256, 128, 64, 1] macs=41024 sync_b1=3.79us b16=3.79us/op b64=3.79us/op step_a_gate=false
    - head2b_standard_int8 dims=[1024, 128, 64, 1] macs=139328 sync_b1=9.43us b16=9.45us/op b64=9.45us/op step_a_gate=false
    - head2b_heavy_int8    dims=[1024, 512, 256, 64, 1] macs=671808 sync_b1=44.93us b16=44.75us/op b64=44.57us/op step_a_gate=false
  Step A NPU Kernel Go/No-Go: false (Stage-2 standard INT8 models run far below the ~124 us XRT dispatch floor on Zen 4 CPU; retain Pure-Rust CPU baseline per ADR-013 §4 (Step A NPU kernel compile NOT warranted yet).)
  Report SHA-256: cacd21f6efd3f42258dd3bc099868d071bd683f7cd7aac70d455cee6e6ccb1c8
```

JSON exact latency & FP32/INT8 parity snapshot (`cargo run --release -p kavach-train -- --heavy --json`):

| Model | Shape | MACs / item | Sync `B=1` (µs) | Batch `B=16` (µs/item) | Batch `B=64` (µs/item) | Clears `>= 250 µs` Sync? | Clears `>= 100 µs/item` `B=64`? |
|---|---|---|---|---|---|---|---|
| `head2a_standard_int8` | `[256, 128, 64, 1]` | `41,024` | `3.777` | `3.775` | `3.844` | No (`~33×` below XRT floor) | No (`~11×` below XRT B=64 floor) |
| `head2b_standard_int8` | `[1024, 128, 64, 1]` | `139,328` | `9.399` | `9.382` | `9.333` | No (`~13×` below XRT floor) | No (`~4.5×` below XRT B=64 floor) |
| `head2b_heavy_int8` | `[1024, 512, 256, 64, 1]` | `671,808` | `44.371` | `45.193` | `44.820` | No | No |

---

## 4. Detection Quality Summary (Locked `DataSplit::Test`)

- **Dataset provenance (`stage2-host-split-2026q4`, manifest SHA-256 `cd2663530a2412ff331e3ae1525bd1b57a796169c096c367c0040eac223f234a`):**
  - Read-only host benign probes (`/usr/bin/bash`, `/usr/bin/git`, `/usr/lib/x86_64-linux-gnu/libc.so.6`, `/usr/lib/x86_64-linux-gnu/libzstd.so.1`, gzipped man pages, local `Cargo.toml`) split strictly by source group (`train=59`, `validation=53`, `test=63`, zero cross-split leakage).
  - Controlled synthetic sparse-encryption stripes + uniform ciphertext + high-entropy compressed archives (explicitly flagged `contains_synthetic_attacks: true`).
- **`Head 2A` Test (`63` samples: `30` positives, `33` negatives including `32` high-entropy benign):**
  - Stage-1 scalar Shannon (`>= 7.95`): `recall = 0.4333`, `precision = 0.8667`, `fpr = 0.0606`, `benign_high_entropy_fpr = 0.0625`.
  - Stage-2 Pure-Rust `QuantizedMlp` (`thresh = 0.56`, FP32-vs-INT8 `max_diff = 0.00155`): `recall = 1.0000`, `precision = 0.9375`, `fpr = 0.0606`, `benign_high_entropy_fpr = 0.0625`.
- **`Head 2B` Test (`48` samples: `24` positives, `24` negatives):**
  - `QuantizedMlp` (`thresh = 0.20`, FP32-vs-INT8 `max_diff = 0.000485`): `recall = 1.0000`, `precision = 1.0000`, `fpr = 0.0000`.

---

## 5. Step A NPU Kernel Decision (`No-Go`)

**Decision:** **`go_no_go_for_step_a_npu_kernel = false`.**

Every Stage-2 INT8 classifier (`3.78 µs` and `9.40 µs`)—and even a synthetic ~5×–16× wider stress probe (`head2b_heavy_int8`, `671,808` MACs, `44.37 µs`)—executes well below XDNA 1 XRT's measured ~124 µs sync dispatch floor and 42.49 µs/item pipelined `B=64` floor on Zen 4 CPU.

Per **ADR 013 Section 4**, Kavach retains the **Pure-Rust CPU Stage-2 baseline** (`QuantizedMlp`) and does **NOT** trigger Step A (`mlir-aie`/IRON `.xclbin` kernel compilation) until a future multi-megabyte Stage-3 architecture (exceeding `~2M+` MACs or clearing `>= 250 µs` sync / `>= 100 µs/item` B=64 on CPU) warrants offloading to XDNA 1.
