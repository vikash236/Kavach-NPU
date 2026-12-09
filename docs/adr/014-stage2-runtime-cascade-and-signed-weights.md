# ADR 014: Stage-2 Runtime Escalation Cascade & Signed INT8 Weight Bundle Contract

**Status:** Accepted (Authorizes Runtime Wiring & Weight Export)  
**Date:** 2026-12-09  
**Authors:** Kavach-NPU Engineering  
**Components Affected:** `crates/kavach-core/`, `crates/kavach-sensors/`, `kavach-train/`, `tools/kavach-pack/`  
**Extends:** ADR 004 (Model Integrity & Degraded Observer), ADR 011 (eBPF Telemetry), ADR 012 (Containment Boundary), ADR 013 (Stage-2 Pure-Rust Baseline)

---

## 1. Context & Prerequisite Findings

ADR 013 Step B (`af191f2`) and captured Linux host telemetry (`715b347`, documented in [`docs/benchmarks/stage2-cpu-evaluation.md`](../benchmarks/stage2-cpu-evaluation.md)) established two facts on AMD Ryzen 7 7840HS:

1. **Detection Lift:** Stage-2 INT8 MLPs lift held-out sparse-encryption test recall (`Head 2A`, `n=81` including 50 real/synthetic high-entropy benign samples) from Stage-1 scalar Shannon's **`0.433`** to **`1.000`** (`precision = 0.909`, `benign_high_entropy_fpr = 0.060`), while `Head 2B` achieves **`1.000`** recall / **`0.000`** FPR across captured `journald` and `127.0.0.1` TCP burst traces.
2. **CPU-First Verdict (`go_no_go_for_step_a_npu_kernel = false`):** Release-mode `Head 2A` (`41,024` MACs) executes in **`3.77 µs`** and `Head 2B` (`139,328` MACs) in **`9.27–9.39 µs`** on Zen 4 CPU—13×–33× faster than XDNA 1's ~124 µs XRT dispatch floor.

Until now, `QuantizedMlp` weights existed only transiently inside `kavach-train`'s offline evaluation binary. Nothing exported signed weight bundles, verified them via Ed25519 + rollback protection, or escalated uncertain events from Stage-1 `fanotify`/`eBPF` sensors into Stage 2.

---

## 2. Decision

### 2.1 Single Shared Inference Kernel in `kavach-core::stage2` (Zero Duplication, Zero `unsafe`)
- Move `QuantizedLayer`, `QuantizedMlp`, `extract_head2a_features`, `flatten_head2b_features`, `quantize_unit_features`, and `Stage2WeightsBundleV1` into **`crates/kavach-core/src/stage2.rs`** (`edition = "2024"`, zero `unsafe`, zero new external dependencies).
- `kavach-train` reuses `kavach_core::stage2` directly instead of duplicating inference math or feature extraction across crates.

### 2.2 Backward-Compatible Signed Weight Bundle Contract (`Stage2WeightsRef` + Ed25519)
- Extend `ModelManifest` (`crates/kavach-core/src/manifest.rs`) with an optional field:
  ```rust
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub stage2_weights: Option<Stage2WeightsRef>
  ```
  where `Stage2WeightsRef` specifies `{ file, sha256, schema_version }`. Existing ONNX-only manifests validate unchanged.
- When `stage2_weights` is present:
  1. `verify_bundle_dir` rejects non-relative or traversal paths (`..`, `/`, `\`), verifies SHA-256 of the weights file against `stage2_weights.sha256`, verifies `schema_version == "kavach-stage2-weights-v1"`, and checks that `Stage2WeightsBundleV1` dimension contracts (`head2a` input dim `256`, `head2b` input dim `1024`, calibrated thresholds strictly in `(0.0, 1.0)`) and `evaluation_report_sha256` match the signed manifest.
  2. Any failure triggers `DegradedReason` (`DegradedObserver`): Stage-2 neural scoring is disabled cleanly while Stage-1 deterministic rules remain active.
- `kavach-train export-weights --out <path>` produces calibrated `Stage2WeightsBundleV1`, and `kavach-pack` signs/verifies Stage-2-enabled bundles using the existing Ed25519 signing workflow (`kavach_core::keys`).

### 2.3 Bounded Stage-1 -> Stage-2 Sensor Escalation Cascade
1. **`FanotifyTripwireEvaluator` (`crates/kavach-sensors/src/linux_fanotify.rs`):**
   - Runs Stage-1 `EntropyEngine::ingest_operation(...)` first.
   - Escalates qualifying non-suppressed file writes (`payload.len() >= 512` and Shannon entropy `>= 2.5`, covering even 25%-sparse ransomware stripes below Stage 1's `7.95` cutoff as well as high-entropy verification) to `Head 2A` (`~3.77 µs`) when an optional verified `Stage2Verifier` is attached.
   - Enforces a deterministic per-window Stage-2 budget (`STAGE2_MAX_EVALS_PER_WINDOW`, e.g., 128 evaluations per 1s tick) so burst floods degrade safely (`stage2_budget_exhausted: true`) rather than blocking `fanotify` ring consumption.
2. **`EbpfTelemetryProcessor` (`crates/kavach-sensors/src/linux_ebpf.rs`):**
   - Tracks bounded active `(pid, dport, dst_ip)` flow windows (capped at `256` tracked flows, FIFO/LRU evicting oldest inactive entries, `64` steps × `16` features matching `HEAD2B_SEQ_STEPS`).
   - Invokes Stage-2 `Head 2B` (`~9.39 µs`) inside a bounded budget when a flow reaches 64 steps (re-evaluating every 16 new packets).
3. **Observer-Mode Containment Invariant (ADR 010 / ADR 012):**
   - Without `--features active-containment`, Stage-2 verdicts strictly emit observer telemetry/alerts (`EnforcementAction::Alert`) and never issue `SIGSTOP`/`SIGKILL` or `nftables` quarantine requests.

---

## 3. Alternatives Considered

| Alternative | Why Rejected |
| :--- | :--- |
| **Keep separate `QuantizedMlp` copies in `kavach-train` and `kavach-core`** | Duplicates quantization arithmetic and risks train/serve skew; moving canonical code to `kavach-core::stage2` guarantees bit-exact parity. |
| **Load unverified raw JSON weights without Ed25519 signature** | Violates ADR 004 supply-chain integrity; an attacker with write access to `/var/lib/kavach` could blind Stage-2 thresholds or weights. |
| **Run Stage 2 unconditionally on every byte write / packet** | Breaks ADR 013 latency/budget separation and creates CPU exhaustion vectors under write storms; bounded sparse-zone escalation + per-window budget preserves Stage-1 < 100 ns filtering. |

---

## 4. Verification Plan

1. Commit ADR 014 standalone before implementing code changes.
2. Unit tests verifying bit-exact `kavach-train` <-> `kavach-core::stage2` parity, tampered `stage2_weights` hash/signature rejection -> `DegradedObserver`, sparse-stripe `FanotifyTripwireEvaluator` detection (`~5.0` Shannon entropy missed by Stage 1, caught by Stage 2), `EbpfTelemetryProcessor` `Head 2B` flow escalation, and Observer-mode non-containment invariant.
3. Full workspace `cargo fmt --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace` (default + `--features active-containment`), and `x86_64-pc-windows-gnu` builds.
