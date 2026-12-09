//! Shared Pure-Rust Stage-2 quantized INT8 runtime verifier and feature extraction (ADR 013 / ADR 014).
//!
//! Zero `unsafe` blocks and zero external ML runtime dependencies. Runs directly on CPU (`~3.77 us`
//! Head 2A, `~9.39 us` Head 2B on Zen 4) and is verified via Ed25519 manifests (`Stage2WeightsBundleV1`).

use serde::{Deserialize, Serialize};
use std::sync::Mutex;

/// Canonical schema version for signed Stage-2 weight artifacts.
pub const STAGE2_WEIGHTS_SCHEMA_V1: &str = "kavach-stage2-weights-v1";

/// Input feature count for Head 2A (byte-structure verifier over <= 4 KiB blocks).
pub const HEAD2A_FEATURE_DIM: usize = 256;

/// Sequence length and per-step features for Head 2B (`[64, 16]` -> `1024`).
pub const HEAD2B_SEQ_STEPS: usize = 64;
pub const HEAD2B_STEP_FEATURES: usize = 16;
pub const HEAD2B_FEATURE_DIM: usize = HEAD2B_SEQ_STEPS * HEAD2B_STEP_FEATURES;

/// Minimum payload size and Shannon threshold to escalate a file write into Head 2A (`3.77 us`).
pub const STAGE2_FANOTIFY_MIN_BYTES: usize = 512;
pub const STAGE2_FANOTIFY_MIN_ENTROPY: f64 = 2.5;

/// Default maximum Stage-2 evaluations allowed per 1-second tumbling window per verifier.
pub const STAGE2_DEFAULT_MAX_EVALS_PER_SEC: usize = 128;

/// Scalar sigmoid activation clamped cleanly into `[0.0, 1.0]`.
pub fn sigmoid(x: f32) -> f32 {
    let clamped = x.clamp(-20.0, 20.0);
    1.0 / (1.0 + (-clamped).exp())
}

/// Computes Shannon entropy in `[0.0, 8.0]` bits/byte over an arbitrary slice.
pub fn shannon_entropy_bits(bytes: &[u8]) -> f64 {
    if bytes.is_empty() {
        return 0.0;
    }
    let mut counts = [0u32; 256];
    for &b in bytes {
        counts[b as usize] += 1;
    }
    shannon_entropy_from_counts(&counts, bytes.len())
}

fn shannon_entropy_from_counts(counts: &[u32; 256], len: usize) -> f64 {
    if len == 0 {
        return 0.0;
    }
    let n = len as f64;
    let mut h = 0.0f64;
    for &c in counts {
        if c > 0 {
            let p = (c as f64) / n;
            h -= p * p.log2();
        }
    }
    h
}

/// Extracts a normalized `[0.0, 1.0]` 256-feature descriptor from a byte block (`<= 4096` bytes):
/// - `0..128`: coarse 128-bin byte frequency density.
/// - `128..192`: 64-bin first-difference `|b[i] - b[i-1]|` frequency density.
/// - `192..224`: 32 sub-block normalized Shannon entropies (`H / 8.0`).
/// - `224..256`: global entropy, uniformity deviation, zero/ASCII ratios, magic contrast slots.
pub fn extract_head2a_features(bytes: &[u8]) -> [f32; HEAD2A_FEATURE_DIM] {
    let mut feat = [0.0f32; HEAD2A_FEATURE_DIM];
    if bytes.is_empty() {
        return feat;
    }

    let n = bytes.len() as f32;
    let mut byte_bins = [0u32; 128];
    let mut diff_bins = [0u32; 64];
    let mut exact_counts = [0u32; 256];
    let mut zero_count = 0u32;
    let mut ascii_count = 0u32;

    for (i, &b) in bytes.iter().enumerate() {
        byte_bins[(b >> 1) as usize] += 1;
        exact_counts[b as usize] += 1;
        if b == 0 {
            zero_count += 1;
        }
        if b.is_ascii_graphic() || b == b' ' || b == b'\n' {
            ascii_count += 1;
        }
        if i > 0 {
            let diff = b.abs_diff(bytes[i - 1]);
            diff_bins[(diff >> 2) as usize] += 1;
        }
    }

    for (slot, &bin) in feat[..128].iter_mut().zip(byte_bins.iter()) {
        *slot = ((bin as f32 / n) * 16.0).clamp(0.0, 1.0);
    }

    let diff_denom = (bytes.len().saturating_sub(1)).max(1) as f32;
    for (slot, &bin) in feat[128..192].iter_mut().zip(diff_bins.iter()) {
        *slot = ((bin as f32 / diff_denom) * 12.0).clamp(0.0, 1.0);
    }

    let sub_len = (bytes.len() / 32).max(16);
    let mut min_sub = 1.0f32;
    let mut max_sub = 0.0f32;
    let mut sum_sub = 0.0f32;
    let mut active_subs = 0usize;
    for (idx, chunk) in bytes.chunks(sub_len).take(32).enumerate() {
        let h = (shannon_entropy_bits(chunk) / 8.0) as f32;
        feat[192 + idx] = h;
        min_sub = min_sub.min(h);
        max_sub = max_sub.max(h);
        sum_sub += h;
        active_subs += 1;
    }

    let global_h = (shannon_entropy_from_counts(&exact_counts, bytes.len()) / 8.0) as f32;
    let expected = n / 256.0;
    let mut l1_unif = 0.0f32;
    for &c in &exact_counts {
        l1_unif += ((c as f32) - expected).abs();
    }
    let unif_dev = (l1_unif / (2.0 * n)).clamp(0.0, 1.0);
    let zero_ratio = (zero_count as f32 / n).clamp(0.0, 1.0);
    let ascii_ratio = (ascii_count as f32 / n).clamp(0.0, 1.0);
    let mean_sub = if active_subs > 0 {
        sum_sub / active_subs as f32
    } else {
        global_h
    };
    let spread = (max_sub - min_sub).clamp(0.0, 1.0);
    let has_elf_magic = if bytes.starts_with(b"\x7fELF") {
        1.0
    } else {
        0.0
    };
    let has_gzip_magic = if bytes.starts_with(&[0x1f, 0x8b]) {
        1.0
    } else {
        0.0
    };

    feat[224] = global_h;
    feat[225] = unif_dev;
    feat[226] = zero_ratio;
    feat[227] = ascii_ratio;
    feat[228] = mean_sub;
    feat[229] = spread;
    feat[230] = max_sub;
    feat[231] = min_sub;
    feat[232] = has_elf_magic;
    feat[233] = has_gzip_magic;
    for slot in &mut feat[234..256] {
        *slot = (1.0 - unif_dev).clamp(0.0, 1.0);
    }

    feat
}

/// Flattens a `[64, 16]` temporal step matrix into a normalized `[1024]` input slice.
pub fn flatten_head2b_features(
    steps: &[[f32; HEAD2B_STEP_FEATURES]; HEAD2B_SEQ_STEPS],
) -> [f32; HEAD2B_FEATURE_DIM] {
    let mut out = [0.0f32; HEAD2B_FEATURE_DIM];
    for (t, row) in steps.iter().enumerate() {
        let base = t * HEAD2B_STEP_FEATURES;
        for (j, &val) in row.iter().enumerate() {
            out[base + j] = val.clamp(0.0, 1.0);
        }
    }
    out
}

/// Symmetrically quantizes normalized `[0.0, 1.0]` `f32` features into signed `i8` (`127 = 1.0`).
pub fn quantize_unit_features<const N: usize>(src: &[f32; N]) -> [i8; N] {
    let mut out = [0i8; N];
    for (dst, &val) in out.iter_mut().zip(src.iter()) {
        *dst = (val.clamp(-1.0, 1.0) * 127.0).round() as i8;
    }
    out
}

/// Symmetric INT8 quantized linear layer (`i8` weights, `i8` activations, `i32` accumulators).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct QuantizedLinear {
    pub in_dim: usize,
    pub out_dim: usize,
    pub weights: Vec<i8>,
    pub bias_i32: Vec<i32>,
    pub input_scale: f32,
    pub weight_scale: f32,
    pub output_scale: f32,
}

impl QuantizedLinear {
    pub fn mac_count(&self) -> usize {
        self.in_dim * self.out_dim
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.in_dim == 0 || self.out_dim == 0 {
            return Err("quantized layer dims must be positive".into());
        }
        let expected_w = self
            .in_dim
            .checked_mul(self.out_dim)
            .ok_or_else(|| "quantized layer weight size overflow".to_string())?;
        if self.weights.len() != expected_w {
            return Err(format!(
                "quantized layer weight len {} != expected {}",
                self.weights.len(),
                expected_w
            ));
        }
        if self.bias_i32.len() != self.out_dim {
            return Err(format!(
                "quantized layer bias len {} != out_dim {}",
                self.bias_i32.len(),
                self.out_dim
            ));
        }
        if !(self.input_scale.is_finite() && self.input_scale > 0.0)
            || !(self.weight_scale.is_finite() && self.weight_scale > 0.0)
            || !(self.output_scale.is_finite() && self.output_scale > 0.0)
        {
            return Err("quantized layer scales must be finite and positive".into());
        }
        Ok(())
    }

    /// Evaluates one input vector into `out` (`out.len() >= self.out_dim`) with zero heap allocation.
    pub fn forward_i8_into(&self, input: &[i8], out: &mut [i8], apply_relu: bool) {
        let dequant = (self.input_scale * self.weight_scale) / self.output_scale.max(1e-8);
        for (dst, (row, &b)) in out[..self.out_dim].iter_mut().zip(
            self.weights
                .chunks_exact(self.in_dim)
                .zip(self.bias_i32.iter()),
        ) {
            let mut acc: i32 = b;
            for (&w, &x) in row.iter().zip(input.iter()) {
                acc += (w as i32) * (x as i32);
            }
            let mut scaled = (acc as f32) * dequant;
            if apply_relu {
                scaled = scaled.max(0.0);
            }
            *dst = scaled.round().clamp(-127.0, 127.0) as i8;
        }
    }

    /// Evaluates one input vector using `i32` multiply-accumulate and optional ReLU requantization.
    pub fn forward_i8(&self, input: &[i8], apply_relu: bool) -> Vec<i8> {
        let mut out = vec![0i8; self.out_dim];
        self.forward_i8_into(input, &mut out, apply_relu);
        out
    }

    /// Evaluates one scalar logit directly in `f32` from the final `i32` accumulator.
    pub fn forward_final_logit(&self, input: &[i8]) -> f32 {
        let mut acc: i32 = self.bias_i32.first().copied().unwrap_or(0);
        for (&w, &x) in self.weights.iter().zip(input.iter()) {
            acc += (w as i32) * (x as i32);
        }
        (acc as f32) * (self.input_scale * self.weight_scale)
    }
}

/// Static symmetric INT8 quantized Stage-2 classifier executable on CPU with zero `unsafe`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct QuantizedMlp {
    pub dims: Vec<usize>,
    pub layers: Vec<QuantizedLinear>,
}

impl QuantizedMlp {
    pub fn total_macs(&self) -> usize {
        self.layers.iter().map(QuantizedLinear::mac_count).sum()
    }

    pub fn input_dim(&self) -> usize {
        self.dims.first().copied().unwrap_or(0)
    }

    pub fn input_scale(&self) -> f32 {
        self.layers
            .first()
            .map(|l| l.input_scale)
            .unwrap_or(1.0 / 127.0)
    }

    pub fn validate(&self, expected_in_dim: usize) -> Result<(), String> {
        if self.dims.len() < 2 {
            return Err("QuantizedMlp must have at least 2 dims".into());
        }
        if self.dims[0] != expected_in_dim {
            return Err(format!(
                "QuantizedMlp input dim {} != expected {}",
                self.dims[0], expected_in_dim
            ));
        }
        if self.dims.last().copied() != Some(1) {
            return Err("QuantizedMlp output dim must be 1".into());
        }
        if self.layers.len() != self.dims.len() - 1 {
            return Err("QuantizedMlp layers count does not match dims".into());
        }
        for (idx, layer) in self.layers.iter().enumerate() {
            layer.validate()?;
            if layer.in_dim != self.dims[idx] || layer.out_dim != self.dims[idx + 1] {
                return Err(format!("layer {idx} shape mismatch with mlp.dims"));
            }
        }
        Ok(())
    }

    pub fn quantize_input(&self, input: &[f32]) -> Vec<i8> {
        let mut out = vec![0i8; input.len()];
        self.quantize_input_into(input, &mut out);
        out
    }

    /// Quantizes `input` into caller-provided `out` slice without heap allocation.
    pub fn quantize_input_into(&self, input: &[f32], out: &mut [i8]) {
        let scale = self.input_scale().max(1e-8);
        for (dst, &x) in out.iter_mut().zip(input.iter()) {
            *dst = (x / scale).round().clamp(-127.0, 127.0) as i8;
        }
    }

    /// Evaluates quantized `input_q` using stack scratch buffers (zero heap allocation for hidden dims <= 1024).
    pub fn predict_i8(&self, input_q: &[i8]) -> f32 {
        let last = match self.layers.len().checked_sub(1) {
            Some(l) => l,
            None => return 0.5,
        };
        if last == 0 {
            return sigmoid(self.layers[0].forward_final_logit(input_q));
        }
        let max_hidden = self.layers[..last]
            .iter()
            .map(|l| l.out_dim)
            .max()
            .unwrap_or(0);
        if max_hidden <= 1024 {
            let mut buf_a = [0i8; 1024];
            let mut buf_b = [0i8; 1024];
            self.predict_i8_with_pingpong(input_q, &mut buf_a, &mut buf_b)
        } else {
            let mut buf_a = vec![0i8; max_hidden];
            let mut buf_b = vec![0i8; max_hidden];
            self.predict_i8_with_pingpong(input_q, &mut buf_a, &mut buf_b)
        }
    }

    fn predict_i8_with_pingpong(&self, input_q: &[i8], buf_a: &mut [i8], buf_b: &mut [i8]) -> f32 {
        let last = self.layers.len() - 1;
        let first = &self.layers[0];
        first.forward_i8_into(input_q, buf_a, true);
        let mut cur_in_a = true;
        let mut cur_len = first.out_dim;

        for layer in &self.layers[1..last] {
            if cur_in_a {
                layer.forward_i8_into(&buf_a[..cur_len], buf_b, true);
            } else {
                layer.forward_i8_into(&buf_b[..cur_len], buf_a, true);
            }
            cur_in_a = !cur_in_a;
            cur_len = layer.out_dim;
        }

        let active = if cur_in_a {
            &buf_a[..cur_len]
        } else {
            &buf_b[..cur_len]
        };
        sigmoid(self.layers[last].forward_final_logit(active))
    }

    /// Evaluates normalized `f32` features with stack input quantization (zero allocation when `input.len() <= 1024`).
    pub fn predict_prob(&self, input: &[f32]) -> f32 {
        if input.len() <= 1024 {
            let mut q_buf = [0i8; 1024];
            self.quantize_input_into(input, &mut q_buf[..input.len()]);
            self.predict_i8(&q_buf[..input.len()])
        } else {
            let q = self.quantize_input(input);
            self.predict_i8(&q)
        }
    }
}

/// Calibrated Stage-2 classifier head bundled with its validation-derived decision threshold.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CalibratedStage2Head {
    pub model: QuantizedMlp,
    pub threshold: f32,
}

impl CalibratedStage2Head {
    pub fn validate(&self, expected_in_dim: usize) -> Result<(), String> {
        self.model.validate(expected_in_dim)?;
        if !(self.threshold.is_finite() && self.threshold > 0.0 && self.threshold < 1.0) {
            return Err(format!(
                "invalid Stage-2 threshold {} (expected strictly inside (0.0, 1.0))",
                self.threshold
            ));
        }
        Ok(())
    }

    pub fn predict_and_classify(&self, features: &[f32]) -> (f32, bool) {
        let score = self.model.predict_prob(features);
        (score, score >= self.threshold)
    }
}

/// Signed/hash-verified Stage-2 INT8 bundle storing both Head 2A and Head 2B calibrated classifiers.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Stage2WeightsBundleV1 {
    pub schema_version: String,
    pub head2a: CalibratedStage2Head,
    pub head2b: CalibratedStage2Head,
    pub dataset_manifest_sha256: String,
    pub evaluation_report_sha256: String,
}

impl Stage2WeightsBundleV1 {
    pub fn validate(&self) -> Result<(), String> {
        if self.schema_version != STAGE2_WEIGHTS_SCHEMA_V1 {
            return Err(format!(
                "unsupported Stage-2 weights schema '{}' (expected '{}')",
                self.schema_version, STAGE2_WEIGHTS_SCHEMA_V1
            ));
        }
        self.head2a.validate(HEAD2A_FEATURE_DIM)?;
        self.head2b.validate(HEAD2B_FEATURE_DIM)?;
        if self.evaluation_report_sha256.len() != 64 {
            return Err("evaluation_report_sha256 must be 64 hex chars".into());
        }
        Ok(())
    }

    /// Evaluates Head 2A on raw file payload bytes (`<= 4 KiB` window).
    pub fn score_file_payload(&self, bytes: &[u8]) -> (f32, bool) {
        let feat = extract_head2a_features(bytes);
        self.head2a.predict_and_classify(&feat)
    }

    /// Evaluates Head 2B on a normalized `[64, 16]` temporal sequence window.
    pub fn score_temporal_window(
        &self,
        steps: &[[f32; HEAD2B_STEP_FEATURES]; HEAD2B_SEQ_STEPS],
    ) -> (f32, bool) {
        let feat = flatten_head2b_features(steps);
        self.head2b.predict_and_classify(&feat)
    }
}

#[derive(Debug)]
struct Stage2BudgetState {
    window_start_ms: u64,
    head2a_count: usize,
    head2b_count: usize,
}

/// Result of bounded Stage-2 Head 2A escalation on a file write payload.
#[derive(Debug, Clone, PartialEq)]
pub struct Stage2FileEvaluation {
    pub escalated: bool,
    pub budget_exhausted: bool,
    pub score: Option<f32>,
    pub threshold: f32,
    pub detected_malicious: bool,
}

/// Result of bounded Stage-2 Head 2B escalation on a 64-step temporal flow window.
#[derive(Debug, Clone, PartialEq)]
pub struct Stage2FlowEvaluation {
    pub budget_exhausted: bool,
    pub score: Option<f32>,
    pub threshold: f32,
    pub detected_malicious: bool,
}

/// Runtime Stage-1 -> Stage-2 cascade verifier enforcing bounded per-window CPU budgets.
#[derive(Debug)]
pub struct Stage2RuntimeVerifier {
    bundle: Stage2WeightsBundleV1,
    max_evals_per_sec: usize,
    budget: Mutex<Stage2BudgetState>,
}

impl Stage2RuntimeVerifier {
    pub fn new(bundle: Stage2WeightsBundleV1) -> Result<Self, String> {
        bundle.validate()?;
        Ok(Self {
            bundle,
            max_evals_per_sec: STAGE2_DEFAULT_MAX_EVALS_PER_SEC,
            budget: Mutex::new(Stage2BudgetState {
                window_start_ms: 0,
                head2a_count: 0,
                head2b_count: 0,
            }),
        })
    }

    pub fn with_max_evals_per_sec(mut self, max_evals_per_sec: usize) -> Self {
        self.max_evals_per_sec = max_evals_per_sec;
        self
    }

    pub fn bundle(&self) -> &Stage2WeightsBundleV1 {
        &self.bundle
    }

    fn try_consume_budget(&self, is_head2b: bool, now_ms: u64) -> bool {
        let Ok(mut state) = self.budget.lock() else {
            return false;
        };
        if state.window_start_ms == 0 || now_ms.saturating_sub(state.window_start_ms) >= 1_000 {
            state.window_start_ms = now_ms;
            state.head2a_count = 0;
            state.head2b_count = 0;
        }
        let slot = if is_head2b {
            &mut state.head2b_count
        } else {
            &mut state.head2a_count
        };
        if *slot >= self.max_evals_per_sec {
            return false;
        }
        *slot += 1;
        true
    }

    /// Evaluates `bytes` with Head 2A only when payload length and Shannon entropy clear escalation bounds.
    pub fn evaluate_file_write(&self, bytes: &[u8], now_ms: u64) -> Stage2FileEvaluation {
        let threshold = self.bundle.head2a.threshold;
        if bytes.len() < STAGE2_FANOTIFY_MIN_BYTES {
            return Stage2FileEvaluation {
                escalated: false,
                budget_exhausted: false,
                score: None,
                threshold,
                detected_malicious: false,
            };
        }
        let shannon = shannon_entropy_bits(bytes);
        if shannon < STAGE2_FANOTIFY_MIN_ENTROPY {
            return Stage2FileEvaluation {
                escalated: false,
                budget_exhausted: false,
                score: None,
                threshold,
                detected_malicious: false,
            };
        }
        if !self.try_consume_budget(false, now_ms) {
            return Stage2FileEvaluation {
                escalated: true,
                budget_exhausted: true,
                score: None,
                threshold,
                detected_malicious: false,
            };
        }
        let (score, malicious) = self.bundle.score_file_payload(bytes);
        Stage2FileEvaluation {
            escalated: true,
            budget_exhausted: false,
            score: Some(score),
            threshold,
            detected_malicious: malicious,
        }
    }

    /// Evaluates a 64-step temporal flow window with Head 2B inside a bounded per-second budget.
    pub fn evaluate_flow_window(
        &self,
        steps: &[[f32; HEAD2B_STEP_FEATURES]; HEAD2B_SEQ_STEPS],
        now_ms: u64,
    ) -> Stage2FlowEvaluation {
        let threshold = self.bundle.head2b.threshold;
        if !self.try_consume_budget(true, now_ms) {
            return Stage2FlowEvaluation {
                budget_exhausted: true,
                score: None,
                threshold,
                detected_malicious: false,
            };
        }
        let (score, malicious) = self.bundle.score_temporal_window(steps);
        Stage2FlowEvaluation {
            budget_exhausted: false,
            score: Some(score),
            threshold,
            detected_malicious: malicious,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn minimal_linear(in_dim: usize, out_dim: usize, weight_val: i8) -> QuantizedLinear {
        QuantizedLinear {
            in_dim,
            out_dim,
            weights: vec![weight_val; in_dim * out_dim],
            bias_i32: vec![0; out_dim],
            input_scale: 1.0 / 127.0,
            weight_scale: 0.01,
            output_scale: 1.0 / 127.0,
        }
    }

    fn minimal_bundle() -> Stage2WeightsBundleV1 {
        Stage2WeightsBundleV1 {
            schema_version: STAGE2_WEIGHTS_SCHEMA_V1.to_string(),
            head2a: CalibratedStage2Head {
                model: QuantizedMlp {
                    dims: vec![HEAD2A_FEATURE_DIM, 4, 1],
                    layers: vec![
                        minimal_linear(HEAD2A_FEATURE_DIM, 4, 2),
                        minimal_linear(4, 1, 2),
                    ],
                },
                threshold: 0.5,
            },
            head2b: CalibratedStage2Head {
                model: QuantizedMlp {
                    dims: vec![HEAD2B_FEATURE_DIM, 4, 1],
                    layers: vec![
                        minimal_linear(HEAD2B_FEATURE_DIM, 4, 2),
                        minimal_linear(4, 1, 2),
                    ],
                },
                threshold: 0.5,
            },
            dataset_manifest_sha256: "a".repeat(64),
            evaluation_report_sha256: "b".repeat(64),
        }
    }

    #[test]
    fn test_stage2_bundle_validation_and_budget_enforcement() {
        let mut bad = minimal_bundle();
        bad.schema_version = "wrong".into();
        assert!(bad.validate().is_err());

        let verifier = Stage2RuntimeVerifier::new(minimal_bundle())
            .expect("valid bundle")
            .with_max_evals_per_sec(1);

        // Low-entropy text bypasses Stage-2 escalation completely.
        let benign_text = vec![b'A'; 1024];
        let low = verifier.evaluate_file_write(&benign_text, 1_000);
        assert!(!low.escalated);
        assert!(!low.budget_exhausted);

        // High-entropy payload triggers Stage-2 once, then exhausts the 1/s budget until next window.
        let mut sparse = vec![0u8; 2048];
        for (i, slot) in sparse[..1024].iter_mut().enumerate() {
            *slot = (i.wrapping_mul(179) ^ (i >> 2)) as u8;
        }
        let first = verifier.evaluate_file_write(&sparse, 1_000);
        assert!(first.escalated);
        assert!(!first.budget_exhausted);
        assert!(first.score.is_some());

        let second = verifier.evaluate_file_write(&sparse, 1_100);
        assert!(second.escalated);
        assert!(second.budget_exhausted);
        assert!(second.score.is_none());

        // New 1s window resets budget cleanly.
        let third = verifier.evaluate_file_write(&sparse, 2_100);
        assert!(third.escalated);
        assert!(!third.budget_exhausted);
        assert!(third.score.is_some());
    }

    #[test]
    fn test_zero_alloc_pingpong_matches_forward_i8() {
        let l1 = minimal_linear(16, 8, 3);
        let l2 = minimal_linear(8, 4, -2);
        let l3 = minimal_linear(4, 1, 5);
        let mlp = QuantizedMlp {
            dims: vec![16, 8, 4, 1],
            layers: vec![l1.clone(), l2.clone(), l3.clone()],
        };
        let input_f32: Vec<f32> = (0..16).map(|i| (i as f32) / 16.0).collect();
        let q = mlp.quantize_input(&input_f32);
        let h1 = l1.forward_i8(&q, true);
        let h2 = l2.forward_i8(&h1, true);
        let expected = sigmoid(l3.forward_final_logit(&h2));
        assert_eq!(mlp.predict_i8(&q), expected);
        assert_eq!(mlp.predict_prob(&input_f32), expected);
    }
}
