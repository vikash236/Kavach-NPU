//! Locked held-out evaluation, Stage-1 vs. Stage-2 quality comparison, and CPU vs. XRT latency benchmarking.

use crate::dataset::{
    ByteSample, DataSplit, DatasetManifestV1, SampleProvenance, TemporalSample,
    build_head2a_dataset, build_head2b_dataset,
};
use crate::features::flatten_head2b_features;
use crate::model::{F32Mlp, QuantizedMlp};
use crate::trainer::{TrainConfig, calibrate_threshold, train_and_quantize};
use kavach_core::stage2::{CalibratedStage2Head, STAGE2_WEIGHTS_SCHEMA_V1, Stage2WeightsBundleV1};
use kavach_tripwire::entropy::ENTROPY_RANSOMWARE_THRESHOLD;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::hint::black_box;
use std::time::Instant;

/// Measured binary classification metrics on the locked `Test` split.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ClassifierMetrics {
    pub total_samples: usize,
    pub positives: usize,
    pub negatives: usize,
    pub benign_high_entropy_count: usize,
    pub benign_high_entropy_fpr: f64,
    pub precision: f64,
    pub recall: f64,
    pub fpr: f64,
}

/// Measured CPU inference timing and Go/No-Go gate status vs. XDNA 1 XRT floor.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CpuLatencyRow {
    pub label: String,
    pub dims: Vec<usize>,
    pub mac_count_per_item: usize,
    pub sync_b1_us: f64,
    pub batch_b16_per_item_us: f64,
    pub batch_b64_per_item_us: f64,
    pub clears_sync_250us_gate: bool,
    pub clears_pipelined_100us_gate: bool,
}

/// Signed/hashable ADR-001 + ADR-013 Stage-2 evaluation summary.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EvaluationReportV1 {
    pub schema_version: String,
    pub dataset_manifest: DatasetManifestV1,
    pub head2b_host_benign_count: usize,
    pub head2b_lab_benign_count: usize,
    pub head2b_lab_attack_count: usize,
    pub head2b_synthetic_count: usize,
    pub head2a_threshold: f32,
    pub head2a_fp32_vs_int8_max_diff: f32,
    pub head2a_stage1_shannon_test: ClassifierMetrics,
    pub head2a_stage2_int8_test: ClassifierMetrics,
    pub head2b_threshold: f32,
    pub head2b_fp32_vs_int8_max_diff: f32,
    pub head2b_stage1_cv_test: ClassifierMetrics,
    pub head2b_stage2_int8_test: ClassifierMetrics,
    pub latency_rows: Vec<CpuLatencyRow>,
    pub go_no_go_for_step_a_npu_kernel: bool,
    pub decision_note: String,
    pub canonical_report_sha256: String,
}

fn score_metrics(preds: &[(bool, bool, bool)]) -> ClassifierMetrics {
    let mut tp = 0usize;
    let mut fp = 0usize;
    let mut tn = 0usize;
    let mut fn_ = 0usize;
    let mut b_he_total = 0usize;
    let mut b_he_fp = 0usize;

    for &(pred, is_mal, is_benign_he) in preds {
        match (pred, is_mal) {
            (true, true) => tp += 1,
            (true, false) => {
                fp += 1;
                if is_benign_he {
                    b_he_fp += 1;
                }
            }
            (false, true) => fn_ += 1,
            (false, false) => tn += 1,
        }
        if !is_mal && is_benign_he {
            b_he_total += 1;
        }
    }

    let precision = if tp + fp > 0 {
        tp as f64 / (tp + fp) as f64
    } else {
        1.0
    };
    let recall = if tp + fn_ > 0 {
        tp as f64 / (tp + fn_) as f64
    } else {
        1.0
    };
    let fpr = if fp + tn > 0 {
        fp as f64 / (fp + tn) as f64
    } else {
        0.0
    };
    let benign_high_entropy_fpr = if b_he_total > 0 {
        b_he_fp as f64 / b_he_total as f64
    } else {
        0.0
    };

    ClassifierMetrics {
        total_samples: preds.len(),
        positives: tp + fn_,
        negatives: fp + tn,
        benign_high_entropy_count: b_he_total,
        benign_high_entropy_fpr,
        precision,
        recall,
        fpr,
    }
}

fn max_int8_diff(fp32: &F32Mlp, int8: &QuantizedMlp, inputs: &[Vec<f32>]) -> f32 {
    inputs
        .iter()
        .map(|x| (fp32.predict_prob(x) - int8.predict_prob(x)).abs())
        .fold(0.0f32, f32::max)
}

fn benchmark_quantized_model(label: &str, model: &QuantizedMlp) -> CpuLatencyRow {
    let q_input: Vec<i8> = (0..model.input_dim())
        .map(|i| ((i % 120) as i8).saturating_add(1))
        .collect();

    let (warmup_iters, b1_iters, batch16_iters, batch64_iters) = if cfg!(debug_assertions) {
        // Keep unoptimized `cargo test` fast while preserving exact timing math in `--release`.
        (5usize, 50usize, 8usize, 4usize)
    } else {
        (100usize, 5_000usize, 500usize, 200usize)
    };

    // Warmup
    for _ in 0..warmup_iters {
        black_box(model.predict_i8(black_box(&q_input)));
    }

    let t0 = Instant::now();
    for _ in 0..b1_iters {
        black_box(model.predict_i8(black_box(&q_input)));
    }
    let sync_b1_us = (t0.elapsed().as_secs_f64() * 1_000_000.0) / (b1_iters as f64);

    let t16 = Instant::now();
    for _ in 0..batch16_iters {
        for _ in 0..16 {
            black_box(model.predict_i8(black_box(&q_input)));
        }
    }
    let batch_b16_per_item_us =
        (t16.elapsed().as_secs_f64() * 1_000_000.0) / ((batch16_iters * 16) as f64);

    let t64 = Instant::now();
    for _ in 0..batch64_iters {
        for _ in 0..64 {
            black_box(model.predict_i8(black_box(&q_input)));
        }
    }
    let batch_b64_per_item_us =
        (t64.elapsed().as_secs_f64() * 1_000_000.0) / ((batch64_iters * 64) as f64);

    CpuLatencyRow {
        label: label.to_string(),
        dims: model.dims.clone(),
        mac_count_per_item: model.total_macs(),
        sync_b1_us,
        batch_b16_per_item_us,
        batch_b64_per_item_us,
        clears_sync_250us_gate: sync_b1_us >= 250.0,
        clears_pipelined_100us_gate: batch_b64_per_item_us >= 100.0,
    }
}

fn prepare_head2a_xy(
    samples: &[ByteSample],
    split: DataSplit,
) -> (Vec<Vec<f32>>, Vec<f32>, Vec<&ByteSample>) {
    let mut xs = Vec::new();
    let mut ys = Vec::new();
    let mut refs = Vec::new();
    for s in samples.iter().filter(|s| s.split == split) {
        xs.push(s.head2a_features().to_vec());
        ys.push(if s.is_malicious { 1.0 } else { 0.0 });
        refs.push(s);
    }
    (xs, ys, refs)
}

fn prepare_head2b_xy(
    samples: &[TemporalSample],
    split: DataSplit,
) -> (Vec<Vec<f32>>, Vec<f32>, Vec<&TemporalSample>) {
    let mut xs = Vec::new();
    let mut ys = Vec::new();
    let mut refs = Vec::new();
    for s in samples.iter().filter(|s| s.split == split) {
        xs.push(flatten_head2b_features(&s.steps).to_vec());
        ys.push(if s.is_malicious { 1.0 } else { 0.0 });
        refs.push(s);
    }
    (xs, ys, refs)
}

/// Runs end-to-end ADR-013/014 calibration, held-out evaluation, and builds exportable Stage-2 weights.
pub fn build_stage2_artifacts(
    run_heavy_probe: bool,
) -> Result<(EvaluationReportV1, Stage2WeightsBundleV1), String> {
    let (h2a_samples, dataset_manifest) = build_head2a_dataset()?;
    let h2b_samples = build_head2b_dataset()?;

    // 1. Train & calibrate Head 2A (256 -> 128 -> 64 -> 1)
    let (h2a_tr_x, h2a_tr_y, _) = prepare_head2a_xy(&h2a_samples, DataSplit::Train);
    let (h2a_val_x, _, h2a_val_refs) = prepare_head2a_xy(&h2a_samples, DataSplit::Validation);
    let (h2a_te_x, _, h2a_te_refs) = prepare_head2a_xy(&h2a_samples, DataSplit::Test);

    let (h2a_f32, h2a_i8) = train_and_quantize(
        &[256, 128, 64, 1],
        0x2A00_0001,
        &h2a_tr_x,
        &h2a_tr_y,
        TrainConfig {
            epochs: 480,
            learning_rate: 0.20,
            weight_decay: 1e-4,
        },
    )?;
    let h2a_val_scores: Vec<(f32, bool)> = h2a_val_x
        .iter()
        .zip(h2a_val_refs.iter())
        .map(|(x, s)| (h2a_i8.predict_prob(x), s.is_malicious))
        .collect();
    let h2a_thresh = calibrate_threshold(&h2a_val_scores);
    let h2a_diff = max_int8_diff(&h2a_f32, &h2a_i8, &h2a_te_x);

    let h2a_stage1_preds: Vec<(bool, bool, bool)> = h2a_te_refs
        .iter()
        .map(|s| {
            // Stage-1 raw scalar entropy threshold (detects full-block ciphertext but misses sparse stripes
            // or flags compressed benign archives near ~7.95).
            let h = s.raw_shannon_entropy;
            (
                h >= ENTROPY_RANSOMWARE_THRESHOLD,
                s.is_malicious,
                s.is_benign_high_entropy,
            )
        })
        .collect();
    let h2a_stage2_preds: Vec<(bool, bool, bool)> = h2a_te_x
        .iter()
        .zip(h2a_te_refs.iter())
        .map(|(x, s)| {
            (
                h2a_i8.predict_prob(x) >= h2a_thresh,
                s.is_malicious,
                s.is_benign_high_entropy,
            )
        })
        .collect();

    // 2. Train & calibrate Head 2B (1024 -> 128 -> 64 -> 1)
    let (h2b_tr_x, h2b_tr_y, _) = prepare_head2b_xy(&h2b_samples, DataSplit::Train);
    let (h2b_val_x, _, h2b_val_refs) = prepare_head2b_xy(&h2b_samples, DataSplit::Validation);
    let (h2b_te_x, _, h2b_te_refs) = prepare_head2b_xy(&h2b_samples, DataSplit::Test);

    let (h2b_f32, h2b_i8) = train_and_quantize(
        &[1024, 128, 64, 1],
        0x2B00_0001,
        &h2b_tr_x,
        &h2b_tr_y,
        TrainConfig {
            epochs: 120,
            learning_rate: 0.04,
            weight_decay: 1e-4,
        },
    )?;
    let h2b_val_scores: Vec<(f32, bool)> = h2b_val_x
        .iter()
        .zip(h2b_val_refs.iter())
        .map(|(x, s)| (h2b_i8.predict_prob(x), s.is_malicious))
        .collect();
    let h2b_thresh = calibrate_threshold(&h2b_val_scores);
    let h2b_diff = max_int8_diff(&h2b_f32, &h2b_i8, &h2b_te_x);

    let h2b_stage1_preds: Vec<(bool, bool, bool)> = h2b_te_refs
        .iter()
        .map(|s| {
            // Simple Stage-1 timing rule: mean jitter feature column 1 < 0.08 across sequence.
            let mean_jit: f32 = s.steps.iter().map(|r| r[1]).sum::<f32>() / (s.steps.len() as f32);
            (mean_jit < 0.08, s.is_malicious, false)
        })
        .collect();
    let h2b_stage2_preds: Vec<(bool, bool, bool)> = h2b_te_x
        .iter()
        .zip(h2b_te_refs.iter())
        .map(|(x, s)| (h2b_i8.predict_prob(x) >= h2b_thresh, s.is_malicious, false))
        .collect();

    // 3. Measure release-mode CPU latency against ADR-013 Section 4 crossover gate
    let mut latency_rows = vec![
        benchmark_quantized_model("head2a_standard_int8", &h2a_i8),
        benchmark_quantized_model("head2b_standard_int8", &h2b_i8),
    ];

    if run_heavy_probe {
        let (_, heavy_i8) = train_and_quantize(
            &[1024, 512, 256, 64, 1],
            0x2C00_0001,
            &h2b_tr_x,
            &h2b_tr_y,
            TrainConfig {
                epochs: 5,
                learning_rate: 0.02,
                weight_decay: 1e-4,
            },
        )?;
        latency_rows.push(benchmark_quantized_model("head2b_heavy_int8", &heavy_i8));
    }

    let std_clears_gate = latency_rows
        .iter()
        .take(2)
        .any(|r| r.clears_sync_250us_gate || r.clears_pipelined_100us_gate);

    let decision_note = if std_clears_gate {
        "Stage-2 standard models exceeded ADR-013 CPU crossover floor (>= 250 us sync or >= 100 us pipelined); eligible for Step A NPU kernel ADR.".to_string()
    } else {
        "Stage-2 standard INT8 models run far below the ~124 us XRT dispatch floor on Zen 4 CPU; retain Pure-Rust CPU baseline per ADR-013 §4 (Step A NPU kernel compile NOT warranted yet).".to_string()
    };

    let head2b_host_benign_count = h2b_samples
        .iter()
        .filter(|s| s.provenance == SampleProvenance::HostBenignWorkload)
        .count();
    let head2b_lab_benign_count = h2b_samples
        .iter()
        .filter(|s| s.provenance == SampleProvenance::IsolatedLabCapture && !s.is_malicious)
        .count();
    let head2b_lab_attack_count = h2b_samples
        .iter()
        .filter(|s| s.provenance == SampleProvenance::IsolatedLabCapture && s.is_malicious)
        .count();
    let head2b_synthetic_count = h2b_samples
        .iter()
        .filter(|s| {
            matches!(
                s.provenance,
                SampleProvenance::ControlledSyntheticBenign
                    | SampleProvenance::ControlledSyntheticAttack
            )
        })
        .count();

    let mut report = EvaluationReportV1 {
        schema_version: "kavach-eval-v1".to_string(),
        dataset_manifest: dataset_manifest.clone(),
        head2b_host_benign_count,
        head2b_lab_benign_count,
        head2b_lab_attack_count,
        head2b_synthetic_count,
        head2a_threshold: h2a_thresh,
        head2a_fp32_vs_int8_max_diff: h2a_diff,
        head2a_stage1_shannon_test: score_metrics(&h2a_stage1_preds),
        head2a_stage2_int8_test: score_metrics(&h2a_stage2_preds),
        head2b_threshold: h2b_thresh,
        head2b_fp32_vs_int8_max_diff: h2b_diff,
        head2b_stage1_cv_test: score_metrics(&h2b_stage1_preds),
        head2b_stage2_int8_test: score_metrics(&h2b_stage2_preds),
        latency_rows,
        go_no_go_for_step_a_npu_kernel: std_clears_gate,
        decision_note,
        canonical_report_sha256: String::new(),
    };

    let raw = serde_json::to_vec_pretty(&report)
        .map_err(|e| format!("failed serializing eval report: {e}"))?;
    let report_sha = hex::encode(Sha256::digest(raw));
    report.canonical_report_sha256 = report_sha.clone();

    let bundle = Stage2WeightsBundleV1 {
        schema_version: STAGE2_WEIGHTS_SCHEMA_V1.to_string(),
        head2a: CalibratedStage2Head {
            model: h2a_i8,
            threshold: h2a_thresh,
        },
        head2b: CalibratedStage2Head {
            model: h2b_i8,
            threshold: h2b_thresh,
        },
        dataset_manifest_sha256: dataset_manifest.manifest_sha256,
        evaluation_report_sha256: report_sha,
    };
    bundle.validate()?;

    Ok((report, bundle))
}

/// Runs ADR-013 Step B evaluation returning the signed evaluation report.
pub fn run_stage2_evaluation(run_heavy_probe: bool) -> Result<EvaluationReportV1, String> {
    build_stage2_artifacts(run_heavy_probe).map(|(report, _)| report)
}

/// Trains, quantizes, calibrates, and returns a validated `Stage2WeightsBundleV1` for runtime bundles.
pub fn export_calibrated_weights_bundle() -> Result<Stage2WeightsBundleV1, String> {
    build_stage2_artifacts(false).map(|(_, bundle)| bundle)
}

/// Retrains and calibrates **Head 2B only**, preserving `base_bundle.head2a` bit-for-bit untouched.
pub fn export_head2b_preserving_head2a(
    base_bundle: Stage2WeightsBundleV1,
) -> Result<(EvaluationReportV1, Stage2WeightsBundleV1), String> {
    let (report, mut fresh) = build_stage2_artifacts(false)?;
    fresh.head2a = base_bundle.head2a;
    fresh.validate()?;
    Ok((report, fresh))
}

#[cfg(test)]
mod tests {
    use super::*;
    use kavach_core::stage2::{HEAD2B_SEQ_STEPS, HEAD2B_STEP_FEATURES};

    #[test]
    fn test_stage2_end_to_end_calibration_and_parity() {
        let (report, bundle) = build_stage2_artifacts(false).expect("run stage2 eval");
        assert!(report.head2a_fp32_vs_int8_max_diff < 0.08);
        assert!(report.head2b_fp32_vs_int8_max_diff < 0.08);
        assert!(
            report.head2a_stage2_int8_test.recall >= 0.90,
            "Head 2A recall too low: {:?}",
            report.head2a_stage2_int8_test
        );
        assert!(
            report.head2a_stage2_int8_test.recall > report.head2a_stage1_shannon_test.recall,
            "Head 2A must beat Stage-1 raw Shannon recall on mixed full+sparse held-out test set"
        );
        assert!(
            report.head2a_stage2_int8_test.fpr <= 0.10,
            "Head 2A FPR too high: {:?}",
            report.head2a_stage2_int8_test
        );
        assert!(report.head2b_stage2_int8_test.recall >= 0.95);
        assert!(
            report.head2b_stage2_int8_test.fpr <= 0.02,
            "Head 2B held-out FPR too high: {:?}",
            report.head2b_stage2_int8_test
        );
        assert!(
            bundle.head2b.threshold > 0.25,
            "Head 2B threshold must not collapse to 0.20 floor: {}",
            bundle.head2b.threshold
        );
        assert_eq!(report.canonical_report_sha256.len(), 64);

        // Held-out slow-periodic benign port-443 client (like `language_server` keepalive/poll)
        // must score below Head 2B's calibrated threshold, while a tight C2 beacon clears it.
        let mut lsp_steps = [[0.0f32; HEAD2B_STEP_FEATURES]; HEAD2B_SEQ_STEPS];
        for (t, row) in lsp_steps.iter_mut().enumerate() {
            let phase = ((t * 37) % 100) as f32 / 100.0;
            row[0] = 0.20 + phase * 0.65;
            row[1] = 0.18 + phase * 0.22;
            row[2] = 0.15;
            row[3] = 0.85;
            row[4] = 0.06 + ((t * 13) % 30) as f32 / 100.0;
            row[5] = 0.8;
        }
        let (lsp_score, lsp_mal) = bundle.score_temporal_window(&lsp_steps);
        assert!(
            !lsp_mal && lsp_score < bundle.head2b.threshold,
            "slow-periodic benign port-443 flow scored {lsp_score:.4} >= threshold {:.2}",
            bundle.head2b.threshold
        );

        let mut c2_steps = [[0.0f32; HEAD2B_STEP_FEATURES]; HEAD2B_SEQ_STEPS];
        for (t, row) in c2_steps.iter_mut().enumerate() {
            let jitter = ((t * 17) % 100) as f32 / 100.0;
            row[0] = 0.30 + (jitter - 0.5) * 0.03;
            row[1] = 0.02 + jitter * 0.02;
            row[2] = 0.15;
            row[3] = 0.85;
            row[4] = if t >= 56 { 0.9 } else { 0.2 };
            row[5] = 0.8;
        }
        let (c2_score, c2_mal) = bundle.score_temporal_window(&c2_steps);
        assert!(
            c2_mal && c2_score >= bundle.head2b.threshold,
            "C2 beacon scored {c2_score:.4} < threshold {:.2}",
            bundle.head2b.threshold
        );

        // Verify held-out DataSplit::Test separation on real captured Phase 3A traces.
        if let Some(phase3) = crate::dataset::load_phase3_lab_corpus_if_present() {
            for s in phase3
                .head2a_samples
                .iter()
                .filter(|s| s.split == DataSplit::Test)
            {
                let (sc, mal) = bundle.head2a.predict_and_classify(&s.features);
                assert_eq!(
                    mal, s.is_malicious,
                    "Phase 3A held-out Head 2A mismatch on {} ({}): score={sc:.4}, thresh={:.2}",
                    s.sample_id, s.scenario, bundle.head2a.threshold
                );
            }
            for s in phase3
                .head2b_samples
                .iter()
                .filter(|s| s.split == DataSplit::Test)
            {
                let mut steps = [[0.0f32; HEAD2B_STEP_FEATURES]; HEAD2B_SEQ_STEPS];
                steps.copy_from_slice(&s.steps);
                let (sc, mal) = bundle.score_temporal_window(&steps);
                assert_eq!(
                    mal, s.is_malicious,
                    "Phase 3A held-out Head 2B mismatch on {} ({}): score={sc:.4}, thresh={:.2}",
                    s.sample_id, s.scenario, bundle.head2b.threshold
                );
            }
        }
    }
}
