use kavach_train::eval::run_stage2_evaluation;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let json_mode = args.iter().any(|a| a == "--json");
    let heavy_probe = args.iter().any(|a| a == "--heavy");

    match run_stage2_evaluation(heavy_probe) {
        Ok(report) => {
            if json_mode {
                match serde_json::to_string_pretty(&report) {
                    Ok(json) => println!("{json}"),
                    Err(e) => {
                        eprintln!("serialization failed: {e}");
                        std::process::exit(1);
                    }
                }
                return;
            }

            println!("=== Kavach-NPU Stage-2 Pure-Rust Calibration & Crossover Report ===");
            println!(
                "  Dataset:   {} (train={}, val={}, test={}, sha256={})",
                report.dataset_manifest.dataset_id,
                report.dataset_manifest.train_count,
                report.dataset_manifest.validation_count,
                report.dataset_manifest.test_count,
                &report.dataset_manifest.manifest_sha256[..16]
            );
            println!(
                "  Head 2A Stage-1 Shannon Test: recall={:.3}, precision={:.3}, fpr={:.3}, benign_he_fpr={:.3}",
                report.head2a_stage1_shannon_test.recall,
                report.head2a_stage1_shannon_test.precision,
                report.head2a_stage1_shannon_test.fpr,
                report.head2a_stage1_shannon_test.benign_high_entropy_fpr
            );
            println!(
                "  Head 2A Stage-2 INT8 Test:    recall={:.3}, precision={:.3}, fpr={:.3}, benign_he_fpr={:.3} (thresh={:.2}, int8_diff={:.4})",
                report.head2a_stage2_int8_test.recall,
                report.head2a_stage2_int8_test.precision,
                report.head2a_stage2_int8_test.fpr,
                report.head2a_stage2_int8_test.benign_high_entropy_fpr,
                report.head2a_threshold,
                report.head2a_fp32_vs_int8_max_diff
            );
            println!(
                "  Head 2B Stage-2 INT8 Test:    recall={:.3}, precision={:.3}, fpr={:.3} (thresh={:.2}, int8_diff={:.4})",
                report.head2b_stage2_int8_test.recall,
                report.head2b_stage2_int8_test.precision,
                report.head2b_stage2_int8_test.fpr,
                report.head2b_threshold,
                report.head2b_fp32_vs_int8_max_diff
            );
            println!("  CPU Release Timing vs. XDNA 1 Gate (>= 250 us sync / >= 100 us B=64):");
            for row in &report.latency_rows {
                println!(
                    "    - {:20} dims={:?} macs={} sync_b1={:.2}us b16={:.2}us/op b64={:.2}us/op step_a_gate={}",
                    row.label,
                    row.dims,
                    row.mac_count_per_item,
                    row.sync_b1_us,
                    row.batch_b16_per_item_us,
                    row.batch_b64_per_item_us,
                    row.clears_sync_250us_gate || row.clears_pipelined_100us_gate
                );
            }
            println!(
                "  Step A NPU Kernel Go/No-Go: {} ({})",
                report.go_no_go_for_step_a_npu_kernel, report.decision_note
            );
            println!("  Report SHA-256: {}", report.canonical_report_sha256);
        }
        Err(e) => {
            eprintln!("stage2 evaluation error: {e}");
            std::process::exit(1);
        }
    }
}
