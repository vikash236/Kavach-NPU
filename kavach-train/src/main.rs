use kavach_core::stage2::Stage2WeightsBundleV1;
use kavach_train::capture::write_captured_telemetry;
use kavach_train::eval::{
    export_calibrated_weights_bundle, export_head2b_preserving_head2a, run_stage2_evaluation,
};
use std::path::PathBuf;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).map(String::as_str) == Some("export-weights") {
        let out_path = args
            .windows(2)
            .find(|w| w[0] == "--out")
            .map(|w| PathBuf::from(&w[1]))
            .unwrap_or_else(|| PathBuf::from("kavach_stage2_int8.json"));
        let preserve_path = args
            .windows(2)
            .find(|w| w[0] == "--preserve-head2a")
            .map(|w| PathBuf::from(&w[1]));
        let export_result = if let Some(ref base_path) = preserve_path {
            std::fs::read(base_path)
                .map_err(|e| format!("failed reading {}: {e}", base_path.display()))
                .and_then(|bytes| {
                    serde_json::from_slice::<Stage2WeightsBundleV1>(&bytes)
                        .map_err(|e| format!("invalid base Stage-2 JSON: {e}"))
                })
                .and_then(|base| export_head2b_preserving_head2a(base).map(|(_, b)| b))
        } else {
            export_calibrated_weights_bundle()
        };
        match export_result {
            Ok(bundle) => {
                if let Some(parent) = out_path.parent()
                    && !parent.as_os_str().is_empty()
                    && let Err(e) = std::fs::create_dir_all(parent)
                {
                    eprintln!("create parent dir failed: {e}");
                    std::process::exit(1);
                }
                match serde_json::to_string_pretty(&bundle) {
                    Ok(json) => {
                        if let Err(e) = std::fs::write(&out_path, json) {
                            eprintln!("write weights failed: {e}");
                            std::process::exit(1);
                        }
                        println!(
                            "Exported calibrated Stage-2 INT8 weights -> {} (head2a_thresh={:.2}, head2b_thresh={:.2}, eval_sha256={})",
                            out_path.display(),
                            bundle.head2a.threshold,
                            bundle.head2b.threshold,
                            &bundle.evaluation_report_sha256[..16]
                        );
                        return;
                    }
                    Err(e) => {
                        eprintln!("serialize weights failed: {e}");
                        std::process::exit(1);
                    }
                }
            }
            Err(e) => {
                eprintln!("export-weights error: {e}");
                std::process::exit(1);
            }
        }
    }
    if args.get(1).map(String::as_str) == Some("capture-traces") {
        let out_path = args
            .windows(2)
            .find(|w| w[0] == "--out")
            .map(|w| PathBuf::from(&w[1]))
            .unwrap_or_else(|| {
                PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("datasets/host-telemetry-v1.json")
            });
        match write_captured_telemetry(&out_path) {
            Ok(art) => {
                println!(
                    "Captured anonymized Linux telemetry -> {} (journald_windows={}, tcp_loopback_windows={}, head2a_host_windows={}, sha256={})",
                    out_path.display(),
                    art.source_summary.journald_windows,
                    art.source_summary.tcp_loopback_windows,
                    art.source_summary.head2a_host_windows,
                    &art.payload_sha256[..16]
                );
                return;
            }
            Err(e) => {
                eprintln!("capture-traces error: {e}");
                std::process::exit(1);
            }
        }
    }

    if args.get(1).map(String::as_str) == Some("capture-phase3-lab") {
        #[cfg(target_os = "linux")]
        {
            let ebpf_sock = args
                .windows(2)
                .find(|w| w[0] == "--ebpf-sock")
                .map(|w| PathBuf::from(&w[1]))
                .unwrap_or_else(|| PathBuf::from("/tmp/kavach-phase3/ebpf.sock"));
            let fanotify_sock = args
                .windows(2)
                .find(|w| w[0] == "--fanotify-sock")
                .map(|w| PathBuf::from(&w[1]))
                .unwrap_or_else(|| PathBuf::from("/tmp/kavach-phase3/fanotify.sock"));
            let control_sock = args
                .windows(2)
                .find(|w| w[0] == "--control-sock")
                .map(|w| PathBuf::from(&w[1]))
                .unwrap_or_else(|| PathBuf::from("/tmp/kavach-phase3/ctrl.sock"));
            let subnet = args
                .windows(2)
                .find(|w| w[0] == "--subnet")
                .map(|w| w[1].clone())
                .unwrap_or_else(|| "172.30.0.0/24".to_string());
            let out_path = args
                .windows(2)
                .find(|w| w[0] == "--out")
                .map(|w| PathBuf::from(&w[1]))
                .unwrap_or_else(|| {
                    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                        .join("datasets/phase3-lab-traces-v1.json")
                });
            match kavach_train::phase3_lab::run_phase3_lab_daemon(
                &ebpf_sock,
                &fanotify_sock,
                &control_sock,
                &subnet,
                &out_path,
            ) {
                Ok(corpus) => {
                    println!(
                        "Captured Phase 3A lab corpus -> {} (sessions={}, head2a={}, head2b={}, sha256={})",
                        out_path.display(),
                        corpus.sessions.len(),
                        corpus.head2a_samples.len(),
                        corpus.head2b_samples.len(),
                        &corpus.payload_sha256[..16]
                    );
                    return;
                }
                Err(e) => {
                    eprintln!("capture-phase3-lab error: {e}");
                    std::process::exit(1);
                }
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            eprintln!("capture-phase3-lab is Linux-only.");
            std::process::exit(1);
        }
    }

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
                "  Dataset:   {} (train={}, val={}, test={}, host_benign={}, lab_benign={}, lab_attack={}, synth_benign={}, synth_attack={}, head2b_host={}, head2b_lab_benign={}, head2b_lab_attack={}, sha256={})",
                report.dataset_manifest.dataset_id,
                report.dataset_manifest.train_count,
                report.dataset_manifest.validation_count,
                report.dataset_manifest.test_count,
                report.dataset_manifest.host_benign_count,
                report.dataset_manifest.lab_benign_count,
                report.dataset_manifest.lab_attack_count,
                report.dataset_manifest.synthetic_benign_count,
                report.dataset_manifest.synthetic_attack_count,
                report.head2b_host_benign_count,
                report.head2b_lab_benign_count,
                report.head2b_lab_attack_count,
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
