use kavach_core::config::KavachConfig;
use kavach_core::manifest::{DegradedReason, verify_bundle_dir};
use kavach_core::npu::{NpuSession, NpuState};
use kavach_core::{PINNED_REFERENCE_PUBLIC_KEY, pinned_reference_verifying_key};
use std::fs;
use std::path::{Path, PathBuf};

#[test]
fn test_live_active_bundle_verification() {
    let bundle_path = PathBuf::from("models/active");
    let vk = pinned_reference_verifying_key();
    let (manifest, stage2) =
        kavach_core::manifest::verify_bundle_dir_with_stage2(&bundle_path, &vk, 4)
            .expect("bundle must verify");

    assert_eq!(manifest.bundle_version, "0.1.0-reference");
    assert_eq!(manifest.key_id, "reference-model-2026-c");
    assert_eq!(manifest.rollback_generation, 4);
    assert_eq!(manifest.onnx.opset, 21);
    assert_eq!(manifest.onnx.quantization, "int8_qdq");
    assert_eq!(manifest.tensors.len(), 6);
    assert!(
        stage2.is_some(),
        "models/active must ship signed Stage-2 weights"
    );
}

#[test]
fn test_npu_session_active_transitions() {
    let config = KavachConfig::safe_defaults();
    let session = NpuSession::from_config(&config, &PINNED_REFERENCE_PUBLIC_KEY);

    assert!(!session.is_degraded());
    assert!(
        session.stage2_verifier().is_some(),
        "NpuSession::from_config must activate verified Stage-2 verifier"
    );
    match session.state() {
        NpuState::Active { manifest } => {
            assert_eq!(manifest.onnx.file, "kavach_multitask_int8.onnx");
        }
        _ => panic!("Expected NpuState::Active"),
    }

    let report = session.format_status_report();
    assert!(report.contains("Kavach-NPU status: ACTIVE"));
    #[cfg(feature = "active-containment")]
    assert!(report.contains("enforcement: ENABLED"));
    #[cfg(not(feature = "active-containment"))]
    assert!(report.contains("enforcement: OBSERVER_ONLY"));
    assert!(report.contains("telemetry: CPU_BASELINE"));
}

#[test]
fn test_tampered_signature_degrades_gracefully() {
    let tmp_dir = tempfile_dir("tampered_sig");
    copy_dir("models/active", &tmp_dir);

    // Tamper with signature
    let sig_path = tmp_dir.join("manifest.sig");
    fs::write(
        &sig_path,
        "YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXoxMjM0NTY3ODkw",
    )
    .unwrap();

    let vk = pinned_reference_verifying_key();
    let err = verify_bundle_dir(&tmp_dir, &vk, 1).unwrap_err();
    assert!(matches!(err, DegradedReason::ManifestSignatureInvalid(_)));

    let mut config = KavachConfig::safe_defaults();
    config.model.bundle_directory = tmp_dir.clone();
    let session = NpuSession::from_config(&config, &PINNED_REFERENCE_PUBLIC_KEY);
    assert!(session.is_degraded());
    assert!(
        session
            .format_status_report()
            .contains("manifest_signature_invalid")
    );

    let _ = fs::remove_dir_all(&tmp_dir);
}

#[test]
fn test_tampered_onnx_degrades_gracefully() {
    let tmp_dir = tempfile_dir("tampered_onnx");
    copy_dir("models/active", &tmp_dir);

    // Tamper with ONNX model file
    let onnx_path = tmp_dir.join("kavach_multitask_int8.onnx");
    fs::write(&onnx_path, b"malicious or corrupted ONNX bytes").unwrap();

    let vk = pinned_reference_verifying_key();
    let err = verify_bundle_dir(&tmp_dir, &vk, 1).unwrap_err();
    assert!(matches!(err, DegradedReason::OnnxHashMismatch { .. }));

    let mut config = KavachConfig::safe_defaults();
    config.model.bundle_directory = tmp_dir.clone();
    let session = NpuSession::from_config(&config, &PINNED_REFERENCE_PUBLIC_KEY);
    assert!(session.is_degraded());
    assert!(
        session
            .format_status_report()
            .contains("onnx_hash_mismatch")
    );

    let _ = fs::remove_dir_all(&tmp_dir);
}

#[test]
fn test_rollback_rejection_degrades_gracefully() {
    let tmp_dir = tempfile_dir("rollback_test");
    copy_dir("models/active", &tmp_dir);

    let vk = pinned_reference_verifying_key();
    // Bundle generation is 4; require 42
    let err = verify_bundle_dir(&tmp_dir, &vk, 42).unwrap_err();
    assert!(matches!(
        err,
        DegradedReason::RollbackRejected {
            minimum: 42,
            actual: 4
        }
    ));

    let mut config = KavachConfig::safe_defaults();
    config.model.bundle_directory = tmp_dir.clone();
    config.model.minimum_rollback_generation = 42;
    let session = NpuSession::from_config(&config, &PINNED_REFERENCE_PUBLIC_KEY);
    assert!(session.is_degraded());
    assert!(session.format_status_report().contains("rollback_rejected"));

    let _ = fs::remove_dir_all(&tmp_dir);
}

#[cfg(target_os = "linux")]
#[test]
fn test_live_active_bundle_head2b_slow_periodic_port443_benign_vs_c2() {
    use kavach_beacon::TcnEngine;
    use kavach_events::EventSubscriber;
    use kavach_sensors::{EbpfEventKind, EbpfTelemetryEvent, EbpfTelemetryProcessor};
    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::{Arc, Mutex};

    let config = KavachConfig::safe_defaults();
    let session = NpuSession::from_config(&config, &PINNED_REFERENCE_PUBLIC_KEY);
    let verifier = session
        .stage2_verifier()
        .expect("live bundle must load Stage-2 verifier");
    assert!(verifier.bundle().head2b.threshold > 0.25);

    let processor = EbpfTelemetryProcessor::new(
        Arc::new(Mutex::new(TcnEngine::new())),
        Arc::new(Mutex::new(EventSubscriber::new())),
    )
    .with_stage2_verifier(Some(verifier));

    // 1. Slow-periodic benign port-443 polling (`language_server`-style) clearing Head 2B escalation
    //    bounds (`mean_dt >= 0.10 s`, `mean_cv <= 0.45`) must score below calibrated threshold.
    let mut ts_ns = 1_000_000_000u64;
    let mut benign_evaluated = false;
    for i in 1..=64u64 {
        let dt_ms = 550 + ((i * 293) % 700);
        ts_ns += dt_ms * 1_000_000;
        let ev = EbpfTelemetryEvent {
            timestamp_ns: ts_ns,
            pid: 12073,
            uid: 1000,
            kind: EbpfEventKind::TcpProbe,
            family: 2,
            sport: 51443,
            dport: 443,
            payload_bytes: 96 + ((i * 71) % 360) as u32,
            protocol: 6,
            is_inbound: false,
            new_state: 0,
            src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 20)),
            dst_ip: IpAddr::V4(Ipv4Addr::new(142, 250, 183, 14)),
            comm_or_path: "language_server".into(),
        };
        let out = processor.process_event(&ev, ts_ns / 1_000_000);
        if let Some(s2) = out.stage2_flow {
            benign_evaluated = true;
            assert!(
                !s2.detected_malicious,
                "slow-periodic benign port-443 flow falsely triggered Stage-2 Head 2B: score={:?}, thresh={}",
                s2.score, s2.threshold
            );
        }
    }
    assert!(
        benign_evaluated,
        "slow-periodic benign flow must reach Head 2B evaluation to prove calibration"
    );

    // 2. Lockstep low-jitter C2 beacon with late exfil payload on port 443 must remain flagged.
    let mut c2_ts_ns = 1_000_000_000u64;
    let mut c2_detected = false;
    for i in 1..=64u64 {
        let jitter_ns = (i % 3) * 8_000_000;
        c2_ts_ns += 595_000_000 + jitter_ns;
        let ev = EbpfTelemetryEvent {
            timestamp_ns: c2_ts_ns,
            pid: 4242,
            uid: 1000,
            kind: EbpfEventKind::TcpProbe,
            family: 2,
            sport: 52443,
            dport: 443,
            payload_bytes: if i > 56 { 1350 } else { 300 },
            protocol: 6,
            is_inbound: false,
            new_state: 0,
            src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 20)),
            dst_ip: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 77)),
            comm_or_path: "implant".into(),
        };
        let out = processor.process_event(&ev, c2_ts_ns / 1_000_000);
        if let Some(s2) = out.stage2_flow
            && s2.detected_malicious
        {
            c2_detected = true;
        }
    }
    assert!(
        c2_detected,
        "C2 beacon on port 443 must remain detected after benign recalibration"
    );
}

#[test]
fn test_live_active_bundle_head2a_one_to_three_sparse_stripe() {
    let config = KavachConfig::safe_defaults();
    let session = NpuSession::from_config(&config, &PINNED_REFERENCE_PUBLIC_KEY);
    let verifier = session
        .stage2_verifier()
        .expect("live bundle must load Stage-2 verifier");

    // Construct a 16 KiB payload with 1:3 (25% pseudo-random, 75% structured plaintext) blocks
    // matching Phase 3A's evasion-evading sparse stripe profile (whole-file H < 7.95).
    let mut payload = Vec::with_capacity(16_384);
    let mut state = 0x9E37_79B9u32;
    for _ in 0..4096 {
        state = state.wrapping_mul(1664525).wrapping_add(1013904223);
        payload.push((state >> 16) as u8);
    }
    let plain = b"Project architecture budget invoice report status table \n"
        .iter()
        .copied()
        .cycle()
        .take(12_288);
    payload.extend(plain);

    let eval = verifier.evaluate_file_write(&payload, 1_000);
    assert!(
        eval.escalated,
        "1:3 sparse payload must escalate into Head 2A"
    );
    assert!(
        eval.detected_malicious,
        "recalibrated Head 2A must detect 1:3 25%-stripe writes: score={:?}, thresh={}",
        eval.score, eval.threshold
    );
}

fn tempfile_dir(prefix: &str) -> PathBuf {
    let id = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let p = std::env::temp_dir().join(format!("kavach_test_{prefix}_{id}"));
    fs::create_dir_all(&p).unwrap();
    p
}

fn copy_dir(src: &str, dst: &Path) {
    let src_path = std::path::Path::new(src);
    for entry in fs::read_dir(src_path).unwrap() {
        let entry = entry.unwrap();
        let file_name = entry.file_name();
        fs::copy(entry.path(), dst.join(file_name)).unwrap();
    }
}
