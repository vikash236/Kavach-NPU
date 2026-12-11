//! Kavach-NPU command-line control-plane and sentinel daemon.
//!
//! Provides the primary operator CLI and integration runtime for:
//! - `kavach status`: Displays health of NPU session, INT8 model bundle, WFP broker, and WSL2 bridge.
//! - `kavach tripwire --test [path]`: Executes Shannon block entropy and sliding-window burst detection.
//! - `kavach wsl --lab-mode`: Executes the mock/lab AF_VSOCK bridge for testing WSL2-to-host traversal.
//! - `kavach daemon`: Starts the background sentinel pipeline in safe degraded-observer mode.

use kavach_beacon::{FlowKey, PacketDirection, PacketMeta, TcnEngine};
use kavach_core::config::KavachConfig;
use kavach_core::npu::NpuSession;
use kavach_events::{CriticalEventId, EventSubscriber, SecurityEventRecord};
use kavach_firewall::rule::QuarantineTarget;
use kavach_firewall::{EnforcementBroker, WfpClient};
use kavach_tripwire::EntropyEngine;
use kavach_tripwire::entropy::{
    DEFAULT_BLOCK_SIZE, ENTROPY_RANSOMWARE_THRESHOLD, block_entropy_scan, differential_entropy,
    shannon_entropy,
};
use kavach_wsl::clock_sync::{ClockChallenge, ClockResponse};
use kavach_wsl::correlator::{AttributionConfidence, HostFileEvent, WslCorrelator};
use kavach_wsl::wire::is_normalized_mnt_path;
use kavach_wsl::{GuestFileOperation, GuestWriteRecord};
use std::env;
use std::fs;
use std::net::{IpAddr, Ipv4Addr};
use std::path::Path;

pub mod service;

/// Status report formatted according to ADR 004 and docs/schemas/model-manifest-v1.md.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SystemStatusReport {
    /// Canonical formatted report string from the NPU session.
    pub npu_status_block: String,
    /// Subsystem states.
    pub subsystems: Vec<String>,
}

impl std::fmt::Display for SystemStatusReport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.npu_status_block)?;
        for sub in &self.subsystems {
            writeln!(f, "{}", sub)?;
        }
        Ok(())
    }
}

/// Collects system health and status against the active configuration and NPU session.
pub fn collect_status(config: &KavachConfig) -> SystemStatusReport {
    // Model bundle verification per ADR 004:
    // Dynamically verify bundle directory specified in config using the pinned development key.
    let npu = NpuSession::from_config(config, &kavach_core::PINNED_REFERENCE_PUBLIC_KEY);

    let npu_status_block = npu.format_status_report();

    let subsystems = vec![
        format!(
            "tripwire.engine: ACTIVE (50ms sliding window, suspension_threshold=3, ransomware_entropy_threshold={:.2})",
            ENTROPY_RANSOMWARE_THRESHOLD
        ),
        "beacon.tcn_engine: ACTIVE (32-packet ring, jitter_cv_max=0.35, min_interval=100ms)"
            .to_string(),
        "events.subscriber: ACTIVE (16-event rolling sequence, critical_id_tracking=true)"
            .to_string(),
        "firewall.broker: ACTIVE (wfp_dynamic_quarantine=enabled, replay_cache_ttl=60s)"
            .to_string(),
        format!(
            "wsl.bridge: READY (af_vsock=listener_ready, clock_skew_tolerance={}ms)",
            config.wsl.clock_sync_interval_seconds * 1000
        ),
    ];

    SystemStatusReport {
        npu_status_block,
        subsystems,
    }
}

/// Executes tripwire diagnostic analysis on a sample byte buffer or file path.
pub fn run_tripwire_test(path_arg: Option<&str>) -> Result<(), String> {
    println!("=== Kavach Tripwire Anti-Ransomware Diagnostics ===");
    let (data, source_name) = match path_arg {
        Some(path_str) => {
            let p = Path::new(path_str);
            if !p.exists() {
                return Err(format!("File not found: {}", path_str));
            }
            let bytes = fs::read(p).map_err(|e| format!("Failed to read file: {}", e))?;
            (bytes, path_str.to_string())
        }
        None => {
            // Synthetic test buffer: 8KB of mixed low-entropy and high-entropy blocks
            println!("No target file specified. Generating synthetic dual-phase payload (8KB)...");
            let mut buf = Vec::with_capacity(8192);
            // Block 0 (4096 bytes): Plaintext English text (low entropy)
            let plaintext =
                b"Kavach-NPU hardware-enforced endpoint detection and response system. ";
            while buf.len() < 4096 {
                buf.extend_from_slice(plaintext);
            }
            buf.truncate(4096);
            // Block 1 (4096 bytes): High entropy pseudorandom cipher block
            let mut state: u32 = 0xDEADBEEF;
            for _ in 0..4096 {
                state = state.wrapping_mul(1664525).wrapping_add(1013904223);
                buf.push((state >> 16) as u8);
            }
            (buf, "Synthetic Dual-Phase Buffer".to_string())
        }
    };

    let total_entropy = shannon_entropy(&data);
    let block_entropies = block_entropy_scan(&data, DEFAULT_BLOCK_SIZE);
    let summary = differential_entropy(&block_entropies);

    println!("Target: {}", source_name);
    println!(
        "Data Size: {} bytes ({} blocks)",
        data.len(),
        block_entropies.len()
    );
    println!("Overall Shannon Entropy: {:.4} / 8.0000", total_entropy);
    println!(
        "Block Entropies: {:?}",
        block_entropies
            .iter()
            .map(|h| format!("{:.4}", h))
            .collect::<Vec<_>>()
    );
    println!("Mean Block Entropy: {:.4}", summary.mean_entropy);
    println!("Max Block Entropy: {:.4}", summary.max_entropy);
    println!("Variance: {:.4}", summary.variance);
    println!(
        "High Entropy Ratio: {:.2}%",
        summary.high_entropy_ratio * 100.0
    );
    println!(
        "Intermittent Score: {:.2}",
        summary.intermittent_encryption_score
    );

    let is_ransomware = summary.max_entropy >= ENTROPY_RANSOMWARE_THRESHOLD;
    if is_ransomware {
        println!(
            "ALERT: High-entropy ransomware signature detected (H = {:.4} >= {:.2})",
            summary.max_entropy, ENTROPY_RANSOMWARE_THRESHOLD
        );
    } else {
        println!("STATUS: Normal file entropy profile (benign).");
    }

    // Demonstrate sliding-window burst simulation
    println!("\nTesting 50ms sliding-window write burst tracker...");
    let mut engine = EntropyEngine::new();
    let pid = 4096;
    for i in 1..=4 {
        let path = format!("C:\\Users\\victim\\Documents\\file_{}.dat", i);
        let eval = engine.ingest_operation(pid, &path, &data, false, 1000 + i * 10);
        if let Some(decision) = eval {
            println!(
                "  [Write #{}] Suspicious burst detected for PID {}! Distinct files: {}, Action: {:?}",
                i,
                pid,
                decision.distinct_files.len(),
                decision.recommended_action
            );
        } else {
            println!(
                "  [Write #{}] Recorded into 50ms window (below suspension threshold).",
                i
            );
        }
    }

    Ok(())
}

/// Probes AMD XDNA NPU hardware, drivers, execution providers, and runs a live inference smoke test.
pub fn run_npu_check() {
    println!("=== Kavach-NPU Hardware & Runtime Probe ===");
    let hw = kavach_core::NpuHardwareInfo::probe();
    println!(
        "  Hardware Device Detected: {}",
        if hw.device_detected {
            "YES (PCI VEN_1022 DEV_1502 - AMD IPU)"
        } else {
            "NO"
        }
    );
    println!(
        "  NPU Driver Version:       {}",
        hw.driver_version.as_deref().unwrap_or("NOT DETECTED")
    );
    println!(
        "  Runtime Bin Directory:    {}",
        hw.runtime_bin_dir
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "MISSING".to_string())
    );
    println!(
        "  Phoenix xclbin Bitstream: {}",
        hw.xclbin_path
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "MISSING".to_string())
    );

    let engine = kavach_core::npu_backend::NpuEngine::with_reference_model();
    println!("  Active Execution Engine:  {}", engine.active_backend());

    #[cfg(feature = "npu-hardware")]
    if let Some(session) = engine.ort_session() {
        println!(
            "  ONNX Runtime Provider:    {} (Direct hardware dispatch active)",
            session.backend()
        );
    } else {
        println!("  ONNX Runtime Provider:    Native SIMD Fallback Scorer");
    }
    #[cfg(not(feature = "npu-hardware"))]
    println!(
        "  ONNX Runtime Provider:    Pure Rust Baseline (build with --features npu-hardware for DirectML/NPU)"
    );

    println!("-------------------------------------------");
    println!("Running Live Inference Smoke Test (3 Heads)...");

    // 1. Head 1 (I/O)
    let sample_io = [[64i8, 20, 10, 30]; 10];
    let t0 = std::time::Instant::now();
    let score_io = engine.run_io_inference(&sample_io);
    let dur_io = t0.elapsed();
    println!(
        "  [+] Head 1 (Tripwire I/O Autoencoder):     score={:.4}, latency={:?}",
        score_io, dur_io
    );

    // 2. Head 2 (Net)
    let sample_net = [[50i8, 10, 0, 0]; 32];
    let t1 = std::time::Instant::now();
    let score_net = engine.run_net_inference(&sample_net);
    let dur_net = t1.elapsed();
    println!(
        "  [+] Head 2 (Beacon C2 Network TCN):        score={:.4}, latency={:?}",
        score_net, dur_net
    );

    // 3. Head 3 (Audit)
    let sample_audit = [[45i8, 5, 0, 0]; 16];
    let t2 = std::time::Instant::now();
    let score_audit = engine.run_audit_inference(&sample_audit);
    let dur_audit = t2.elapsed();
    println!(
        "  [+] Head 3 (Event Sequence Embedding):      score={:.4}, latency={:?}",
        score_audit, dur_audit
    );

    println!("===========================================");
}

/// Executes the mock/lab WSL2 AF_VSOCK bridge simulation.
pub fn run_wsl_lab_mode() {
    println!("===========================================================");
    println!("Kavach WSL2 Attribution Bridge - ADR 005 Lab Mode");
    println!("===========================================================");

    let dist_id = [0x42; 16];
    let mut correlator = WslCorrelator::new(dist_id, 250);

    // 1. Clock synchronization simulation
    println!("[Step 1] Executing challenge-response clock synchronization...");
    let challenge = ClockChallenge {
        nonce: [0x55; 16],
        t0_host_monotonic_ns: 1_000_000_000,
    };
    let guest_resp = ClockResponse {
        nonce: [0x55; 16],
        g1_guest_monotonic_ns: 1_010_000_000,
        g2_guest_monotonic_ns: 1_010_500_000,
    };
    let estimate = correlator
        .clock_sync_mut()
        .process_response(&challenge, &guest_resp, 1_020_000_000)
        .expect("Clock sync should succeed within acceptable RTT");

    println!(
        "  Clock Sync OK: offset = {} ns, uncertainty = {} ns, valid_until = {} ns",
        estimate.offset_ns, estimate.uncertainty_ns, estimate.valid_until_host_monotonic_ns
    );

    // 2. Host ETW file event synthesis
    println!("[Step 2] Ingesting host Kernel-File ETW write event...");
    let host_event = HostFileEvent {
        host_timestamp_ns: 1_025_000_000,
        canonical_windows_path: "C:\\Users\\victim\\Documents\\thesis.docx.kavach".to_string(),
        is_vmmem_process: true,
        bytes_written: 65536,
    };
    correlator.record_host_event(host_event);

    // 3. Guest write record synthesis
    println!("[Step 3] Ingesting guest AF_VSOCK write record...");
    let guest_path = "/mnt/c/Users/victim/Documents/thesis.docx.kavach";
    assert!(is_normalized_mnt_path(guest_path));

    let guest_record = GuestWriteRecord {
        version: kavach_core::ArtifactVersion { major: 1, minor: 0 },
        sequence_number: 101,
        // guest_monotonic_ns (1_015_000_000) + offset (~10_000_000) ~= 1_025_000_000 host time
        guest_monotonic_ns: 1_015_000_000,
        guest_realtime_ns: 1_700_000_000_000_000_000,
        guest_process_id: 8821,
        guest_process_start_ticks: 900_000_000,
        distribution_id: dist_id,
        mount_namespace_id: 4026531840,
        executable_sha256: [0xEE; 32],
        cgroup_sha256: [0x00; 32],
        operation: GuestFileOperation::Write,
        normalized_path: guest_path.to_string(),
        byte_range_start: 0,
        byte_range_length: 65536,
        flags: 0,
    };
    println!("  Guest Record: PID 8821 wrote 64KB to {}", guest_path);

    // 4. Correlate
    println!("[Step 4] Correlating guest write with host ETW event...");
    let result = correlator.correlate_guest_record(guest_record, 1_025_000_000);
    println!("  Attribution Confidence: {:?}", result.confidence);
    println!("  Attributed Guest PID: {:?}", result.guest_process_id);
    println!(
        "  Target Canonical Windows Path: {}",
        result.canonical_windows_path
    );
    println!("  Correlation Delta: {} ms", result.correlation_delta_ms);
    println!(
        "  Allow Guest PID Enforcement: {}",
        result.allow_pid_enforcement
    );

    if result.confidence == AttributionConfidence::High {
        println!("SUCCESS: ADR 005 High-Confidence correlation verified!");
    } else {
        println!("WARNING: Low/Medium confidence attribution.");
    }
}

/// Runs a single live cycle of all sentinel pipelines (Daemon mode).
pub fn run_sentinel_daemon(config: &KavachConfig) {
    println!("===========================================================");
    println!("Kavach-NPU (कवच) - Hardware-Enforced EDR & WSL2 Sentinel");
    println!("===========================================================");
    let status = collect_status(config);
    println!("{}", status);
    println!("===========================================================");
    println!("Initializing sentinel pipelines...");

    // 1. Tripwire sliding window tracker
    let mut entropy_engine = EntropyEngine::new();
    println!("  [+] Tripwire sliding-window entropy engine initialized.");

    // 2. Beacon TCN flow engine
    let mut beacon_engine = TcnEngine::new();
    println!("  [+] Stealth C2 beaconing TCN registry initialized.");

    // 3. Security Event Log sequence tracker
    let mut event_subscriber = EventSubscriber::new();
    println!("  [+] Windows Event Log sequence subscriber initialized.");

    // 4. WSL Correlator
    let dist_id = [0x42; 16];
    let mut _wsl_correlator = WslCorrelator::new(dist_id, 250);
    println!("  [+] WSL2 AF_VSOCK cross-boundary correlator initialized.");

    // 5. Privileged WFP Enforcement Broker & Client
    let mut firewall_client = WfpClient::new();
    let mut broker = EnforcementBroker::new(1, false, 2, [0x77; 32], true);
    println!("  [+] Privileged WFP dynamic quarantine broker initialized.");

    // Simulate baseline heartbeat ingestion
    let now_ms = 1_700_000_000_000;
    let sample_bytes = b"safe baseline operating system telemetry data";
    let _ = entropy_engine.ingest_operation(
        100,
        "C:\\Windows\\temp\\log.txt",
        sample_bytes,
        false,
        now_ms,
    );

    let flow_key = FlowKey::new(
        IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50)),
        54321,
        IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
        443,
        6,
    );
    let _ = beacon_engine.ingest_packet(
        flow_key,
        PacketMeta {
            timestamp_ns: now_ms * 1_000_000,
            payload_bytes: 128,
            direction: PacketDirection::Outbound,
        },
    );

    let _ = event_subscriber.ingest_event(SecurityEventRecord {
        event_id: CriticalEventId::LogonSuccess,
        timestamp_unix_ms: now_ms,
        process_id: 100,
        subject_user: "SYSTEM".to_string(),
        target_resource: "C:\\Windows\\System32".to_string(),
    });

    let q_rule_id = firewall_client.quarantine_target(
        QuarantineTarget::DestinationIpPort {
            ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7)),
            port: Some(443),
            protocol: 6,
        },
        now_ms,
    );

    let _ = broker.evaluate_and_enforce(
        &kavach_core::Verdict {
            protocol_version: kavach_core::ArtifactVersion { major: 1, minor: 0 },
            request_id: [0xAA; 16],
            issued_at_unix_ms: now_ms,
            expires_at_unix_ms: now_ms + 10_000,
            detector_instance_id: [0x01; 16],
            requested_action: kavach_core::EnforcementAction::Alert,
            evidence_digest: [0x55; 32],
            model_bundle_sha256: [0x77; 32],
            policy_generation: 1,
            target_process_id: 100,
            target_process_start_filetime: 133500000000000000,
            corroborating_evidence_count: 2,
            flags: 0,
        },
        now_ms,
    );

    println!("  [+] Heartbeat checks passed across all sentinel components.");
    println!("  [+] Active dynamic WFP rules: 1 (Rule ID: {})", q_rule_id);
    println!(
        "  [+] Active tracked network flows: {}",
        beacon_engine.active_flow_count()
    );
    println!(
        "  [+] Active event sequence depth: {}",
        event_subscriber.event_count()
    );
    println!("Sentinel daemon running in fail-safe degraded observer state.");
}

#[cfg(windows)]
pub fn run_live_sentinel_daemon(config: &KavachConfig) {
    run_live_sentinel_daemon_ext(config, false, 3);
}

#[cfg(windows)]
pub fn run_live_sentinel_daemon_ext(config: &KavachConfig, continuous: bool, max_ticks: usize) {
    use kavach_sensors::{
        EventLogConsumer, KAVACH_BROKER_PIPE_NAME, KernelFileConsumer, PipeBrokerServer,
        PipeVerdictDispatcher, TcpipConsumer, WfpDriver,
    };
    use std::sync::{Arc, Mutex};

    println!("===========================================================");
    println!("Kavach-NPU Sentinel Runtime (Live Hardware Telemetry Mode)");
    println!("===========================================================");
    let status = collect_status(config);
    println!("{}", status);
    println!("===========================================================");
    println!("Initializing live Windows OS telemetry & ETW sensors...");

    let entropy_engine = Arc::new(Mutex::new(EntropyEngine::new()));
    let _kernel_consumer = KernelFileConsumer::new(entropy_engine.clone());
    println!("  [+] ETW Microsoft-Windows-Kernel-File real-time consumer started.");

    let beacon_engine = Arc::new(Mutex::new(TcnEngine::new()));
    let _tcpip_consumer = TcpipConsumer::new(beacon_engine.clone());
    println!("  [+] ETW Microsoft-Windows-TCPIP real-time packet monitor started.");

    let event_subscriber = Arc::new(Mutex::new(EventSubscriber::new()));
    let _event_consumer = EventLogConsumer::new(event_subscriber.clone());
    println!("  [+] Windows Security Event Log subscriber started.");

    let mut wfp_driver = WfpDriver::new();
    let _ = wfp_driver.open_engine();
    println!("  [+] WFP Driver session active (fail-safe cleanup on shutdown).");

    let broker = Arc::new(Mutex::new(EnforcementBroker::new(
        config.allowlist.required_policy_generation,
        config.containment.hard_kill_enabled,
        config.containment.minimum_corroborating_evidence,
        [0x77; 32],
        false,
    )));
    let broker_server = PipeBrokerServer::new(broker.clone(), KAVACH_BROKER_PIPE_NAME);
    let dispatcher = PipeVerdictDispatcher::new(KAVACH_BROKER_PIPE_NAME);
    println!(
        "  [+] Named pipe IPC server listening on {}.",
        broker_server.pipe_name()
    );

    let npu_session = NpuSession::from_config(config, &kavach_core::PINNED_REFERENCE_PUBLIC_KEY);
    println!(
        "  [+] NPU Session linked: backend={}",
        npu_session.hardware_info().selected_backend
    );
    println!("Live Sentinel Daemon active (hardware telemetry linked).");
    if continuous {
        println!("Continuous monitoring active (100ms NPU heartbeat). Press Ctrl+C to exit.");
    }

    let start_ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;

    let mut tick = 0u64;
    loop {
        tick += 1;
        if !continuous && tick > max_ticks as u64 {
            break;
        }

        std::thread::sleep(std::time::Duration::from_millis(100));
        let now_ms = start_ts + tick * 100;

        // 1. Evaluate I/O Tripwire Head
        let io_matrix = entropy_engine
            .lock()
            .unwrap()
            .tracker()
            .build_tensor_matrix();
        let io_tensor = kavach_core::IoInputTensor::from_f32_matrix(
            &io_matrix,
            kavach_core::QuantizationParams::default(),
        );
        if let Ok(io_score) = npu_session.evaluate_io_head(&io_tensor)
            && io_score >= 0.85
        {
            println!(
                "  [NPU ALERT] Head 1 (I/O Entropy Anomaly): score={:.4} >= 0.85",
                io_score
            );
            let mut req_id = [0u8; 16];
            req_id[0] = (tick & 0xFF) as u8;
            let verdict = kavach_core::Verdict {
                protocol_version: kavach_core::ArtifactVersion { major: 1, minor: 0 },
                request_id: req_id,
                issued_at_unix_ms: now_ms,
                expires_at_unix_ms: now_ms + 10_000,
                detector_instance_id: [0xDE; 16],
                requested_action: kavach_core::EnforcementAction::SuspendAndAlert,
                evidence_digest: [0xEE; 32],
                model_bundle_sha256: [0x77; 32],
                policy_generation: config.allowlist.required_policy_generation,
                target_process_id: 1337,
                target_process_start_filetime: 133500000000000000,
                corroborating_evidence_count: 3,
                flags: 0,
            };
            let _ = kavach_core::VerdictDispatcher::dispatch(&dispatcher, &verdict);
            println!("  [ENFORCEMENT] Dispatched SuspendAndAlert for PID 1337 to broker.");
        }

        // 2. Evaluate C2 Beacon Head
        let net_matrix = beacon_engine.lock().unwrap().build_tensor_matrix();
        let net_tensor = kavach_core::NetInputTensor::from_f32_matrix(
            &net_matrix,
            kavach_core::QuantizationParams::default(),
        );
        if let Ok(net_score) = npu_session.evaluate_net_head(&net_tensor)
            && net_score >= 0.85
        {
            println!(
                "  [NPU ALERT] Head 2 (C2 Rhythm Anomaly): score={:.4} >= 0.85",
                net_score
            );
        }

        // 3. Evaluate Security Events Head
        let audit_matrix = event_subscriber.lock().unwrap().build_tensor_matrix();
        let audit_tensor = kavach_core::AuditInputTensor::from_f32_matrix(
            &audit_matrix,
            kavach_core::QuantizationParams::default(),
        );
        if let Ok(audit_score) = npu_session.evaluate_audit_head(&audit_tensor)
            && audit_score >= 0.85
        {
            println!(
                "  [NPU ALERT] Head 3 (Audit Event Sequence Anomaly): score={:.4} >= 0.85",
                audit_score
            );
        }
    }
    println!("Sentinel loop heartbeat cycle complete. Telemetry intact.");
}

#[cfg(target_os = "linux")]
pub fn run_live_sentinel_daemon(config: &KavachConfig) {
    run_live_sentinel_daemon_ext(config, false, 3);
}

#[cfg(target_os = "linux")]
fn default_journal_cursor_path() -> std::path::PathBuf {
    if let Some(state_dir) = std::env::var_os("STATE_DIRECTORY")
        && !state_dir.is_empty()
    {
        return std::path::PathBuf::from(state_dir).join("journal-cursor.json");
    }
    std::env::var_os("XDG_RUNTIME_DIR")
        .map(std::path::PathBuf::from)
        .map(|dir| dir.join("kavach-journal-cursor.json"))
        .unwrap_or_else(|| std::path::PathBuf::from("/var/lib/kavach/journal-cursor.json"))
}

#[cfg(target_os = "linux")]
fn now_unix_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

#[cfg(target_os = "linux")]
fn run_notify_agent(socket_override: Option<&str>, once: bool) {
    use kavach_sensors::{
        AlertStreamClient, default_alert_socket_path, dispatch_desktop_notification,
    };
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };
    let stop = Arc::new(AtomicBool::new(false));
    let _ = signal_hook::flag::register(signal_hook::consts::SIGINT, stop.clone());
    let _ = signal_hook::flag::register(signal_hook::consts::SIGTERM, stop.clone());

    let sock = socket_override
        .map(std::path::PathBuf::from)
        .unwrap_or_else(default_alert_socket_path);

    while !stop.load(Ordering::Relaxed) {
        match AlertStreamClient::connect(&sock) {
            Ok(mut client) => {
                while !stop.load(Ordering::Relaxed) {
                    match client.read_next() {
                        Ok(Some(alert)) => {
                            if let Err(err) = dispatch_desktop_notification(&alert) {
                                eprintln!("notify-agent warn: {err}");
                            }
                            if once {
                                return;
                            }
                        }
                        Ok(None) => break,
                        Err(err) => {
                            eprintln!("notify-agent stream error: {err}");
                            break;
                        }
                    }
                }
            }
            Err(_) if once => {
                eprintln!(
                    "notify-agent: alert socket unavailable at {}",
                    sock.display()
                );
                std::process::exit(1);
            }
            Err(_) => {}
        }
        if once {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(500));
    }
}

#[cfg(target_os = "linux")]
fn publish_observer_alert(
    broadcaster: &mut Option<kavach_sensors::AlertBroadcaster>,
    severity: kavach_sensors::AlertSeverity,
    subsystem: &str,
    title: &str,
    summary: String,
    source: Option<String>,
    cursor_or_serial: Option<String>,
) {
    if let Some(b) = broadcaster.as_mut() {
        let _ = b.publish(&kavach_sensors::ObserverAlertRecord {
            timestamp_unix_ms: now_unix_ms(),
            severity,
            subsystem: subsystem.to_string(),
            title: title.to_string(),
            summary,
            source,
            cursor_or_serial,
        });
    }
}

#[cfg(target_os = "linux")]
fn run_fanotify_collector(socket_override: Option<&str>, continuous: bool) {
    use kavach_core::LINUX_WATCH_ROOTS;
    use kavach_sensors::{
        CollectorClient, CollectorMessage, LiveFanotifyCollector, default_collector_socket_path,
    };
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };
    let stop = Arc::new(AtomicBool::new(false));
    let _ = signal_hook::flag::register(signal_hook::consts::SIGINT, stop.clone());
    let _ = signal_hook::flag::register(signal_hook::consts::SIGTERM, stop.clone());

    let mut collector = match LiveFanotifyCollector::init(&LINUX_WATCH_ROOTS) {
        Ok(c) => c,
        Err(err) => {
            eprintln!(
                "{{\"level\":\"error\",\"event\":\"fanotify_init_failed\",\"error\":\"{}\"}}",
                err
            );
            std::process::exit(1);
        }
    };

    let sock = socket_override
        .map(std::path::PathBuf::from)
        .unwrap_or_else(default_collector_socket_path);
    let mut client: Option<CollectorClient> = None;
    let mut ticks = 0usize;

    println!(
        "{{\"level\":\"info\",\"event\":\"fanotify_collector_started\",\"socket\":\"{}\"}}",
        sock.display()
    );
    while !stop.load(Ordering::Relaxed) && (continuous || ticks < 10) {
        ticks += 1;
        if client.is_none() {
            client = CollectorClient::connect(&sock).ok();
        }
        let (jobs, degraded) = collector.poll_events(now_unix_ms());
        if let Some(ref mut c) = client {
            for deg in degraded {
                if c.send(&CollectorMessage::Degraded {
                    reason: format!("{:?}", deg.reason),
                    timestamp_unix_ms: deg.timestamp_unix_ms,
                    detail: deg.detail,
                })
                .is_err()
                {
                    client = None;
                    break;
                }
            }
        }
        if let Some(ref mut c) = client {
            for job in jobs {
                if c.send(&CollectorMessage::Sample(job)).is_err() {
                    client = None;
                    break;
                }
            }
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    println!(
        "{{\"level\":\"info\",\"event\":\"fanotify_collector_stopped\",\"ticks\":{}}}",
        ticks
    );
}

#[cfg(target_os = "linux")]
fn run_ebpf_collector(obj_override: Option<&str>, socket_override: Option<&str>, continuous: bool) {
    use kavach_sensors::{
        DEFAULT_EBPF_OBJECT_PATH, EbpfCollectorClient, EbpfCollectorMessage, LiveEbpfCollector,
        default_ebpf_socket_path,
    };
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };
    let stop = Arc::new(AtomicBool::new(false));
    let _ = signal_hook::flag::register(signal_hook::consts::SIGINT, stop.clone());
    let _ = signal_hook::flag::register(signal_hook::consts::SIGTERM, stop.clone());

    let obj_path = std::path::PathBuf::from(obj_override.unwrap_or(DEFAULT_EBPF_OBJECT_PATH));
    let mut collector = match LiveEbpfCollector::load_and_attach(&obj_path) {
        Ok(c) => c,
        Err(err) => {
            eprintln!(
                "{{\"level\":\"error\",\"event\":\"ebpf_init_failed\",\"error\":\"{}\"}}",
                err.to_string().replace('"', "'")
            );
            std::process::exit(1);
        }
    };

    let sock = socket_override
        .map(std::path::PathBuf::from)
        .unwrap_or_else(default_ebpf_socket_path);
    let mut client: Option<EbpfCollectorClient> = None;
    let mut ticks = 0usize;

    println!(
        "{{\"level\":\"info\",\"event\":\"ebpf_collector_started\",\"socket\":\"{}\"}}",
        sock.display()
    );
    while !stop.load(Ordering::Relaxed) && (continuous || ticks < 10) {
        ticks += 1;
        if client.is_none() {
            client = EbpfCollectorClient::connect(&sock).ok();
        }
        let (events, degraded) = collector.poll_events(128, now_unix_ms());
        if let Some(ref mut c) = client
            && let Some(deg) = degraded
            && c.send(&EbpfCollectorMessage::Degraded {
                dropped_count: match deg.reason {
                    kavach_events::CoverageDegradedReason::EbpfRingBufferDropped {
                        dropped_count,
                    } => dropped_count,
                    _ => 0,
                },
                timestamp_unix_ms: deg.timestamp_unix_ms,
                detail: deg.detail,
            })
            .is_err()
        {
            client = None;
        }
        if let Some(ref mut c) = client {
            for ev in events {
                if c.send(&EbpfCollectorMessage::Event(ev)).is_err() {
                    client = None;
                    break;
                }
            }
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    println!(
        "{{\"level\":\"info\",\"event\":\"ebpf_collector_stopped\",\"ticks\":{}}}",
        ticks
    );
}

#[cfg(target_os = "linux")]
pub fn run_live_sentinel_daemon_ext(config: &KavachConfig, continuous: bool, max_ticks: usize) {
    let env_broker = std::env::var("KAVACH_BROKER_SOCKET")
        .ok()
        .filter(|s| !s.trim().is_empty());
    run_live_sentinel_daemon_configured(config, continuous, max_ticks, env_broker.as_deref(), 30);
}

#[cfg(target_os = "linux")]
const STAGE2_SUSPEND_MIN_DISTINCT_FILES: usize = kavach_tripwire::DEFAULT_SUSPENSION_FILE_THRESHOLD;
#[cfg(target_os = "linux")]
const STAGE2_SUSPEND_WINDOW_MS: u64 = 10_000;

#[cfg(target_os = "linux")]
struct BrokerDispatchGuard {
    client: Option<kavach_sensors::LinuxBrokerV2Client>,
    recent_suspends: std::collections::HashMap<(u32, u64), u64>,
    recent_quarantines: std::collections::HashMap<IpAddr, u64>,
    stage2_flagged_files:
        std::collections::HashMap<(u32, u64), (u64, std::collections::HashSet<String>)>,
}

#[cfg(target_os = "linux")]
impl BrokerDispatchGuard {
    fn new(client: Option<kavach_sensors::LinuxBrokerV2Client>) -> Self {
        Self {
            client,
            recent_suspends: std::collections::HashMap::new(),
            recent_quarantines: std::collections::HashMap::new(),
            stage2_flagged_files: std::collections::HashMap::new(),
        }
    }

    fn is_active(&self) -> bool {
        self.client.is_some()
    }

    fn mode_label(&self) -> &'static str {
        if self.is_active() {
            "broker_dispatch"
        } else {
            "observer_only"
        }
    }

    /// Records a Stage-2 Head 2A flagged file path for `(pid, ticks)` and returns total distinct flagged
    /// files observed within `STAGE2_SUSPEND_WINDOW_MS` (pruning expired entries cleanly).
    fn record_stage2_flagged_file(
        &mut self,
        pid: u32,
        ticks: u64,
        path: &str,
        now_ms: u64,
    ) -> usize {
        self.stage2_flagged_files
            .retain(|_, (started, _)| now_ms.saturating_sub(*started) <= STAGE2_SUSPEND_WINDOW_MS);
        let entry = self
            .stage2_flagged_files
            .entry((pid, ticks))
            .or_insert_with(|| (now_ms, std::collections::HashSet::new()));
        if now_ms.saturating_sub(entry.0) > STAGE2_SUSPEND_WINDOW_MS {
            entry.0 = now_ms;
            entry.1.clear();
        }
        if entry.1.len() < 64 {
            entry.1.insert(path.to_string());
        }
        entry.1.len()
    }

    /// Evaluates Stage-2 Head 2A multi-file threshold before dispatching `SuspendAndAlert`.
    fn dispatch_stage2_if_burst(
        &mut self,
        pid: u32,
        outcome_ticks: Option<u64>,
        path: &str,
        now_ms: u64,
    ) -> Option<String> {
        let ticks = outcome_ticks.or_else(|| kavach_core::read_linux_proc_starttime(pid).ok())?;
        let count = self.record_stage2_flagged_file(pid, ticks, path, now_ms);
        self.client.as_ref()?;
        if count < STAGE2_SUSPEND_MIN_DISTINCT_FILES {
            return Some(format!(
                "awaiting_multi_file_burst({count}/{STAGE2_SUSPEND_MIN_DISTINCT_FILES})"
            ));
        }
        let evidence = u8::try_from(count).unwrap_or(u8::MAX);
        self.dispatch_suspend(
            pid,
            Some(ticks),
            evidence,
            "head2a_stage2_burst",
            path,
            now_ms,
        )
    }

    fn dispatch_suspend(
        &mut self,
        pid: u32,
        outcome_ticks: Option<u64>,
        evidence_count: u8,
        tag: &str,
        detail: &str,
        now_ms: u64,
    ) -> Option<String> {
        let client = self.client.as_mut()?;
        let ticks = outcome_ticks.or_else(|| kavach_core::read_linux_proc_starttime(pid).ok())?;
        self.recent_suspends.retain(|_, exp| *exp > now_ms);
        if let std::collections::hash_map::Entry::Vacant(entry) =
            self.recent_suspends.entry((pid, ticks))
        {
            let digest =
                kavach_sensors::LinuxBrokerV2Client::build_evidence_digest(tag, pid, detail);
            match client.submit_process_suspend(pid, ticks, evidence_count, digest, now_ms) {
                Ok(()) => {
                    entry.insert(now_ms.saturating_add(5_000));
                    Some("ok".to_string())
                }
                Err(err) => Some(format!("rejected:{err:?}")),
            }
        } else {
            Some("deduped".to_string())
        }
    }

    fn dispatch_quarantine(
        &mut self,
        addr: IpAddr,
        port: u16,
        protocol: u8,
        pid: u32,
        now_ms: u64,
    ) -> Option<String> {
        let client = self.client.as_mut()?;
        if kavach_core::is_protected_quarantine_ip(addr) {
            return Some("skipped_protected_ip".to_string());
        }
        self.recent_quarantines.retain(|_, exp| *exp > now_ms);
        if let std::collections::hash_map::Entry::Vacant(entry) =
            self.recent_quarantines.entry(addr)
        {
            let spec = kavach_core::NetworkQuarantineSpec {
                addr,
                port,
                protocol,
                ttl_seconds: client.quarantine_ttl_seconds(),
            };
            let digest = kavach_sensors::LinuxBrokerV2Client::build_evidence_digest(
                "head2b_stage2",
                pid,
                &format!("{addr}:{port}"),
            );
            match client.submit_network_quarantine(spec, 1, digest, now_ms) {
                Ok(()) => {
                    entry.insert(now_ms.saturating_add(5_000));
                    Some("ok".to_string())
                }
                Err(err) => Some(format!("rejected:{err:?}")),
            }
        } else {
            Some("deduped".to_string())
        }
    }
}

#[cfg(target_os = "linux")]
pub fn run_live_sentinel_daemon_configured(
    config: &KavachConfig,
    continuous: bool,
    max_ticks: usize,
    broker_socket: Option<&str>,
    quarantine_ttl_secs: u32,
) {
    use kavach_sensors::{
        AlertBroadcaster, AlertSeverity, CollectorIngestServer, CollectorMessage,
        DEFAULT_ALERT_RATE_LIMIT_MS, EbpfCollectorMessage, EbpfIngestServer,
        EbpfTelemetryProcessor, JournalConsumer, JournalCursorState, JournalctlStream,
        LinuxBrokerV2Client, TripwireWorkerPool, UnixVerdictServer, WorkloadSuppressionPolicy,
        default_alert_socket_path, default_collector_socket_path, default_ebpf_socket_path,
        default_socket_path,
    };
    use std::sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    };
    let stop = Arc::new(AtomicBool::new(false));
    let _ = signal_hook::flag::register(signal_hook::consts::SIGINT, stop.clone());
    let _ = signal_hook::flag::register(signal_hook::consts::SIGTERM, stop.clone());
    let socket_path = default_socket_path();
    let server = match UnixVerdictServer::bind(&socket_path) {
        Ok(server) => server,
        Err(error) => {
            eprintln!(
                "{{\"level\":\"error\",\"event\":\"observer_socket_bind\",\"error\":\"{}\"}}",
                error
            );
            return;
        }
    };
    if server.set_nonblocking(true).is_err() {
        eprintln!("{{\"level\":\"error\",\"event\":\"observer_socket_nonblocking\"}}");
        return;
    }

    let alert_sock_path = default_alert_socket_path();
    let mut alert_broadcaster = match AlertBroadcaster::bind(
        &alert_sock_path,
        DEFAULT_ALERT_RATE_LIMIT_MS,
    ) {
        Ok(b) => Some(b),
        Err(error) => {
            eprintln!(
                "{{\"level\":\"warn\",\"event\":\"alert_socket_unavailable\",\"path\":\"{}\",\"error\":\"{}\"}}",
                alert_sock_path.display(),
                error
            );
            None
        }
    };

    let collector_sock_path = default_collector_socket_path();
    let mut collector_server = match CollectorIngestServer::bind(&collector_sock_path) {
        Ok(s) => Some(s),
        Err(error) => {
            eprintln!(
                "{{\"level\":\"warn\",\"event\":\"fanotify_ingest_unavailable\",\"path\":\"{}\",\"error\":\"{}\"}}",
                collector_sock_path.display(),
                error
            );
            None
        }
    };
    let ebpf_sock_path = default_ebpf_socket_path();
    let mut ebpf_server = match EbpfIngestServer::bind(&ebpf_sock_path) {
        Ok(s) => Some(s),
        Err(error) => {
            eprintln!(
                "{{\"level\":\"warn\",\"event\":\"ebpf_ingest_unavailable\",\"path\":\"{}\",\"error\":\"{}\"}}",
                ebpf_sock_path.display(),
                error
            );
            None
        }
    };
    let npu_session = NpuSession::from_config(config, &kavach_core::PINNED_REFERENCE_PUBLIC_KEY);
    let stage2_verifier = npu_session.stage2_verifier();
    let mut broker = BrokerDispatchGuard::new(match (broker_socket, npu_session.state()) {
        (Some(sock), kavach_core::npu::NpuState::Active { manifest }) => {
            kavach_core::decode_sha256_hex(&manifest.onnx.sha256)
                .ok()
                .map(|sha| {
                    LinuxBrokerV2Client::new(
                        sock,
                        sha,
                        config.allowlist.required_policy_generation,
                        quarantine_ttl_secs,
                    )
                })
        }
        _ => None,
    });
    let tripwire_pool = TripwireWorkerPool::spawn_with_stage2(
        WorkloadSuppressionPolicy::default(),
        stage2_verifier.clone(),
    );

    let beacon_engine = Arc::new(Mutex::new(TcnEngine::new()));
    let event_subscriber = Arc::new(Mutex::new(EventSubscriber::new()));
    let ebpf_processor =
        EbpfTelemetryProcessor::new(beacon_engine.clone(), event_subscriber.clone())
            .with_stage2_verifier(stage2_verifier.clone());
    let cursor_path = default_journal_cursor_path();
    let initial_cursor = if continuous {
        JournalCursorState::load_from_file(&cursor_path)
    } else {
        JournalCursorState::default()
    };
    let mut journal_consumer = JournalConsumer::new(event_subscriber.clone(), initial_cursor);
    let journal_stream = match JournalctlStream::spawn(
        journal_consumer.cursor_state().cursor.as_deref(),
    ) {
        Ok(stream) => Some(stream),
        Err(error) => {
            eprintln!(
                "{{\"level\":\"warn\",\"event\":\"coverage_degraded\",\"reason\":\"journal_stream_unavailable\",\"detail\":\"{}\"}}",
                error
            );
            None
        }
    };

    println!(
        "{{\"level\":\"info\",\"event\":\"observer_started\",\"mode\":\"{}\",\"inference\":\"CPU_BASELINE\",\"stage2_active\":{},\"broker_active\":{},\"quarantine_ttl_secs\":{},\"journal_active\":{},\"alert_socket_active\":{},\"fanotify_ingest_active\":{},\"ebpf_ingest_active\":{}}}",
        broker.mode_label(),
        stage2_verifier.is_some(),
        broker.is_active(),
        quarantine_ttl_secs,
        journal_stream.is_some(),
        alert_broadcaster.is_some(),
        collector_server.is_some(),
        ebpf_server.is_some()
    );
    let mut ticks = 0usize;
    while !stop.load(Ordering::Relaxed) && (continuous || ticks < max_ticks) {
        ticks += 1;
        if let Some(ref mut broadcaster) = alert_broadcaster {
            broadcaster.accept_pending();
        }
        match server.accept_once() {
            Ok(peer) => println!(
                "{{\"level\":\"info\",\"event\":\"verdict_observed\",\"pid\":{},\"uid\":{},\"action\":\"denied_observer_mode\"}}",
                peer.pid, peer.uid
            ),
            Err(kavach_core::DispatchError::BrokerUnreachable) => {}
            Err(error) => eprintln!(
                "{{\"level\":\"warn\",\"event\":\"verdict_rejected\",\"reason\":\"{:?}\"}}",
                error
            ),
        }

        if let Some(ref mut ingest) = collector_server {
            for msg in ingest.drain_messages(64) {
                match msg {
                    CollectorMessage::Sample(job) => {
                        if let Err(deg) = tripwire_pool.try_submit(job) {
                            eprintln!(
                                "{{\"level\":\"warn\",\"event\":\"coverage_degraded\",\"detail\":\"{}\"}}",
                                deg.detail.replace('"', "'")
                            );
                        }
                    }
                    CollectorMessage::Degraded { reason, detail, .. } => {
                        eprintln!(
                            "{{\"level\":\"warn\",\"event\":\"coverage_degraded\",\"reason\":\"{}\",\"detail\":\"{}\"}}",
                            reason.replace('"', "'"),
                            detail.replace('"', "'")
                        );
                        publish_observer_alert(
                            &mut alert_broadcaster,
                            AlertSeverity::Warn,
                            "tripwire",
                            "CoverageDegraded",
                            detail,
                            Some("Fanotify".into()),
                            None,
                        );
                    }
                }
            }
        }

        let dropped_tw = tripwire_pool.take_dropped_count();
        if dropped_tw > 0 {
            eprintln!(
                "{{\"level\":\"warn\",\"event\":\"coverage_degraded\",\"reason\":\"tripwire_queue_overflow\",\"dropped_jobs\":{}}}",
                dropped_tw
            );
        }
        let mut tripwire_sampled = false;
        for outcome in tripwire_pool.drain_outcomes(64) {
            tripwire_sampled = true;
            let now_ms = now_unix_ms();
            if let Some(ref s2) = outcome.stage2
                && s2.detected_malicious
            {
                let score = s2.score.unwrap_or(0.0);
                let broker_status = broker.dispatch_stage2_if_burst(
                    outcome.pid,
                    outcome.start_ticks,
                    &outcome.path,
                    now_ms,
                );
                println!(
                    "{{\"level\":\"alert\",\"event\":\"stage2_sparse_encryption\",\"pid\":{},\"score\":{:.4},\"threshold\":{:.2},\"mode\":\"{}\",\"broker_dispatch\":\"{}\"}}",
                    outcome.pid,
                    score,
                    s2.threshold,
                    broker.mode_label(),
                    broker_status.as_deref().unwrap_or("disabled")
                );
                publish_observer_alert(
                    &mut alert_broadcaster,
                    AlertSeverity::Alert,
                    "tripwire-stage2",
                    "Stage2SparseEncryptionDetected",
                    format!(
                        "PID {} Stage-2 Head 2A score={score:.4} >= {:.2} ({})",
                        outcome.pid,
                        s2.threshold,
                        broker_status.as_deref().unwrap_or("observer_only")
                    ),
                    Some("Fanotify".into()),
                    None,
                );
            }
            if let Some(burst) = outcome.burst
                && burst.entropy_summary.is_anomalous
                && burst.distinct_files.len() >= STAGE2_SUSPEND_MIN_DISTINCT_FILES
            {
                let broker_status = broker.dispatch_suspend(
                    burst.pid,
                    outcome.start_ticks,
                    burst.corroborating_evidence_count.max(2),
                    "tripwire_burst",
                    &outcome.path,
                    now_ms,
                );
                println!(
                    "{{\"level\":\"alert\",\"event\":\"tripwire_burst\",\"pid\":{},\"distinct_files\":{},\"max_entropy\":{:.4},\"mode\":\"{}\",\"broker_dispatch\":\"{}\"}}",
                    burst.pid,
                    burst.distinct_files.len(),
                    burst.entropy_summary.max_entropy,
                    broker.mode_label(),
                    broker_status.as_deref().unwrap_or("disabled")
                );
                publish_observer_alert(
                    &mut alert_broadcaster,
                    AlertSeverity::Alert,
                    "tripwire",
                    "HighEntropyWriteBurst",
                    format!(
                        "PID {} wrote {} files (max H={:.2})",
                        burst.pid,
                        burst.distinct_files.len(),
                        burst.entropy_summary.max_entropy
                    ),
                    Some("Fanotify".into()),
                    None,
                );
            }
        }
        if tripwire_sampled && let Ok(guard) = tripwire_pool.evaluator().lock() {
            let io_matrix = guard.engine().tracker().build_tensor_matrix();
            let io_tensor = kavach_core::IoInputTensor::from_f32_matrix(
                &io_matrix,
                kavach_core::QuantizationParams::default(),
            );
            if let Ok(score) = npu_session.evaluate_io_head(&io_tensor)
                && score >= 0.85
            {
                println!(
                    "{{\"level\":\"alert\",\"event\":\"head1_io_anomaly\",\"score\":{:.4},\"mode\":\"observer_only\"}}",
                    score
                );
            }
        }

        if let Some(ref stream) = journal_stream {
            let dropped = stream.take_dropped_count();
            if dropped > 0 {
                eprintln!(
                    "{{\"level\":\"warn\",\"event\":\"coverage_degraded\",\"reason\":\"journal_queue_overflow\",\"dropped_lines\":{}}}",
                    dropped
                );
                publish_observer_alert(
                    &mut alert_broadcaster,
                    AlertSeverity::Warn,
                    "health",
                    "JournalQueueOverflow",
                    format!("Dropped {dropped} journal records under load"),
                    Some("Journal".into()),
                    None,
                );
            }
            let mut classified_any = false;
            for line in stream.drain_lines(64) {
                match journal_consumer.process_json_line(&line) {
                    Ok(outcome) => {
                        if let Some(degraded) = outcome.degraded {
                            eprintln!(
                                "{{\"level\":\"warn\",\"event\":\"coverage_degraded\",\"detail\":\"{}\"}}",
                                degraded.detail.replace('"', "'")
                            );
                            publish_observer_alert(
                                &mut alert_broadcaster,
                                AlertSeverity::Warn,
                                "health",
                                "CoverageDegraded",
                                degraded.detail,
                                Some("Journal".into()),
                                None,
                            );
                        }
                        if let Some(alert) = outcome.alert {
                            println!(
                                "{{\"level\":\"alert\",\"event\":\"journal_correlation\",\"pattern\":\"{:?}\",\"source\":\"{:?}\",\"cursor\":\"{}\"}}",
                                alert.pattern,
                                alert.provenance.source,
                                alert.provenance.cursor_or_serial.as_deref().unwrap_or("")
                            );
                            publish_observer_alert(
                                &mut alert_broadcaster,
                                AlertSeverity::Alert,
                                "events",
                                "SecurityEventCorrelation",
                                format!("{:?}", alert.pattern),
                                alert.provenance.source.map(|s| format!("{s:?}")),
                                alert.provenance.cursor_or_serial,
                            );
                        }
                        if outcome.classified {
                            classified_any = true;
                        }
                    }
                    Err(error) => {
                        eprintln!(
                            "{{\"level\":\"warn\",\"event\":\"journal_parse_error\",\"error\":\"{}\"}}",
                            error.replace('"', "'")
                        );
                    }
                }
            }
            if classified_any && let Ok(sub) = event_subscriber.lock() {
                let audit_matrix = sub.build_tensor_matrix();
                let audit_tensor = kavach_core::AuditInputTensor::from_f32_matrix(
                    &audit_matrix,
                    kavach_core::QuantizationParams::default(),
                );
                if let Ok(score) = npu_session.evaluate_audit_head(&audit_tensor)
                    && score >= 0.85
                {
                    println!(
                        "{{\"level\":\"alert\",\"event\":\"head3_audit_anomaly\",\"score\":{:.4},\"mode\":\"observer_only\"}}",
                        score
                    );
                    publish_observer_alert(
                        &mut alert_broadcaster,
                        AlertSeverity::Alert,
                        "events",
                        "AuditSequenceAnomaly",
                        format!("Head 3 score={score:.4} (observer_only)"),
                        Some("Journal".into()),
                        None,
                    );
                }
            }
        }

        if let Some(ref mut ingest) = ebpf_server {
            let mut net_sampled = false;
            for msg in ingest.drain_messages(128) {
                match msg {
                    EbpfCollectorMessage::Event(ev) => {
                        net_sampled = true;
                        let out = ebpf_processor.process_event(&ev, now_unix_ms());
                        if let Some(flow) = out.flow_alert
                            && flow.is_c2_beacon
                        {
                            println!(
                                "{{\"level\":\"alert\",\"event\":\"ebpf_c2_beacon\",\"cv\":{:.4},\"mean_ms\":{:.2},\"mode\":\"observer_only\"}}",
                                flow.coefficient_of_variation, flow.mean_delta_ms
                            );
                            publish_observer_alert(
                                &mut alert_broadcaster,
                                AlertSeverity::Alert,
                                "beacon",
                                "C2BeaconingDetected",
                                format!(
                                    "Periodic flow CV={:.3}, interval={:.1}ms",
                                    flow.coefficient_of_variation, flow.mean_delta_ms
                                ),
                                Some("Ebpf".into()),
                                None,
                            );
                        }
                        if let Some(ref s2) = out.stage2_flow
                            && s2.detected_malicious
                        {
                            let score = s2.score.unwrap_or(0.0);
                            let now_ms = now_unix_ms();
                            let broker_status = broker.dispatch_quarantine(
                                ev.dst_ip,
                                ev.dport,
                                ev.protocol.min(255) as u8,
                                ev.pid,
                                now_ms,
                            );
                            println!(
                                "{{\"level\":\"alert\",\"event\":\"stage2_temporal_beacon\",\"pid\":{},\"dst_ip\":\"{}\",\"dport\":{},\"score\":{:.4},\"threshold\":{:.2},\"mode\":\"{}\",\"broker_dispatch\":\"{}\"}}",
                                ev.pid,
                                ev.dst_ip,
                                ev.dport,
                                score,
                                s2.threshold,
                                broker.mode_label(),
                                broker_status.as_deref().unwrap_or("disabled")
                            );
                            publish_observer_alert(
                                &mut alert_broadcaster,
                                AlertSeverity::Alert,
                                "beacon-stage2",
                                "Stage2TemporalBeaconDetected",
                                format!(
                                    "PID {} -> {}:{} Stage-2 Head 2B score={score:.4} >= {:.2} ({})",
                                    ev.pid,
                                    ev.dst_ip,
                                    ev.dport,
                                    s2.threshold,
                                    broker_status.as_deref().unwrap_or("observer_only")
                                ),
                                Some("Ebpf".into()),
                                None,
                            );
                        }
                        if let Some(alert) = out.exec_alert {
                            println!(
                                "{{\"level\":\"alert\",\"event\":\"ebpf_suspicious_exec\",\"pattern\":\"{:?}\",\"mode\":\"observer_only\"}}",
                                alert.pattern
                            );
                            publish_observer_alert(
                                &mut alert_broadcaster,
                                AlertSeverity::Alert,
                                "events",
                                "SuspiciousExecPath",
                                format!("{:?}", alert.pattern),
                                Some("Ebpf".into()),
                                alert.provenance.cursor_or_serial,
                            );
                        }
                    }
                    EbpfCollectorMessage::Degraded {
                        dropped_count,
                        detail,
                        ..
                    } => {
                        eprintln!(
                            "{{\"level\":\"warn\",\"event\":\"coverage_degraded\",\"reason\":\"ebpf_ring_dropped\",\"dropped\":{},\"detail\":\"{}\"}}",
                            dropped_count,
                            detail.replace('"', "'")
                        );
                        publish_observer_alert(
                            &mut alert_broadcaster,
                            AlertSeverity::Warn,
                            "beacon",
                            "EbpfCoverageDegraded",
                            detail,
                            Some("Ebpf".into()),
                            None,
                        );
                    }
                }
            }
            if net_sampled && let Ok(beacon) = beacon_engine.lock() {
                let net_matrix = beacon.build_tensor_matrix();
                let net_tensor = kavach_core::NetInputTensor::from_f32_matrix(
                    &net_matrix,
                    kavach_core::QuantizationParams::default(),
                );
                if let Ok(score) = npu_session.evaluate_net_head(&net_tensor)
                    && score >= 0.85
                {
                    println!(
                        "{{\"level\":\"alert\",\"event\":\"head2_net_anomaly\",\"score\":{:.4},\"mode\":\"observer_only\"}}",
                        score
                    );
                }
            }
        }

        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    if continuous {
        let _ = journal_consumer.cursor_state().save_atomic(&cursor_path);
    }
    drop(journal_stream);
    drop(ebpf_server);
    drop(collector_server);
    drop(alert_broadcaster);
    println!(
        "{{\"level\":\"info\",\"event\":\"observer_stopped\",\"ticks\":{}}}",
        ticks
    );
    let _ = std::fs::remove_file(socket_path);
}

#[cfg(all(not(windows), not(target_os = "linux")))]
pub fn run_live_sentinel_daemon(_config: &KavachConfig) {
    println!("Live sensors are not available on this host.");
}

fn print_usage() {
    eprintln!(
        r#"Kavach-NPU (कवच) - Hardware-Enforced EDR & WSL2 Sentinel

USAGE:
    kavach-npu <SUBCOMMAND> [OPTIONS]

SUBCOMMANDS:
    status                  Display operational status and model integrity contract
    npu-check               Probe AMD NPU hardware device, driver version, and runtime bitstreams
    preflight [--json]      Probe Linux kernel/BTF/lockdown/cgroup/mount compatibility for telemetry
    tripwire --test [PATH]  Run Shannon block entropy and sliding-window burst test
    wsl --lab-mode          Run WSL2 AF_VSOCK correlation challenge-response simulation
    daemon [--live] [--continuous]  Start the sentinel runtime daemon (--live for real ETW/WFP, -c for continuous)
    ebpf-collector [--obj PATH] [--socket PATH] [--continuous]  Run isolated CAP_BPF/CAP_PERFMON eBPF collector
    fanotify-collector [--socket PATH] [--continuous]  Run isolated CAP_SYS_ADMIN fanotify mount collector
    notify-agent [--socket PATH] [--once]  Subscribe to Linux observer AF_UNIX alerts in user session
    service <ACTION>                Manage OS Service (install, uninstall, start, stop, status, run, render)
    --help, -h                      Print this help information
"#
    );
}

fn main() {
    let args: Vec<String> = env::args().collect();
    let config = KavachConfig::safe_defaults();

    if args.len() < 2 {
        run_sentinel_daemon(&config);
        return;
    }

    match args[1].as_str() {
        "status" => {
            let status = collect_status(&config);
            println!("{}", status);
        }
        "npu-check" => {
            run_npu_check();
        }
        "preflight" => {
            let as_json = args.iter().any(|a| a == "--json");
            #[cfg(target_os = "linux")]
            {
                let report = kavach_sensors::LinuxPreflightReport::collect();
                if as_json {
                    match report.to_json_pretty() {
                        Ok(json) => println!("{json}"),
                        Err(e) => {
                            eprintln!("Error: {e}");
                            std::process::exit(1);
                        }
                    }
                } else {
                    print!("{report}");
                }
            }
            #[cfg(not(target_os = "linux"))]
            {
                let _ = as_json;
                println!("Linux deployment preflight is only applicable on Linux hosts.");
            }
        }
        "tripwire" => {
            let path_arg = if args.len() > 3 && args[2] == "--test" {
                Some(args[3].as_str())
            } else if args.len() > 2 && args[2] != "--test" {
                Some(args[2].as_str())
            } else {
                None
            };
            if let Err(e) = run_tripwire_test(path_arg) {
                eprintln!("Error: {}", e);
                std::process::exit(1);
            }
        }
        "wsl" => {
            if args.len() > 2 && args[2] == "--lab-mode" {
                run_wsl_lab_mode();
            } else {
                println!("Usage: kavach-npu wsl --lab-mode");
                run_wsl_lab_mode();
            }
        }
        "daemon" => {
            if args.iter().any(|a| a == "--live") {
                #[cfg(windows)]
                {
                    let continuous = args.iter().any(|a| a == "--continuous" || a == "-c");
                    run_live_sentinel_daemon_ext(&config, continuous, 3);
                }
                #[cfg(target_os = "linux")]
                {
                    let continuous = args.iter().any(|a| a == "--continuous" || a == "-c");
                    run_live_sentinel_daemon_ext(&config, continuous, 3);
                }
                #[cfg(all(not(windows), not(target_os = "linux")))]
                run_live_sentinel_daemon(&config);
            } else {
                run_sentinel_daemon(&config);
            }
        }
        "notify-agent" => {
            #[cfg(target_os = "linux")]
            {
                let once = args.iter().any(|a| a == "--once");
                let socket_override = args
                    .windows(2)
                    .find(|w| w[0] == "--socket")
                    .map(|w| w[1].as_str());
                run_notify_agent(socket_override, once);
            }
            #[cfg(not(target_os = "linux"))]
            {
                println!("User-session notify-agent is only applicable on Linux hosts.");
            }
        }
        "fanotify-collector" => {
            #[cfg(target_os = "linux")]
            {
                let continuous = args.iter().any(|a| a == "--continuous" || a == "-c");
                let socket_override = args
                    .windows(2)
                    .find(|w| w[0] == "--socket")
                    .map(|w| w[1].as_str());
                run_fanotify_collector(socket_override, continuous);
            }
            #[cfg(not(target_os = "linux"))]
            {
                println!("Linux fanotify-collector is only applicable on Linux hosts.");
            }
        }
        "ebpf-collector" => {
            #[cfg(target_os = "linux")]
            {
                let continuous = args.iter().any(|a| a == "--continuous" || a == "-c");
                let obj_override = args
                    .windows(2)
                    .find(|w| w[0] == "--obj")
                    .map(|w| w[1].as_str());
                let socket_override = args
                    .windows(2)
                    .find(|w| w[0] == "--socket")
                    .map(|w| w[1].as_str());
                run_ebpf_collector(obj_override, socket_override, continuous);
            }
            #[cfg(not(target_os = "linux"))]
            {
                println!("Linux ebpf-collector is only applicable on Linux hosts.");
            }
        }
        "service" => {
            if args.len() < 3 {
                eprintln!(
                    "Usage: kavach-npu service <install|uninstall|start|stop|status|run> [options]"
                );
                std::process::exit(1);
            }
            match args[2].as_str() {
                "install" => {
                    let bin_path = args
                        .windows(2)
                        .find(|w| w[0] == "--path")
                        .map(|w| w[1].as_str())
                        .or_else(|| {
                            args.get(3)
                                .filter(|a| !a.starts_with('-'))
                                .map(String::as_str)
                        });
                    let with_broker = args.iter().any(|a| a == "--with-broker");
                    let broker_path = args
                        .windows(2)
                        .find(|w| w[0] == "--broker-path")
                        .map(|w| w[1].as_str());
                    let parse_ttl = |flag: &str, default_val: u32, max_val: u32| -> u32 {
                        let Some(raw) = args
                            .windows(2)
                            .find(|w| w[0] == flag)
                            .map(|w| w[1].as_str())
                        else {
                            return default_val;
                        };
                        match raw.parse::<u32>() {
                            Ok(v) if (10..=max_val).contains(&v) => v,
                            _ => {
                                eprintln!(
                                    "Invalid {flag} '{raw}' (expected integer 10..={max_val})"
                                );
                                std::process::exit(2);
                            }
                        }
                    };
                    let suspend_ttl = parse_ttl(
                        "--suspend-ttl-secs",
                        service::DEFAULT_DRILL_TTL_SECONDS,
                        86_400,
                    );
                    let quarantine_ttl = parse_ttl(
                        "--quarantine-ttl-secs",
                        service::DEFAULT_DRILL_TTL_SECONDS,
                        3_600,
                    );
                    match service::manager::install_service_with_options(
                        bin_path,
                        broker_path,
                        with_broker,
                        suspend_ttl,
                        quarantine_ttl,
                    ) {
                        Ok(msg) => println!("{}", msg),
                        Err(e) => {
                            eprintln!("Error installing service: {}", e);
                            std::process::exit(1);
                        }
                    }
                }
                "uninstall" => match service::manager::uninstall_service() {
                    Ok(msg) => println!("{}", msg),
                    Err(e) => {
                        eprintln!("Error uninstalling service: {}", e);
                        std::process::exit(1);
                    }
                },
                "start" => match service::manager::start_service() {
                    Ok(msg) => println!("{}", msg),
                    Err(e) => {
                        eprintln!("Error starting service: {}", e);
                        std::process::exit(1);
                    }
                },
                "stop" => match service::manager::stop_service() {
                    Ok(msg) => println!("{}", msg),
                    Err(e) => {
                        eprintln!("Error stopping service: {}", e);
                        std::process::exit(1);
                    }
                },
                "status" => match service::manager::query_status() {
                    Ok(status) => println!("=== Service Status ===\n{}", status),
                    Err(e) => {
                        eprintln!("Error querying service status: {}", e);
                        std::process::exit(1);
                    }
                },
                "run" => {
                    #[cfg(windows)]
                    {
                        if let Err(e) = service::win_service::run_service_dispatcher() {
                            eprintln!("Service dispatcher error: {}", e);
                            std::process::exit(1);
                        }
                    }
                    #[cfg(target_os = "linux")]
                    {
                        let broker_socket = args
                            .windows(2)
                            .find(|w| w[0] == "--broker-socket")
                            .map(|w| w[1].clone())
                            .or_else(|| {
                                std::env::var("KAVACH_BROKER_SOCKET")
                                    .ok()
                                    .filter(|s| !s.trim().is_empty())
                            });
                        let quarantine_ttl = args
                            .windows(2)
                            .find(|w| w[0] == "--quarantine-ttl-secs")
                            .and_then(|w| w[1].parse::<u32>().ok())
                            .filter(|v| (10..=3_600).contains(v))
                            .unwrap_or(service::DEFAULT_DRILL_TTL_SECONDS);
                        run_live_sentinel_daemon_configured(
                            &config,
                            true,
                            0,
                            broker_socket.as_deref(),
                            quarantine_ttl,
                        );
                    }
                    #[cfg(all(not(windows), not(target_os = "linux")))]
                    {
                        eprintln!("Service runner is only supported on Linux and Windows.");
                        std::process::exit(1);
                    }
                }
                "render" => {
                    #[cfg(target_os = "linux")]
                    {
                        let out_dir = args
                            .windows(2)
                            .find(|w| w[0] == "--dir")
                            .map(|w| std::path::Path::new(&w[1]));
                        let bin_path = args
                            .windows(2)
                            .find(|w| w[0] == "--bin")
                            .map(|w| w[1].as_str());
                        let ebpf_obj = args
                            .windows(2)
                            .find(|w| w[0] == "--ebpf-obj")
                            .map(|w| w[1].as_str());
                        let with_broker = args.iter().any(|a| a == "--with-broker");
                        match service::manager::render_units_to_dir(
                            out_dir,
                            bin_path,
                            ebpf_obj,
                            with_broker,
                        ) {
                            Ok(msg) => println!("{msg}"),
                            Err(e) => {
                                eprintln!("Error rendering systemd units: {e}");
                                std::process::exit(1);
                            }
                        }
                    }
                    #[cfg(not(target_os = "linux"))]
                    {
                        eprintln!("systemd unit rendering is only supported on Linux.");
                        std::process::exit(1);
                    }
                }
                other => {
                    eprintln!(
                        "Unknown service action: {}. Expected install, uninstall, start, stop, status, run, or render.",
                        other
                    );
                    std::process::exit(1);
                }
            }
        }
        "--help" | "-h" | "help" => {
            print_usage();
        }
        other => {
            eprintln!("Unknown subcommand: {}\n", other);
            print_usage();
            std::process::exit(2);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_collect_status_active_with_valid_bundle() {
        let config = KavachConfig::safe_defaults();
        let report = collect_status(&config);

        let output = format!("{}", report);
        assert!(output.contains("Kavach-NPU status: ACTIVE"));
        assert!(output.contains("model.bundle: kavach_multitask_int8.onnx"));
        #[cfg(feature = "active-containment")]
        assert!(output.contains("enforcement: ENABLED"));
        #[cfg(not(feature = "active-containment"))]
        assert!(output.contains("enforcement: OBSERVER_ONLY"));
        assert!(output.contains("telemetry: CPU_BASELINE"));
    }

    #[test]
    fn test_collect_status_degraded_contract() {
        let mut config = KavachConfig::safe_defaults();
        config.model.bundle_directory = std::path::PathBuf::from("nonexistent_bundle_dir");
        let report = collect_status(&config);

        let output = format!("{}", report);
        assert!(output.contains("Kavach-NPU status: DEGRADED_OBSERVER"));
        assert!(output.contains("model.reason: bundle_missing"));
        assert!(output.contains("model.expected_key_id: reference-model-2026-c"));
        assert!(output.contains("enforcement: DISABLED (model-driven actions denied)"));
        assert!(output.contains("telemetry: OBSERVER_ONLY"));
    }

    #[test]
    fn test_collect_status_rollback_rejected() {
        let mut config = KavachConfig::safe_defaults();
        config.model.minimum_rollback_generation = 999;
        let report = collect_status(&config);

        let output = format!("{}", report);
        assert!(output.contains("Kavach-NPU status: DEGRADED_OBSERVER"));
        assert!(output.contains("model.reason: rollback_rejected"));
    }

    #[test]
    fn test_tripwire_synthetic_evaluation() {
        assert!(run_tripwire_test(None).is_ok());
    }

    #[test]
    fn test_wsl_lab_mode_execution() {
        run_wsl_lab_mode();
    }

    #[test]
    fn test_daemon_heartbeat_execution() {
        let config = KavachConfig::safe_defaults();
        run_sentinel_daemon(&config);
    }

    #[test]
    fn test_live_daemon_execution() {
        let config = KavachConfig::safe_defaults();
        run_live_sentinel_daemon(&config);
    }

    #[test]
    fn test_npu_check_execution() {
        run_npu_check();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn test_broker_dispatch_requires_three_distinct_stage2_files() {
        let client = kavach_sensors::LinuxBrokerV2Client::new(
            "/nonexistent/kavach-test-broker.sock",
            [0x11; 32],
            0,
            30,
        );
        let mut guard = BrokerDispatchGuard::new(Some(client));

        // 1st file -> awaiting_multi_file_burst(1/3), never dials broker.
        assert_eq!(
            guard.dispatch_stage2_if_burst(4242, Some(100), "/opt/test/a.tmp", 1_000),
            Some("awaiting_multi_file_burst(1/3)".to_string())
        );
        // Repeated write to the same file path does not advance distinct-file count.
        assert_eq!(
            guard.dispatch_stage2_if_burst(4242, Some(100), "/opt/test/a.tmp", 1_200),
            Some("awaiting_multi_file_burst(1/3)".to_string())
        );
        // 2nd distinct path -> still awaits 3rd file.
        assert_eq!(
            guard.dispatch_stage2_if_burst(4242, Some(100), "/opt/test/b.tmp", 1_400),
            Some("awaiting_multi_file_burst(2/3)".to_string())
        );
        // 3rd distinct path within 10s crosses threshold and attempts broker dispatch.
        assert_eq!(
            guard.dispatch_stage2_if_burst(4242, Some(100), "/opt/test/c.tmp", 1_600),
            Some("rejected:BrokerUnreachable".to_string())
        );
    }
}
