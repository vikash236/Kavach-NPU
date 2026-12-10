//! Phase 3 Checkpoint 3A isolated lab corpus contract and production collector recorder.
//!
//! Consumes live `fanotify` (`CollectorIngestServer`) and `raw_tp/tcp_probe` (`EbpfIngestServer`)
//! streams strictly scoped to an isolated `--internal` container bridge subnet and lab scratch
//! mount, enforcing session-level Train/Validation/Test separation before writing any corpus JSON.

use crate::dataset::{
    DataSplit, HEAD2B_SEQ_STEPS, HEAD2B_STEP_FEATURES, validate_no_source_leakage,
};
use crate::features::{HEAD2A_FEATURE_DIM, extract_head2a_features};
use kavach_core::stage2::shannon_entropy_bits;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashSet};
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};

/// Schema identifier for Phase 3 Checkpoint 3A isolated lab traces.
pub const PHASE3_LAB_SCHEMA_V1: &str = "kavach-phase3-lab-v1";

/// Machine-checked proof that the capture bridge rejected external egress before any trace ran.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Phase3IsolationProof {
    pub network_name: String,
    pub subnet: String,
    pub probe_target: String,
    pub egress_blocked: bool,
    pub observed_error: String,
}

/// Captured Head 2A file-write feature vector tagged to one isolated session.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Phase3Head2ASample {
    pub sample_id: String,
    pub session_id: String,
    pub scenario: String,
    pub split: DataSplit,
    pub is_malicious: bool,
    pub is_benign_high_entropy: bool,
    pub raw_shannon_entropy: f64,
    pub payload_len: usize,
    pub features: Vec<f32>,
}

/// Captured Head 2B `[64, 16]` temporal window extracted via production `Stage2FlowHistory`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Phase3Head2BSample {
    pub sample_id: String,
    pub session_id: String,
    pub scenario: String,
    pub split: DataSplit,
    pub is_malicious: bool,
    pub mean_dt_s: f32,
    pub mean_cv: f32,
    pub would_escalate: bool,
    pub steps: Vec<[f32; HEAD2B_STEP_FEATURES]>,
}

/// Target vs. observed summary statistics per isolated session/scenario.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Phase3SessionSummary {
    pub session_id: String,
    pub scenario: String,
    pub split: DataSplit,
    pub head: String,
    pub is_malicious: bool,
    pub is_benign_high_entropy: bool,
    pub sample_count: usize,
    pub escalated_count: usize,
    pub raw_shannon_min: Option<f64>,
    pub raw_shannon_max: Option<f64>,
    pub mean_dt_ms_min: Option<f32>,
    pub mean_dt_ms_max: Option<f32>,
    pub mean_cv_min: Option<f32>,
    pub mean_cv_max: Option<f32>,
}

/// Canonical Phase 3A isolated capture corpus (does not train or sign model weights).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Phase3LabCorpusV1 {
    pub schema_version: String,
    pub captured_date_utc: String,
    pub isolation_proof: Phase3IsolationProof,
    pub sessions: Vec<Phase3SessionSummary>,
    pub head2a_samples: Vec<Phase3Head2ASample>,
    pub head2b_samples: Vec<Phase3Head2BSample>,
    pub payload_sha256: String,
}

/// Session descriptor registered via control socket while an isolated container session executes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActiveLabSessionSpec {
    pub session_id: String,
    pub scenario: String,
    pub split: DataSplit,
    pub head: String,
    pub is_malicious: bool,
    pub is_benign_high_entropy: bool,
    pub watch_subdir: Option<PathBuf>,
}

/// Control-plane message framing sent over `--control-sock` from `phase3_capture_lab.sh`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum LabControlCommand {
    IsolationProof {
        network_name: String,
        subnet: String,
        probe_target: String,
        egress_blocked: bool,
        observed_error: String,
    },
    BeginSession {
        session_id: String,
        scenario: String,
        split: DataSplit,
        head: String,
        is_malicious: bool,
        is_benign_high_entropy: bool,
        watch_subdir: Option<String>,
    },
    EndSession {
        session_id: String,
    },
    Finish,
}

/// Parses an IPv4 CIDR string (`"172.30.0.0/24"`) into `(network_u32, mask_u32)`.
pub fn parse_ipv4_cidr(cidr: &str) -> Result<(u32, u32), String> {
    let (ip_str, prefix_str) = cidr
        .split_once('/')
        .ok_or_else(|| format!("invalid CIDR '{cidr}': expected a.b.c.d/prefix"))?;
    let ip: Ipv4Addr = ip_str
        .parse()
        .map_err(|e| format!("invalid IPv4 in CIDR '{cidr}': {e}"))?;
    let prefix: u32 = prefix_str
        .parse()
        .map_err(|e| format!("invalid prefix length in '{cidr}': {e}"))?;
    if prefix > 32 {
        return Err(format!("invalid IPv4 prefix length {prefix} > 32"));
    }
    let mask = if prefix == 0 {
        0u32
    } else {
        !0u32 << (32 - prefix)
    };
    Ok((u32::from(ip) & mask, mask))
}

/// Returns `true` when both `src` and `dst` are IPv4 addresses inside `(net_u32, mask_u32)`.
pub fn flow_within_ipv4_cidr(src: IpAddr, dst: IpAddr, net_u32: u32, mask_u32: u32) -> bool {
    match (src, dst) {
        (IpAddr::V4(s), IpAddr::V4(d)) => {
            (u32::from(s) & mask_u32) == net_u32 && (u32::from(d) & mask_u32) == net_u32
        }
        _ => false,
    }
}

/// Stateful accumulator validating isolation proof, session boundaries, and sample counts.
pub struct Phase3CorpusBuilder {
    isolation_proof: Option<Phase3IsolationProof>,
    active_session: Option<ActiveLabSessionSpec>,
    seen_session_ids: HashSet<String>,
    sessions: BTreeMap<String, Phase3SessionSummary>,
    head2a_samples: Vec<Phase3Head2ASample>,
    head2b_samples: Vec<Phase3Head2BSample>,
    seen_head2a_paths: HashSet<String>,
}

impl Default for Phase3CorpusBuilder {
    fn default() -> Self {
        Self::new()
    }
}

impl Phase3CorpusBuilder {
    pub fn new() -> Self {
        Self {
            isolation_proof: None,
            active_session: None,
            seen_session_ids: HashSet::new(),
            sessions: BTreeMap::new(),
            head2a_samples: Vec::new(),
            head2b_samples: Vec::new(),
            seen_head2a_paths: HashSet::new(),
        }
    }

    pub fn set_isolation_proof(&mut self, proof: Phase3IsolationProof) -> Result<(), String> {
        if !proof.egress_blocked {
            return Err("refusing Phase 3 capture: isolation proof did not block egress".into());
        }
        self.isolation_proof = Some(proof);
        Ok(())
    }

    pub fn begin_session(&mut self, spec: ActiveLabSessionSpec) -> Result<(), String> {
        if self.active_session.is_some() {
            return Err("cannot begin_session while another session is active".into());
        }
        if !self.seen_session_ids.insert(spec.session_id.clone()) {
            return Err(format!("duplicate session_id '{}'", spec.session_id));
        }
        if spec.head != "head2a" && spec.head != "head2b" {
            return Err(format!("invalid session head '{}'", spec.head));
        }
        self.sessions.insert(
            spec.session_id.clone(),
            Phase3SessionSummary {
                session_id: spec.session_id.clone(),
                scenario: spec.scenario.clone(),
                split: spec.split,
                head: spec.head.clone(),
                is_malicious: spec.is_malicious,
                is_benign_high_entropy: spec.is_benign_high_entropy,
                sample_count: 0,
                escalated_count: 0,
                raw_shannon_min: None,
                raw_shannon_max: None,
                mean_dt_ms_min: None,
                mean_dt_ms_max: None,
                mean_cv_min: None,
                mean_cv_max: None,
            },
        );
        self.active_session = Some(spec);
        Ok(())
    }

    pub fn end_session(&mut self, session_id: &str) -> Result<usize, String> {
        let Some(active) = self.active_session.take() else {
            return Err(format!("no active session to end '{session_id}'"));
        };
        if active.session_id != session_id {
            return Err(format!(
                "active session mismatch: got '{session_id}', active '{}'",
                active.session_id
            ));
        }
        Ok(self
            .sessions
            .get(session_id)
            .map(|s| s.sample_count)
            .unwrap_or(0))
    }

    /// Records a file sample strictly if a `head2a` session is active and `path` sits inside `watch_subdir`.
    pub fn record_head2a_payload(&mut self, path: &Path, payload: &[u8]) -> bool {
        let Some(ref active) = self.active_session else {
            return false;
        };
        if active.head != "head2a" || payload.len() < 512 {
            return false;
        }
        let Some(ref watch_subdir) = active.watch_subdir else {
            return false;
        };
        if !path.starts_with(watch_subdir) {
            return false;
        }
        let path_key = path.to_string_lossy().into_owned();
        if !self.seen_head2a_paths.insert(path_key) {
            return false;
        }

        let shannon = shannon_entropy_bits(payload);
        let feat = extract_head2a_features(payload);
        debug_assert_eq!(feat.len(), HEAD2A_FEATURE_DIM);

        let summary = self
            .sessions
            .get_mut(&active.session_id)
            .expect("session summary initialized");
        let idx = summary.sample_count;
        summary.sample_count += 1;
        summary.raw_shannon_min = Some(summary.raw_shannon_min.map_or(shannon, |v| v.min(shannon)));
        summary.raw_shannon_max = Some(summary.raw_shannon_max.map_or(shannon, |v| v.max(shannon)));

        self.head2a_samples.push(Phase3Head2ASample {
            sample_id: format!("{}-{idx}", active.session_id),
            session_id: active.session_id.clone(),
            scenario: active.scenario.clone(),
            split: active.split,
            is_malicious: active.is_malicious,
            is_benign_high_entropy: active.is_benign_high_entropy,
            raw_shannon_entropy: shannon,
            payload_len: payload.len(),
            features: feat.to_vec(),
        });
        true
    }

    /// Records a `[64, 16]` temporal window strictly if a `head2b` session is active.
    pub fn record_head2b_window(
        &mut self,
        steps: &[[f32; HEAD2B_STEP_FEATURES]; HEAD2B_SEQ_STEPS],
        mean_dt_s: f32,
        mean_cv: f32,
        would_escalate: bool,
    ) -> bool {
        let Some(ref active) = self.active_session else {
            return false;
        };
        if active.head != "head2b" {
            return false;
        }

        let dt_ms = mean_dt_s * 1000.0;
        let summary = self
            .sessions
            .get_mut(&active.session_id)
            .expect("session summary initialized");
        let idx = summary.sample_count;
        summary.sample_count += 1;
        if would_escalate {
            summary.escalated_count += 1;
        }
        summary.mean_dt_ms_min = Some(summary.mean_dt_ms_min.map_or(dt_ms, |v| v.min(dt_ms)));
        summary.mean_dt_ms_max = Some(summary.mean_dt_ms_max.map_or(dt_ms, |v| v.max(dt_ms)));
        summary.mean_cv_min = Some(summary.mean_cv_min.map_or(mean_cv, |v| v.min(mean_cv)));
        summary.mean_cv_max = Some(summary.mean_cv_max.map_or(mean_cv, |v| v.max(mean_cv)));

        self.head2b_samples.push(Phase3Head2BSample {
            sample_id: format!("{}-{idx}", active.session_id),
            session_id: active.session_id.clone(),
            scenario: active.scenario.clone(),
            split: active.split,
            is_malicious: active.is_malicious,
            mean_dt_s,
            mean_cv,
            would_escalate,
            steps: steps.to_vec(),
        });
        true
    }

    /// Finalizes corpus after enforcing isolation proof and session-level split leakage checks.
    pub fn finalize(self, captured_date_utc: String) -> Result<Phase3LabCorpusV1, String> {
        if self.active_session.is_some() {
            return Err("cannot finalize corpus while a session is still open".into());
        }
        let isolation_proof = self
            .isolation_proof
            .ok_or_else(|| "missing verified isolation_proof".to_string())?;
        if !isolation_proof.egress_blocked {
            return Err("isolation_proof reports egress was not blocked".into());
        }

        // Session-level leakage validation (every container run/session stays in one split only).
        validate_no_source_leakage(
            self.head2a_samples
                .iter()
                .map(|s| (s.session_id.as_str(), s.split)),
        )?;
        validate_no_source_leakage(
            self.head2b_samples
                .iter()
                .map(|s| (s.session_id.as_str(), s.split)),
        )?;

        let mut corpus = Phase3LabCorpusV1 {
            schema_version: PHASE3_LAB_SCHEMA_V1.to_string(),
            captured_date_utc,
            isolation_proof,
            sessions: self.sessions.into_values().collect(),
            head2a_samples: self.head2a_samples,
            head2b_samples: self.head2b_samples,
            payload_sha256: String::new(),
        };
        let raw = serde_json::to_vec(&corpus)
            .map_err(|e| format!("failed serializing Phase 3 lab corpus: {e}"))?;
        corpus.payload_sha256 = hex::encode(Sha256::digest(&raw));
        Ok(corpus)
    }
}

/// Live Linux ingest server collecting real `fanotify` and `raw_tp/tcp_probe` streams per session.
#[cfg(target_os = "linux")]
pub fn run_phase3_lab_daemon(
    ebpf_sock: &Path,
    fanotify_sock: &Path,
    control_sock: &Path,
    lab_subnet_cidr: &str,
    out_path: &Path,
) -> Result<Phase3LabCorpusV1, String> {
    use kavach_sensors::{
        CollectorIngestServer, CollectorMessage, EbpfCollectorMessage, EbpfIngestServer,
        LabFlowWindowTracker,
    };
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::net::UnixListener;
    use std::time::{Duration, Instant};

    let (net_u32, mask_u32) = parse_ipv4_cidr(lab_subnet_cidr)?;
    let _ = std::fs::remove_file(control_sock);
    if let Some(parent) = control_sock.parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("mkdir {}: {e}", parent.display()))?;
    }
    let ctrl_listener = UnixListener::bind(control_sock)
        .map_err(|e| format!("bind {}: {e}", control_sock.display()))?;
    ctrl_listener
        .set_nonblocking(true)
        .map_err(|e| format!("set_nonblocking ctrl: {e}"))?;

    let mut ebpf_server = EbpfIngestServer::bind(ebpf_sock)
        .map_err(|e| format!("bind ebpf {}: {e}", ebpf_sock.display()))?;
    let mut fanotify_server = CollectorIngestServer::bind(fanotify_sock)
        .map_err(|e| format!("bind fanotify {}: {e}", fanotify_sock.display()))?;

    let mut tracker = LabFlowWindowTracker::new();
    let mut builder = Phase3CorpusBuilder::new();
    let mut finished = false;
    let mut dbg = [0u64; 6]; // [total, cidr, tcp, dport_443, sport_443, max_flow]
    let mut dbg_kinds = [0u64; 4]; // [exec, exit, tcp_any, sock_any]
    let mut dbg_samples: Vec<String> = Vec::new();

    let drain_collectors = |ebpf_srv: &mut EbpfIngestServer,
                            fan_srv: &mut CollectorIngestServer,
                            trk: &mut LabFlowWindowTracker,
                            bld: &mut Phase3CorpusBuilder,
                            d: &mut [u64; 6],
                            kinds: &mut [u64; 4],
                            samples: &mut Vec<String>| {
        for msg in fan_srv.drain_messages(256) {
            if let CollectorMessage::Sample(job) = msg {
                bld.record_head2a_payload(Path::new(&job.path), &job.payload);
            }
        }
        for msg in ebpf_srv.drain_messages(512) {
            if let EbpfCollectorMessage::Event(ev) = msg {
                d[0] += 1;
                match ev.kind {
                    kavach_sensors::EbpfEventKind::ProcessExec => kinds[0] += 1,
                    kavach_sensors::EbpfEventKind::ProcessExit => kinds[1] += 1,
                    kavach_sensors::EbpfEventKind::TcpProbe => kinds[2] += 1,
                    kavach_sensors::EbpfEventKind::SockState => kinds[3] += 1,
                }
                if samples.len() < 12
                    && (ev.dport == 443 || ev.sport == 443 || ev.comm_or_path.contains("python"))
                {
                    samples.push(format!(
                        "kind={:?} pid={} fam={} {}:{}->{}:{} comm={}",
                        ev.kind,
                        ev.pid,
                        ev.family,
                        ev.src_ip,
                        ev.sport,
                        ev.dst_ip,
                        ev.dport,
                        ev.comm_or_path
                    ));
                }
                if flow_within_ipv4_cidr(ev.src_ip, ev.dst_ip, net_u32, mask_u32) {
                    d[1] += 1;
                    if matches!(ev.kind, kavach_sensors::EbpfEventKind::TcpProbe) {
                        d[2] += 1;
                        if ev.sport == 443 || ev.sport == 8443 {
                            d[4] += 1;
                        }
                        if ev.pid != 0 && (ev.dport == 443 || ev.dport == 8443) {
                            d[3] += 1;
                            let (win, seen) = trk.push_tcp_event_with_count(&ev);
                            d[5] = d[5].max(seen);
                            if let Some(win) = win {
                                bld.record_head2b_window(
                                    &win.steps,
                                    win.mean_dt_s,
                                    win.mean_cv,
                                    win.would_escalate,
                                );
                            }
                        }
                    }
                }
            }
        }
    };

    while !finished {
        drain_collectors(
            &mut ebpf_server,
            &mut fanotify_server,
            &mut tracker,
            &mut builder,
            &mut dbg,
            &mut dbg_kinds,
            &mut dbg_samples,
        );

        match ctrl_listener.accept() {
            Ok((mut stream, _)) => {
                let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                let mut reader = BufReader::new(stream.try_clone().map_err(|e| e.to_string())?);
                let mut line = String::new();
                if reader.read_line(&mut line).is_ok() && !line.trim().is_empty() {
                    let reply = match serde_json::from_str::<LabControlCommand>(line.trim()) {
                        Ok(LabControlCommand::IsolationProof {
                            network_name,
                            subnet,
                            probe_target,
                            egress_blocked,
                            observed_error,
                        }) => builder
                            .set_isolation_proof(Phase3IsolationProof {
                                network_name,
                                subnet,
                                probe_target,
                                egress_blocked,
                                observed_error,
                            })
                            .map(|()| "OK".to_string()),
                        Ok(LabControlCommand::BeginSession {
                            session_id,
                            scenario,
                            split,
                            head,
                            is_malicious,
                            is_benign_high_entropy,
                            watch_subdir,
                        }) => {
                            dbg = [0u64; 6];
                            dbg_kinds = [0u64; 4];
                            dbg_samples.clear();
                            builder
                                .begin_session(ActiveLabSessionSpec {
                                    session_id,
                                    scenario,
                                    split,
                                    head,
                                    is_malicious,
                                    is_benign_high_entropy,
                                    watch_subdir: watch_subdir.map(PathBuf::from),
                                })
                                .map(|()| "OK".to_string())
                        }
                        Ok(LabControlCommand::EndSession { session_id }) => {
                            let drain_until = Instant::now() + Duration::from_millis(250);
                            while Instant::now() < drain_until {
                                drain_collectors(
                                    &mut ebpf_server,
                                    &mut fanotify_server,
                                    &mut tracker,
                                    &mut builder,
                                    &mut dbg,
                                    &mut dbg_kinds,
                                    &mut dbg_samples,
                                );
                                std::thread::sleep(Duration::from_millis(20));
                            }
                            builder.end_session(&session_id).map(|n| {
                                if n == 0 {
                                    eprintln!(
                                        "DEBUG {session_id}: ebpf_total={} kinds={:?} cidr={} tcp={} dport_443={} sport_443={} max_flow={}",
                                        dbg[0], dbg_kinds, dbg[1], dbg[2], dbg[3], dbg[4], dbg[5]
                                    );
                                    for s in &dbg_samples {
                                        eprintln!("  SAMPLE: {s}");
                                    }
                                }
                                format!("OK {n}")
                            })
                        }
                        Ok(LabControlCommand::Finish) => {
                            finished = true;
                            Ok("OK".to_string())
                        }
                        Err(e) => Err(format!("invalid control JSON: {e}")),
                    };
                    let msg = match reply {
                        Ok(ok) => format!("{ok}\n"),
                        Err(err) => format!("ERR {err}\n"),
                    };
                    let _ = stream.write_all(msg.as_bytes());
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(15));
            }
            Err(e) => return Err(format!("control accept error: {e}")),
        }
    }

    let _ = std::fs::remove_file(control_sock);
    let corpus = builder.finalize("2026-12-10".to_string())?;
    if let Some(parent) = out_path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent).map_err(|e| format!("mkdir out: {e}"))?;
    }
    let json = serde_json::to_string_pretty(&corpus)
        .map_err(|e| format!("serialize Phase 3 corpus: {e}"))?;
    std::fs::write(out_path, json).map_err(|e| format!("write {}: {e}", out_path.display()))?;
    Ok(corpus)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ipv4_cidr_filtering_excludes_host_and_internet_ips() {
        let (net, mask) = parse_ipv4_cidr("172.30.0.0/24").expect("cidr");
        assert!(flow_within_ipv4_cidr(
            IpAddr::V4(Ipv4Addr::new(172, 30, 0, 2)),
            IpAddr::V4(Ipv4Addr::new(172, 30, 0, 3)),
            net,
            mask,
        ));
        assert!(!flow_within_ipv4_cidr(
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)),
            IpAddr::V4(Ipv4Addr::new(142, 250, 183, 14)),
            net,
            mask,
        ));
        assert!(!flow_within_ipv4_cidr(
            IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
            IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
            net,
            mask,
        ));
    }

    #[test]
    fn test_corpus_builder_enforces_watch_scope_and_session_split_isolation() {
        let mut b = Phase3CorpusBuilder::new();
        b.set_isolation_proof(Phase3IsolationProof {
            network_name: "kavach-phase3-net".into(),
            subnet: "172.30.0.0/24".into(),
            probe_target: "8.8.8.8:53".into(),
            egress_blocked: true,
            observed_error: "Network is unreachable".into(),
        })
        .expect("proof");

        b.begin_session(ActiveLabSessionSpec {
            session_id: "phase3-r1:sess-train-0".into(),
            scenario: "r1_full_encrypt".into(),
            split: DataSplit::Train,
            head: "head2a".into(),
            is_malicious: true,
            is_benign_high_entropy: false,
            watch_subdir: Some(PathBuf::from("/home/lab/r1_train")),
        })
        .expect("begin");

        // Host path outside watch_subdir must be rejected cleanly.
        assert!(
            !b.record_head2a_payload(Path::new("/home/hell-gamer/secret.txt"), &[0xAAu8; 4096],)
        );
        assert!(b.record_head2a_payload(
            Path::new("/home/lab/r1_train/doc_0.dat"),
            &vec![0x5Au8; 4096],
        ));
        assert_eq!(b.end_session("phase3-r1:sess-train-0").expect("end"), 1);

        // Separate session for Test split of the same scenario passes session-level split validation.
        b.begin_session(ActiveLabSessionSpec {
            session_id: "phase3-r1:sess-test-0".into(),
            scenario: "r1_full_encrypt".into(),
            split: DataSplit::Test,
            head: "head2a".into(),
            is_malicious: true,
            is_benign_high_entropy: false,
            watch_subdir: Some(PathBuf::from("/home/lab/r1_test")),
        })
        .expect("begin test");
        assert!(b.record_head2a_payload(
            Path::new("/home/lab/r1_test/doc_0.dat"),
            &vec![0x7Cu8; 4096],
        ));
        assert_eq!(b.end_session("phase3-r1:sess-test-0").expect("end test"), 1);

        let corpus = b.finalize("2026-12-10".into()).expect("finalize");
        assert_eq!(corpus.head2a_samples.len(), 2);
        assert_eq!(corpus.sessions.len(), 2);
        assert_eq!(corpus.payload_sha256.len(), 64);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn test_run_phase3_lab_daemon_end_to_end_sockets() {
        use kavach_sensors::{
            CollectorClient, CollectorMessage, EBPF_EVENT_WIRE_SIZE, EbpfCollectorClient,
            EbpfCollectorMessage, FanotifySampleJob, FileIdentityKey, decode_ebpf_event,
        };
        use std::io::{BufRead, BufReader, Write};
        use std::os::unix::net::UnixStream;
        use std::thread;
        use std::time::Duration;

        let base = std::env::temp_dir().join(format!("kavach-p3-e2e-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();

        let ebpf_sock = base.join("ebpf.sock");
        let fan_sock = base.join("fanotify.sock");
        let ctrl_sock = base.join("ctrl.sock");
        let out_json = base.join("corpus.json");

        let e_s = ebpf_sock.clone();
        let f_s = fan_sock.clone();
        let c_s = ctrl_sock.clone();
        let o_j = out_json.clone();
        let srv_handle =
            thread::spawn(move || run_phase3_lab_daemon(&e_s, &f_s, &c_s, "172.30.0.0/24", &o_j));

        for _ in 0..40 {
            if ctrl_sock.exists() && ebpf_sock.exists() && fan_sock.exists() {
                break;
            }
            thread::sleep(Duration::from_millis(25));
        }

        let ctrl_call = |cmd_json: &str| -> String {
            let mut s = UnixStream::connect(&ctrl_sock).expect("connect ctrl");
            s.write_all(cmd_json.as_bytes()).unwrap();
            s.write_all(b"\n").unwrap();
            let mut r = BufReader::new(s);
            let mut resp = String::new();
            r.read_line(&mut resp).unwrap();
            resp.trim().to_string()
        };

        let mut fan_client = CollectorClient::connect(&fan_sock).expect("connect fan");
        let mut ebpf_client = EbpfCollectorClient::connect(&ebpf_sock).expect("connect ebpf");

        assert_eq!(
            ctrl_call(
                r#"{"cmd":"isolation_proof","network_name":"kavach-phase3-net","subnet":"172.30.0.0/24","probe_target":"8.8.8.8:53","egress_blocked":true,"observed_error":"ENETUNREACH"}"#
            ),
            "OK"
        );

        assert_eq!(
            ctrl_call(
                r#"{"cmd":"begin_session","session_id":"phase3-r1:sess-train-0","scenario":"r1_full_encrypt","split":"train","head":"head2a","is_malicious":true,"is_benign_high_entropy":false,"watch_subdir":"/home/lab/r1"}"#
            ),
            "OK"
        );
        // Host file outside watch_subdir must be ignored; lab file inside must be captured.
        fan_client
            .send(&CollectorMessage::Sample(FanotifySampleJob {
                pid: 99,
                start_ticks: None,
                file_id: FileIdentityKey {
                    dev: 1,
                    ino: 1,
                    mtime_sec: 1,
                    mtime_nsec: 0,
                    size: 1024,
                },
                path: "/home/hell-gamer/desktop.txt".into(),
                is_rename: false,
                payload: vec![0x41; 1024],
                timestamp_unix_ms: 1000,
                cgroup: None,
                exe_sha256: None,
            }))
            .unwrap();
        fan_client
            .send(&CollectorMessage::Sample(FanotifySampleJob {
                pid: 100,
                start_ticks: None,
                file_id: FileIdentityKey {
                    dev: 1,
                    ino: 2,
                    mtime_sec: 1,
                    mtime_nsec: 0,
                    size: 4096,
                },
                path: "/home/lab/r1/sample_00.dat".into(),
                is_rename: false,
                payload: (0..4096).map(|i| (i * 73 % 256) as u8).collect(),
                timestamp_unix_ms: 1001,
                cgroup: None,
                exe_sha256: None,
            }))
            .unwrap();
        assert_eq!(
            ctrl_call(r#"{"cmd":"end_session","session_id":"phase3-r1:sess-train-0"}"#),
            "OK 1"
        );

        assert_eq!(
            ctrl_call(
                r#"{"cmd":"begin_session","session_id":"phase3-c1:sess-test-0","scenario":"c1_tight_beacon","split":"test","head":"head2b","is_malicious":true,"is_benign_high_entropy":false,"watch_subdir":null}"#
            ),
            "OK"
        );
        for i in 1..=64u64 {
            let mut raw = vec![0u8; EBPF_EVENT_WIRE_SIZE];
            raw[..8].copy_from_slice(&(i * 200_000_000).to_ne_bytes());
            raw[8..12].copy_from_slice(&4242u32.to_ne_bytes());
            raw[16..18].copy_from_slice(&3u16.to_ne_bytes()); // TcpProbe
            raw[18..20].copy_from_slice(&2u16.to_ne_bytes()); // AF_INET
            raw[20..22].copy_from_slice(&50000u16.to_ne_bytes());
            raw[22..24].copy_from_slice(&443u16.to_ne_bytes());
            raw[24..28].copy_from_slice(&128u32.to_ne_bytes());
            raw[28..30].copy_from_slice(&6u16.to_ne_bytes());
            raw[32..36].copy_from_slice(&[172, 30, 0, 2]);
            raw[48..52].copy_from_slice(&[172, 30, 0, 3]);
            let ev = decode_ebpf_event(&raw).unwrap();
            ebpf_client.send(&EbpfCollectorMessage::Event(ev)).unwrap();
        }
        assert_eq!(
            ctrl_call(r#"{"cmd":"end_session","session_id":"phase3-c1:sess-test-0"}"#),
            "OK 1"
        );
        assert_eq!(ctrl_call(r#"{"cmd":"finish"}"#), "OK");

        let corpus = srv_handle.join().unwrap().expect("daemon join");
        assert_eq!(corpus.head2a_samples.len(), 1);
        assert_eq!(corpus.head2b_samples.len(), 1);
        assert!(corpus.head2b_samples[0].would_escalate);
        let _ = std::fs::remove_dir_all(&base);
    }
}
