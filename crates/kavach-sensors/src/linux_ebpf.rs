//! Linux CO-RE eBPF telemetry adapter using `aya` (zero `unsafe` in workspace Rust).
//!
//! Per ADR 011: consumes fixed 320-byte records from stable kernel tracepoints
//! (`sched_process_exec`, `sched_process_exit`, `tcp_probe`, `inet_sock_set_state`)
//! via `aya::maps::RingBuf`, feeding `TcnEngine` (Head 2) and `EventSubscriber` (Head 3).
//! Privilege-isolated as `kavach-npu ebpf-collector` (`CAP_BPF` + `CAP_PERFMON` + `MEMLOCK`).

use aya::Ebpf;
use aya::maps::{Array, MapData, RingBuf};
use aya::programs::RawTracePoint;
use kavach_beacon::{BeaconDetectionResult, FlowKey, PacketDirection, PacketMeta, TcnEngine};
use kavach_core::{
    HEAD2B_SEQ_STEPS, HEAD2B_STEP_FEATURES, Stage2FlowEvaluation, Stage2RuntimeVerifier,
};
use kavach_events::{
    CoverageDegradedEvent, CoverageDegradedReason, EventAnomalyAlert, EventProvenance, EventSource,
    EventSubscriber, LinuxSecurityEventRecord, SecurityEventKind,
};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use std::io::{BufRead, BufReader, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// Fixed wire size of `struct kavach_bpf_event` in `kavach-ebpf/bpf/kavach_probes.bpf.c`.
pub const EBPF_EVENT_WIRE_SIZE: usize = 320;

/// Default path to the CO-RE eBPF object compiled by `cargo xtask build-ebpf`.
pub const DEFAULT_EBPF_OBJECT_PATH: &str = "kavach-ebpf/target/kavach_probes.bpf.o";

/// Maximum serialized IPC line length (16 KiB).
pub const MAX_EBPF_IPC_LINE_BYTES: usize = 16 * 1024;

const AF_INET: u16 = 2;
const AF_INET6: u16 = 10;
const PF_KTHREAD: u32 = 0x0020_0000;
const MAX_CACHED_PID_KTHREAD: usize = 512;
const HEAD2B_ESCALATE_MIN_MEAN_DT_S: f32 = 0.10;
const HEAD2B_ESCALATE_MAX_MEAN_CV: f32 = 0.45;

/// Tracepoint event kind emitted by `kavach_probes.bpf.c`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u16)]
pub enum EbpfEventKind {
    ProcessExec = 1,
    ProcessExit = 2,
    TcpProbe = 3,
    SockState = 4,
}

impl EbpfEventKind {
    fn from_u16(val: u16) -> Result<Self, String> {
        match val {
            1 => Ok(Self::ProcessExec),
            2 => Ok(Self::ProcessExit),
            3 => Ok(Self::TcpProbe),
            4 => Ok(Self::SockState),
            other => Err(format!("unknown eBPF event kind: {other}")),
        }
    }
}

/// Decoded user-space representation of a 320-byte kernel eBPF ring-buffer event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EbpfTelemetryEvent {
    pub timestamp_ns: u64,
    pub pid: u32,
    pub uid: u32,
    pub kind: EbpfEventKind,
    pub family: u16,
    pub sport: u16,
    pub dport: u16,
    pub payload_bytes: u32,
    pub protocol: u16,
    pub is_inbound: bool,
    pub new_state: u8,
    pub src_ip: IpAddr,
    pub dst_ip: IpAddr,
    pub comm_or_path: String,
}

fn read_u16_ne(buf: &[u8], offset: usize) -> u16 {
    u16::from_ne_bytes([buf[offset], buf[offset + 1]])
}

fn read_u32_ne(buf: &[u8], offset: usize) -> u32 {
    u32::from_ne_bytes([
        buf[offset],
        buf[offset + 1],
        buf[offset + 2],
        buf[offset + 3],
    ])
}

fn read_u64_ne(buf: &[u8], offset: usize) -> u64 {
    u64::from_ne_bytes([
        buf[offset],
        buf[offset + 1],
        buf[offset + 2],
        buf[offset + 3],
        buf[offset + 4],
        buf[offset + 5],
        buf[offset + 6],
        buf[offset + 7],
    ])
}

fn parse_ip(family: u16, raw: &[u8]) -> IpAddr {
    if family == AF_INET6 {
        let mut octets = [0u8; 16];
        octets.copy_from_slice(&raw[..16]);
        IpAddr::V6(Ipv6Addr::from(octets))
    } else {
        IpAddr::V4(Ipv4Addr::new(raw[0], raw[1], raw[2], raw[3]))
    }
}

/// Decodes a fixed 320-byte ring-buffer frame using safe slice reads (zero `unsafe`).
pub fn decode_ebpf_event(buf: &[u8]) -> Result<EbpfTelemetryEvent, String> {
    if buf.len() != EBPF_EVENT_WIRE_SIZE {
        return Err(format!(
            "invalid eBPF event frame length {} (expected {EBPF_EVENT_WIRE_SIZE})",
            buf.len()
        ));
    }

    let timestamp_ns = read_u64_ne(buf, 0);
    let pid = read_u32_ne(buf, 8);
    let uid = read_u32_ne(buf, 12);
    let kind = EbpfEventKind::from_u16(read_u16_ne(buf, 16))?;
    let family = read_u16_ne(buf, 18);
    let sport = read_u16_ne(buf, 20);
    let dport = read_u16_ne(buf, 22);
    let payload_bytes = read_u32_ne(buf, 24);
    let protocol = read_u16_ne(buf, 28);
    let is_inbound = buf[30] == 1;
    let new_state = buf[31];
    let src_ip = parse_ip(family, &buf[32..48]);
    let dst_ip = parse_ip(family, &buf[48..64]);

    let raw_comm = &buf[64..EBPF_EVENT_WIRE_SIZE];
    let nul_pos = raw_comm
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(raw_comm.len());
    let comm_or_path = String::from_utf8_lossy(&raw_comm[..nul_pos]).into_owned();

    Ok(EbpfTelemetryEvent {
        timestamp_ns,
        pid,
        uid,
        kind,
        family,
        sport,
        dport,
        payload_bytes,
        protocol,
        is_inbound,
        new_state,
        src_ip,
        dst_ip,
        comm_or_path,
    })
}

/// Evaluates whether an exec path matches high-risk staging directories for Head 3.
pub fn is_suspicious_exec_path(path: &str) -> bool {
    path.starts_with("/tmp/")
        || path.starts_with("/var/tmp/")
        || path.starts_with("/dev/shm/")
        || path.contains("/.cache/")
}

/// Outcome of feeding a decoded eBPF event into Beacon, Event, and optional Stage-2 Head 2B engines.
#[derive(Debug, Clone, PartialEq)]
pub struct EbpfProcessOutcome {
    pub flow_alert: Option<BeaconDetectionResult>,
    pub stage2_flow: Option<Stage2FlowEvaluation>,
    pub exec_alert: Option<EventAnomalyAlert>,
}

const MAX_TRACKED_STAGE2_FLOWS: usize = 256;

struct Stage2FlowHistory {
    last_ts_ns: u64,
    recent_dt: [f32; 4],
    steps: VecDeque<[f32; HEAD2B_STEP_FEATURES]>,
    total_seen: u64,
}

impl Stage2FlowHistory {
    fn push_packet(&mut self, ev: &EbpfTelemetryEvent) {
        let dt_s = if self.last_ts_ns == 0 {
            0.05
        } else {
            ((ev.timestamp_ns.saturating_sub(self.last_ts_ns)) as f64 / 1_000_000_000.0) as f32
        };
        self.last_ts_ns = ev.timestamp_ns;
        let idx = (self.total_seen as usize) % 4;
        self.recent_dt[idx] = dt_s.clamp(0.0001, 5.0);
        let mean = self.recent_dt.iter().sum::<f32>() / 4.0;
        let var = self
            .recent_dt
            .iter()
            .map(|x| (x - mean) * (x - mean))
            .sum::<f32>()
            / 4.0;
        let cv = (var.sqrt() / mean.max(1e-4)).clamp(0.0, 1.0);

        let mut row = [0.0f32; HEAD2B_STEP_FEATURES];
        row[0] = (dt_s / 2.0).clamp(0.0, 1.0);
        row[1] = cv;
        row[2] = if ev.is_inbound { 0.85 } else { 0.15 };
        row[3] = if ev.is_inbound { 0.15 } else { 0.85 };
        row[4] = (ev.payload_bytes as f32 / 1500.0).clamp(0.0, 1.0);
        row[5] = if ev.dport == 443 || ev.dport == 8443 {
            0.8
        } else {
            0.1
        };

        if self.steps.len() >= HEAD2B_SEQ_STEPS {
            self.steps.pop_front();
        }
        self.steps.push_back(row);
        self.total_seen = self.total_seen.saturating_add(1);
    }

    fn should_escalate(&self) -> bool {
        let Some((mean_dt_s, mean_cv)) = self.window_timing_stats() else {
            return false;
        };
        mean_dt_s >= HEAD2B_ESCALATE_MIN_MEAN_DT_S && mean_cv <= HEAD2B_ESCALATE_MAX_MEAN_CV
    }

    fn window_timing_stats(&self) -> Option<(f32, f32)> {
        if self.steps.len() < HEAD2B_SEQ_STEPS {
            return None;
        }
        let n = self.steps.len() as f32;
        let mean_dt_s = (self.steps.iter().map(|r| r[0]).sum::<f32>() / n) * 2.0;
        let mean_cv = self.steps.iter().map(|r| r[1]).sum::<f32>() / n;
        Some((mean_dt_s, mean_cv))
    }

    fn as_window(&self) -> Option<[[f32; HEAD2B_STEP_FEATURES]; HEAD2B_SEQ_STEPS]> {
        if self.steps.len() < HEAD2B_SEQ_STEPS {
            return None;
        }
        let mut out = [[0.0f32; HEAD2B_STEP_FEATURES]; HEAD2B_SEQ_STEPS];
        for (dst, &src) in out.iter_mut().zip(self.steps.iter()) {
            *dst = src;
        }
        Some(out)
    }
}

/// Sanitized 64-step temporal window produced by `LabFlowWindowTracker` using production `Stage2FlowHistory`.
#[derive(Debug, Clone, PartialEq)]
pub struct LabFlowWindow {
    pub flow_key: FlowKey,
    pub steps: [[f32; HEAD2B_STEP_FEATURES]; HEAD2B_SEQ_STEPS],
    pub mean_dt_s: f32,
    pub mean_cv: f32,
    pub would_escalate: bool,
}

/// Public wrapper over `Stage2FlowTracker` for bit-exact Phase-3 lab feature extraction without duplicating logic.
pub struct LabFlowWindowTracker {
    inner: Stage2FlowTracker,
}

impl Default for LabFlowWindowTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl LabFlowWindowTracker {
    pub fn new() -> Self {
        Self {
            inner: Stage2FlowTracker::new(),
        }
    }

    /// Feeds one `TcpProbe` event and emits a window at step 64 and every 16 packets thereafter.
    pub fn push_tcp_event(&mut self, ev: &EbpfTelemetryEvent) -> Option<LabFlowWindow> {
        self.push_tcp_event_with_count(ev).0
    }

    /// Feeds one `TcpProbe` event returning `(optional_window, total_seen_for_flow)`.
    pub fn push_tcp_event_with_count(
        &mut self,
        ev: &EbpfTelemetryEvent,
    ) -> (Option<LabFlowWindow>, u64) {
        if !matches!(ev.kind, EbpfEventKind::TcpProbe)
            || (ev.family != AF_INET && ev.family != AF_INET6)
        {
            return (None, 0);
        }
        let key = FlowKey::new(
            ev.src_ip,
            ev.sport,
            ev.dst_ip,
            ev.dport,
            ev.protocol.min(255) as u8,
        );
        self.inner.record_lab_window_with_count(key, ev)
    }
}

struct Stage2FlowTracker {
    order: VecDeque<FlowKey>,
    flows: HashMap<FlowKey, Stage2FlowHistory>,
}

impl Stage2FlowTracker {
    fn new() -> Self {
        Self {
            order: VecDeque::new(),
            flows: HashMap::new(),
        }
    }

    fn ensure_entry(&mut self, key: &FlowKey) -> Option<&mut Stage2FlowHistory> {
        if !self.flows.contains_key(key) {
            if self.flows.len() >= MAX_TRACKED_STAGE2_FLOWS
                && let Some(evict) = self.order.pop_front()
            {
                self.flows.remove(&evict);
            }
            self.order.push_back(key.clone());
            self.flows.insert(
                key.clone(),
                Stage2FlowHistory {
                    last_ts_ns: 0,
                    recent_dt: [0.05; 4],
                    steps: VecDeque::with_capacity(HEAD2B_SEQ_STEPS),
                    total_seen: 0,
                },
            );
        }
        self.flows.get_mut(key)
    }

    fn record_lab_window_with_count(
        &mut self,
        key: FlowKey,
        ev: &EbpfTelemetryEvent,
    ) -> (Option<LabFlowWindow>, u64) {
        let Some(entry) = self.ensure_entry(&key) else {
            return (None, 0);
        };
        entry.push_packet(ev);
        let seen = entry.total_seen;
        if seen >= HEAD2B_SEQ_STEPS as u64
            && (seen % 16) == 0
            && let (Some(steps), Some((mean_dt_s, mean_cv))) =
                (entry.as_window(), entry.window_timing_stats())
        {
            let would_escalate = entry.should_escalate();
            (
                Some(LabFlowWindow {
                    flow_key: key,
                    steps,
                    mean_dt_s,
                    mean_cv,
                    would_escalate,
                }),
                seen,
            )
        } else {
            (None, seen)
        }
    }

    fn record_and_window(
        &mut self,
        key: FlowKey,
        ev: &EbpfTelemetryEvent,
    ) -> Option<[[f32; HEAD2B_STEP_FEATURES]; HEAD2B_SEQ_STEPS]> {
        let entry = self.ensure_entry(&key)?;
        entry.push_packet(ev);
        if entry.total_seen >= HEAD2B_SEQ_STEPS as u64
            && (entry.total_seen % 16) == 0
            && entry.should_escalate()
        {
            entry.as_window()
        } else {
            None
        }
    }
}

/// Parses a `/proc/<pid>/stat` line and returns `true` when `ppid == 2` or `PF_KTHREAD` is set.
pub fn parse_proc_stat_is_kthread(stat_line: &str) -> bool {
    let Some(close_paren) = stat_line.rfind(')') else {
        return false;
    };
    let tail = stat_line.get(close_paren + 1..).unwrap_or("");
    let mut fields = tail.split_whitespace();
    let _state = fields.next();
    let Some(ppid) = fields.next().and_then(|s| s.parse::<u32>().ok()) else {
        return false;
    };
    if ppid == 2 {
        return true;
    }
    // After `state` [0] and `ppid` [1], fields [2..=5] are pgrp, session, tty_nr, tpgid; [6] is flags.
    let flags = fields
        .nth(4)
        .and_then(|s| s.parse::<u32>().ok())
        .unwrap_or(0);
    (flags & PF_KTHREAD) != 0
}

struct KernelThreadCache {
    order: VecDeque<u32>,
    entries: HashMap<u32, bool>,
}

impl KernelThreadCache {
    fn new() -> Self {
        Self {
            order: VecDeque::new(),
            entries: HashMap::new(),
        }
    }

    fn is_kernel_thread(&mut self, pid: u32) -> bool {
        if pid == 0 {
            return true;
        }
        if let Some(&cached) = self.entries.get(&pid) {
            return cached;
        }
        let is_kt = Self::probe_proc_stat(pid);
        if self.entries.len() >= MAX_CACHED_PID_KTHREAD
            && let Some(evict) = self.order.pop_front()
        {
            self.entries.remove(&evict);
        }
        self.order.push_back(pid);
        self.entries.insert(pid, is_kt);
        is_kt
    }

    fn invalidate(&mut self, pid: u32) {
        self.entries.remove(&pid);
    }

    fn probe_proc_stat(pid: u32) -> bool {
        #[cfg(target_os = "linux")]
        {
            let Ok(content) = std::fs::read_to_string(format!("/proc/{pid}/stat")) else {
                return false;
            };
            parse_proc_stat_is_kthread(&content)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = pid;
            false
        }
    }
}

/// Bridges decoded eBPF telemetry into `TcnEngine` (Head 2), optional Stage-2 Head 2B, and `EventSubscriber` (Head 3).
pub struct EbpfTelemetryProcessor {
    beacon: Arc<Mutex<TcnEngine>>,
    events: Arc<Mutex<EventSubscriber>>,
    stage2: Option<Arc<Stage2RuntimeVerifier>>,
    stage2_flows: Mutex<Stage2FlowTracker>,
    kthread_cache: Mutex<KernelThreadCache>,
}

impl EbpfTelemetryProcessor {
    pub fn new(beacon: Arc<Mutex<TcnEngine>>, events: Arc<Mutex<EventSubscriber>>) -> Self {
        Self {
            beacon,
            events,
            stage2: None,
            stage2_flows: Mutex::new(Stage2FlowTracker::new()),
            kthread_cache: Mutex::new(KernelThreadCache::new()),
        }
    }

    pub fn with_stage2_verifier(mut self, verifier: Option<Arc<Stage2RuntimeVerifier>>) -> Self {
        self.stage2 = verifier;
        self
    }

    pub fn beacon(&self) -> &Arc<Mutex<TcnEngine>> {
        &self.beacon
    }

    fn is_kernel_thread(&self, pid: u32) -> bool {
        if pid == 0 {
            return true;
        }
        self.kthread_cache
            .lock()
            .map(|mut c| c.is_kernel_thread(pid))
            .unwrap_or(false)
    }

    pub fn process_event(&self, ev: &EbpfTelemetryEvent, now_unix_ms: u64) -> EbpfProcessOutcome {
        if matches!(ev.kind, EbpfEventKind::ProcessExit) {
            if let Ok(mut c) = self.kthread_cache.lock() {
                c.invalidate(ev.pid);
            }
            return EbpfProcessOutcome {
                flow_alert: None,
                stage2_flow: None,
                exec_alert: None,
            };
        }
        if self.is_kernel_thread(ev.pid) {
            return EbpfProcessOutcome {
                flow_alert: None,
                stage2_flow: None,
                exec_alert: None,
            };
        }
        match ev.kind {
            EbpfEventKind::TcpProbe => {
                if ev.family != AF_INET && ev.family != AF_INET6 {
                    return EbpfProcessOutcome {
                        flow_alert: None,
                        stage2_flow: None,
                        exec_alert: None,
                    };
                }
                let flow_key = FlowKey::new(
                    ev.src_ip,
                    ev.sport,
                    ev.dst_ip,
                    ev.dport,
                    ev.protocol.min(255) as u8,
                );
                let meta = PacketMeta {
                    timestamp_ns: ev.timestamp_ns,
                    payload_bytes: ev.payload_bytes,
                    direction: if ev.is_inbound {
                        PacketDirection::Inbound
                    } else {
                        PacketDirection::Outbound
                    },
                };
                let flow_alert = self
                    .beacon
                    .lock()
                    .ok()
                    .and_then(|mut b| b.ingest_packet(flow_key.clone(), meta));
                let stage2_flow = if let Some(ref verifier) = self.stage2 {
                    self.stage2_flows
                        .lock()
                        .ok()
                        .and_then(|mut tracker| tracker.record_and_window(flow_key, ev))
                        .map(|window| verifier.evaluate_flow_window(&window, now_unix_ms))
                } else {
                    None
                };
                EbpfProcessOutcome {
                    flow_alert,
                    stage2_flow,
                    exec_alert: None,
                }
            }
            EbpfEventKind::ProcessExec => {
                let exec_alert = if is_suspicious_exec_path(&ev.comm_or_path) {
                    let record = LinuxSecurityEventRecord::new(
                        SecurityEventKind::SuspiciousScriptOrExec,
                        now_unix_ms,
                        ev.pid,
                        format!("uid:{}", ev.uid),
                        ev.comm_or_path.clone(),
                    )
                    .with_provenance(EventProvenance {
                        source: Some(EventSource::Ebpf),
                        cursor_or_serial: Some(ev.timestamp_ns.to_string()),
                        boot_id: None,
                        raw_event_id: Some("sched_process_exec".to_string()),
                    });
                    self.events
                        .lock()
                        .ok()
                        .and_then(|mut s| s.ingest_linux_event(record))
                } else {
                    None
                };
                EbpfProcessOutcome {
                    flow_alert: None,
                    stage2_flow: None,
                    exec_alert,
                }
            }
            EbpfEventKind::ProcessExit | EbpfEventKind::SockState => EbpfProcessOutcome {
                flow_alert: None,
                stage2_flow: None,
                exec_alert: None,
            },
        }
    }
}

/// Errors initializing or attaching kernel eBPF probes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EbpfInitError {
    ObjectMissing(String),
    PermissionDenied(String),
    AttachFailed(String),
}

impl std::fmt::Display for EbpfInitError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ObjectMissing(p) => {
                write!(
                    f,
                    "eBPF object missing at {p} (build with `cargo xtask build-ebpf`)"
                )
            }
            Self::PermissionDenied(msg) => write!(
                f,
                "eBPF load/attach denied ({msg}): requires isolated loader with CAP_BPF + CAP_PERFMON"
            ),
            Self::AttachFailed(msg) => write!(f, "eBPF attach error: {msg}"),
        }
    }
}

/// Live CO-RE eBPF collector attaching tracepoints and polling `RingBuf` via `aya`.
pub struct LiveEbpfCollector {
    _ebpf: Ebpf,
    ring: RingBuf<MapData>,
    drops: Option<Array<MapData, u64>>,
    last_drops: u64,
}

impl LiveEbpfCollector {
    /// Loads compiled `.bpf.o` and attaches the 4 stable tracepoints.
    pub fn load_and_attach(obj_path: &Path) -> Result<Self, EbpfInitError> {
        if !obj_path.is_file() {
            return Err(EbpfInitError::ObjectMissing(obj_path.display().to_string()));
        }

        let mut ebpf = Ebpf::load_file(obj_path).map_err(|err| {
            let text = err.to_string();
            if text.contains("Operation not permitted")
                || text.contains("Permission denied")
                || text.contains("EPERM")
            {
                EbpfInitError::PermissionDenied(text)
            } else {
                EbpfInitError::AttachFailed(text)
            }
        })?;

        let probes = [
            ("handle_sched_process_exec", "sched_process_exec"),
            ("handle_sched_process_exit", "sched_process_exit"),
            ("handle_tcp_probe", "tcp_probe"),
            ("handle_inet_sock_set_state", "inet_sock_set_state"),
        ];

        for (prog_name, tp_name) in probes {
            let prog_ref = ebpf.program_mut(prog_name).ok_or_else(|| {
                EbpfInitError::AttachFailed(format!("missing program {prog_name}"))
            })?;
            let rtp: &mut RawTracePoint = prog_ref
                .try_into()
                .map_err(|e| EbpfInitError::AttachFailed(format!("{prog_name}: {e}")))?;
            rtp.load().map_err(|e| {
                let msg = e.to_string();
                if msg.contains("Operation not permitted") || msg.contains("EPERM") {
                    EbpfInitError::PermissionDenied(msg)
                } else {
                    EbpfInitError::AttachFailed(format!("load {prog_name}: {msg}"))
                }
            })?;
            rtp.attach(tp_name).map_err(|e| {
                EbpfInitError::AttachFailed(format!("attach raw_tp/{tp_name}: {e}"))
            })?;
        }

        let events_map = ebpf
            .take_map("EVENTS")
            .ok_or_else(|| EbpfInitError::AttachFailed("missing EVENTS ringbuf map".into()))?;
        let ring = RingBuf::try_from(events_map)
            .map_err(|e| EbpfInitError::AttachFailed(format!("EVENTS RingBuf: {e}")))?;

        let drops = ebpf
            .take_map("DROPS")
            .and_then(|m| Array::<MapData, u64>::try_from(m).ok());

        Ok(Self {
            _ebpf: ebpf,
            ring,
            drops,
            last_drops: 0,
        })
    }

    /// Drains up to `max_events` from the ring buffer without blocking.
    pub fn poll_events(
        &mut self,
        max_events: usize,
        now_unix_ms: u64,
    ) -> (Vec<EbpfTelemetryEvent>, Option<CoverageDegradedEvent>) {
        let mut out = Vec::with_capacity(max_events.min(64));
        for _ in 0..max_events {
            match self.ring.next() {
                Some(item) => {
                    if let Ok(ev) = decode_ebpf_event(&item) {
                        out.push(ev);
                    }
                }
                None => break,
            }
        }

        let mut degraded = None;
        if let Some(ref drops_map) = self.drops
            && let Ok(total_drops) = drops_map.get(&0, 0)
            && total_drops > self.last_drops
        {
            let delta = total_drops - self.last_drops;
            self.last_drops = total_drops;
            degraded = Some(CoverageDegradedEvent {
                reason: CoverageDegradedReason::EbpfRingBufferDropped {
                    dropped_count: delta,
                },
                timestamp_unix_ms: now_unix_ms,
                detail: format!("eBPF ring buffer dropped {delta} event(s)"),
            });
        }

        (out, degraded)
    }
}

/// Framed message sent from isolated `ebpf-collector` to unprivileged Observer daemon.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "msg_type", rename_all = "snake_case")]
pub enum EbpfCollectorMessage {
    Event(EbpfTelemetryEvent),
    Degraded {
        dropped_count: u64,
        timestamp_unix_ms: u64,
        detail: String,
    },
}

/// Resolves the `ebpf-collector` `AF_UNIX` ingest socket path.
pub fn default_ebpf_socket_path() -> PathBuf {
    if let Some(override_path) = std::env::var_os("KAVACH_EBPF_SOCKET")
        && !override_path.is_empty()
    {
        return PathBuf::from(override_path);
    }
    std::env::var_os("XDG_RUNTIME_DIR")
        .map(PathBuf::from)
        .map(|dir| dir.join("kavach-ebpf.sock"))
        .unwrap_or_else(|| PathBuf::from("/run/kavach/ebpf.sock"))
}

/// Non-blocking `AF_UNIX` client used by `kavach-npu ebpf-collector`.
pub struct EbpfCollectorClient {
    stream: UnixStream,
}

impl EbpfCollectorClient {
    pub fn connect(path: &Path) -> std::io::Result<Self> {
        let stream = UnixStream::connect(path)?;
        stream.set_write_timeout(Some(Duration::from_millis(50)))?;
        Ok(Self { stream })
    }

    pub fn send(&mut self, msg: &EbpfCollectorMessage) -> std::io::Result<()> {
        let mut line = serde_json::to_string(msg)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        if line.len() >= MAX_EBPF_IPC_LINE_BYTES {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "eBPF message exceeds maximum size",
            ));
        }
        line.push('\n');
        self.stream.write_all(line.as_bytes())
    }
}

/// Non-blocking `AF_UNIX` server receiving `EbpfCollectorMessage` lines in the Observer daemon.
pub struct EbpfIngestServer {
    listener: UnixListener,
    socket_path: PathBuf,
    clients: Vec<BufReader<UnixStream>>,
}

impl EbpfIngestServer {
    pub fn bind(path: &Path) -> std::io::Result<Self> {
        let _ = std::fs::remove_file(path);
        let listener = UnixListener::bind(path)?;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o620))?;
        listener.set_nonblocking(true)?;
        Ok(Self {
            listener,
            socket_path: path.to_path_buf(),
            clients: Vec::with_capacity(4),
        })
    }

    pub fn accept_pending(&mut self) {
        while self.clients.len() < 4 {
            match self.listener.accept() {
                Ok((stream, _)) => {
                    if stream.set_nonblocking(true).is_ok() {
                        self.clients.push(BufReader::new(stream));
                    }
                }
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(_) => break,
            }
        }
    }

    pub fn drain_messages(&mut self, max_messages: usize) -> Vec<EbpfCollectorMessage> {
        self.accept_pending();
        let mut out = Vec::new();
        let mut keep = Vec::with_capacity(self.clients.len());

        for mut reader in self.clients.drain(..) {
            let mut alive = true;
            while out.len() < max_messages {
                let mut line = String::new();
                match reader.read_line(&mut line) {
                    Ok(0) => {
                        alive = false;
                        break;
                    }
                    Ok(_) => {
                        if line.len() <= MAX_EBPF_IPC_LINE_BYTES
                            && let Ok(msg) =
                                serde_json::from_str::<EbpfCollectorMessage>(line.trim())
                        {
                            out.push(msg);
                        }
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => break,
                    Err(_) => {
                        alive = false;
                        break;
                    }
                }
            }
            if alive {
                keep.push(reader);
            }
        }
        self.clients = keep;
        out
    }
}

impl Drop for EbpfIngestServer {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.socket_path);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kavach_events::CorrelationPattern;

    #[allow(clippy::too_many_arguments)]
    fn encode_raw_frame(
        timestamp_ns: u64,
        pid: u32,
        uid: u32,
        kind: u16,
        family: u16,
        sport: u16,
        dport: u16,
        payload_bytes: u32,
        src_ip: &[u8],
        dst_ip: &[u8],
        comm_or_path: &str,
    ) -> [u8; EBPF_EVENT_WIRE_SIZE] {
        let mut buf = [0u8; EBPF_EVENT_WIRE_SIZE];
        buf[0..8].copy_from_slice(&timestamp_ns.to_ne_bytes());
        buf[8..12].copy_from_slice(&pid.to_ne_bytes());
        buf[12..16].copy_from_slice(&uid.to_ne_bytes());
        buf[16..18].copy_from_slice(&kind.to_ne_bytes());
        buf[18..20].copy_from_slice(&family.to_ne_bytes());
        buf[20..22].copy_from_slice(&sport.to_ne_bytes());
        buf[22..24].copy_from_slice(&dport.to_ne_bytes());
        buf[24..28].copy_from_slice(&payload_bytes.to_ne_bytes());
        buf[28..30].copy_from_slice(&6u16.to_ne_bytes());
        buf[32..32 + src_ip.len().min(16)].copy_from_slice(&src_ip[..src_ip.len().min(16)]);
        buf[48..48 + dst_ip.len().min(16)].copy_from_slice(&dst_ip[..dst_ip.len().min(16)]);
        let bytes = comm_or_path.as_bytes();
        let len = bytes.len().min(EBPF_EVENT_WIRE_SIZE - 64);
        buf[64..64 + len].copy_from_slice(&bytes[..len]);
        buf
    }

    #[test]
    fn test_long_exec_path_beyond_31_bytes_triggers_suspicious_detection() {
        let beacon = Arc::new(Mutex::new(TcnEngine::new()));
        let events = Arc::new(Mutex::new(EventSubscriber::new()));
        let processor = EbpfTelemetryProcessor::new(beacon, events);

        let long_path = "/home/developer_workstation_long_user/.cache/pip/staging/dropper_v2";
        assert!(long_path.len() > 60);
        let frame = encode_raw_frame(
            9_000_000_000,
            4242,
            1000,
            1,
            AF_INET,
            0,
            0,
            0,
            &[0; 4],
            &[0; 4],
            long_path,
        );
        let decoded = decode_ebpf_event(&frame).expect("decode long exec frame");
        assert_eq!(decoded.comm_or_path, long_path);
        assert!(is_suspicious_exec_path(&decoded.comm_or_path));

        let out = processor.process_event(&decoded, 9_000);
        assert!(
            out.exec_alert.is_some(),
            "long nested /.cache/ exec path must not be truncated before Head 3 detection"
        );
    }

    #[test]
    fn test_decode_ebpf_tcp_and_exec_frames_and_reject_invalid() {
        assert!(decode_ebpf_event(&[0u8; 10]).is_err());

        let bad_kind = encode_raw_frame(1, 2, 3, 99, AF_INET, 0, 0, 0, &[0; 4], &[0; 4], "");
        assert!(decode_ebpf_event(&bad_kind).is_err());

        let tcp_raw = encode_raw_frame(
            5_000_000_000,
            1234,
            1000,
            3,
            AF_INET,
            49152,
            443,
            256,
            &[192, 168, 1, 50],
            &[198, 51, 100, 7],
            "curl",
        );
        let decoded = decode_ebpf_event(&tcp_raw).expect("decode tcp frame");
        assert_eq!(decoded.kind, EbpfEventKind::TcpProbe);
        assert_eq!(decoded.src_ip, IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50)));
        assert_eq!(decoded.dst_ip, IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7)));
        assert_eq!(decoded.dport, 443);
        assert_eq!(decoded.comm_or_path, "curl");
    }

    #[test]
    fn test_ebpf_processor_detects_c2_beacon_and_tmp_exec() {
        let beacon = Arc::new(Mutex::new(TcnEngine::new()));
        let events = Arc::new(Mutex::new(EventSubscriber::new()));
        let processor = EbpfTelemetryProcessor::new(beacon, events.clone());

        let mut beacon_flagged = false;
        for i in 0..32u64 {
            let frame = encode_raw_frame(
                (i + 1) * 1_000_000_000,
                2222,
                1000,
                3,
                AF_INET,
                50000,
                8443,
                128,
                &[10, 0, 0, 2],
                &[203, 0, 113, 42],
                "implant",
            );
            let ev = decode_ebpf_event(&frame).expect("decode");
            let out = processor.process_event(&ev, 1000 + i * 1000);
            if let Some(res) = out.flow_alert
                && res.is_c2_beacon
            {
                beacon_flagged = true;
            }
        }
        assert!(
            beacon_flagged,
            "32 periodic eBPF TcpProbe events must trigger C2 beacon"
        );

        let exec_frame = encode_raw_frame(
            99_000_000_000,
            3333,
            1000,
            1,
            0,
            0,
            0,
            0,
            &[0; 4],
            &[0; 4],
            "/tmp/payload.bin",
        );
        let exec_ev = decode_ebpf_event(&exec_frame).expect("decode exec");
        let exec_out = processor.process_event(&exec_ev, 50_000);
        let alert = exec_out
            .exec_alert
            .expect("suspicious /tmp exec must alert");
        assert!(matches!(
            alert.pattern,
            CorrelationPattern::SuspiciousScriptExecution { process_id: 3333 }
        ));
        assert_eq!(alert.provenance.source, Some(EventSource::Ebpf));
        assert_eq!(
            alert.provenance.raw_event_id.as_deref(),
            Some("sched_process_exec")
        );
    }

    #[test]
    fn test_ebpf_missing_object_reports_clean_error() {
        let err = LiveEbpfCollector::load_and_attach(Path::new("/nonexistent/missing.bpf.o"))
            .err()
            .expect("must fail when object missing");
        assert!(matches!(err, EbpfInitError::ObjectMissing(_)));
    }

    #[test]
    fn test_ebpf_ipc_roundtrip() {
        let sock =
            std::env::temp_dir().join(format!("kavach-ebpf-ipc-{}.sock", std::process::id()));
        let mut server = EbpfIngestServer::bind(&sock).expect("bind ebpf ingest");
        let mut client = EbpfCollectorClient::connect(&sock).expect("connect ebpf client");

        let frame = encode_raw_frame(
            12345,
            100,
            1000,
            1,
            0,
            0,
            0,
            0,
            &[0; 4],
            &[0; 4],
            "/usr/bin/ls",
        );
        let msg = EbpfCollectorMessage::Event(decode_ebpf_event(&frame).expect("decode"));
        client.send(&msg).expect("send");
        drop(client);

        let msgs = server.drain_messages(10);
        assert_eq!(msgs, vec![msg]);
    }

    #[cfg(test)]
    fn test_stage2_flow_verifier() -> Arc<Stage2RuntimeVerifier> {
        use kavach_core::stage2::{
            CalibratedStage2Head, HEAD2A_FEATURE_DIM, HEAD2B_FEATURE_DIM, QuantizedLinear,
            QuantizedMlp, STAGE2_WEIGHTS_SCHEMA_V1, Stage2WeightsBundleV1,
        };

        let mut h2b_w1 = vec![0i8; HEAD2B_FEATURE_DIM * 2];
        for t in 0..HEAD2B_SEQ_STEPS {
            h2b_w1[t * HEAD2B_STEP_FEATURES + 5] = 10;
            h2b_w1[HEAD2B_FEATURE_DIM + t * HEAD2B_STEP_FEATURES + 5] = 10;
        }
        let bundle = Stage2WeightsBundleV1 {
            schema_version: STAGE2_WEIGHTS_SCHEMA_V1.to_string(),
            head2a: CalibratedStage2Head {
                model: QuantizedMlp {
                    dims: vec![HEAD2A_FEATURE_DIM, 2, 1],
                    layers: vec![
                        QuantizedLinear {
                            in_dim: HEAD2A_FEATURE_DIM,
                            out_dim: 2,
                            weights: vec![1; HEAD2A_FEATURE_DIM * 2],
                            bias_i32: vec![0, 0],
                            input_scale: 1.0 / 127.0,
                            weight_scale: 0.01,
                            output_scale: 1.0 / 127.0,
                        },
                        QuantizedLinear {
                            in_dim: 2,
                            out_dim: 1,
                            weights: vec![1, 1],
                            bias_i32: vec![0],
                            input_scale: 1.0 / 127.0,
                            weight_scale: 0.01,
                            output_scale: 1.0 / 127.0,
                        },
                    ],
                },
                threshold: 0.5,
            },
            head2b: CalibratedStage2Head {
                model: QuantizedMlp {
                    dims: vec![HEAD2B_FEATURE_DIM, 2, 1],
                    layers: vec![
                        QuantizedLinear {
                            in_dim: HEAD2B_FEATURE_DIM,
                            out_dim: 2,
                            weights: h2b_w1,
                            bias_i32: vec![0, 0],
                            input_scale: 1.0 / 127.0,
                            weight_scale: 0.05,
                            output_scale: 1.0 / 127.0,
                        },
                        QuantizedLinear {
                            in_dim: 2,
                            out_dim: 1,
                            weights: vec![40, 40],
                            bias_i32: vec![0],
                            input_scale: 1.0 / 127.0,
                            weight_scale: 0.05,
                            output_scale: 1.0 / 127.0,
                        },
                    ],
                },
                threshold: 0.65,
            },
            dataset_manifest_sha256: "a".repeat(64),
            evaluation_report_sha256: "b".repeat(64),
        };
        Arc::new(Stage2RuntimeVerifier::new(bundle).expect("verifier"))
    }

    #[test]
    fn test_ebpf_processor_stage2_flow_escalation() {
        let processor = EbpfTelemetryProcessor::new(
            Arc::new(Mutex::new(TcnEngine::new())),
            Arc::new(Mutex::new(EventSubscriber::new())),
        )
        .with_stage2_verifier(Some(test_stage2_flow_verifier()));

        let mut evaluated = false;
        for i in 1..=64u64 {
            let frame = encode_raw_frame(
                i * 500_000_000,
                777,
                1000,
                3,
                AF_INET,
                40000,
                8443,
                128,
                &[10, 0, 0, 9],
                &[203, 0, 113, 99],
                "implant",
            );
            let ev = decode_ebpf_event(&frame).expect("decode");
            let out = processor.process_event(&ev, i * 500);
            if let Some(s2) = out.stage2_flow {
                assert!(s2.detected_malicious);
                evaluated = true;
            }
        }
        assert!(
            evaluated,
            "64th packet must trigger Stage-2 Head 2B evaluation"
        );
    }

    #[test]
    fn test_parse_proc_stat_is_kthread_handles_napi_and_userspace() {
        let napi = "986 (napi/phy0-0) S 2 0 0 0 -1 2129984 0 0 0 0 0 497 0 0 20 0 1 0 347 0 0 18446744073709551615 0 0 0 0 0 0 0 2147483647 0 0 0 0 17 9 0 0 0 0 0 0 0 0 0 0 0 0 0";
        assert!(parse_proc_stat_is_kthread(napi));

        let user_with_parens = "1234 (Web Content (GPU)) S 1000 1000 1000 0 -1 4194304 0 0 0 0 0 0 0 0 20 0 1 0 100 0 0 0";
        assert!(!parse_proc_stat_is_kthread(user_with_parens));

        let kthread_flag_non_ppid2 =
            "25 (kworker/u16:2) I 1 0 0 0 -1 69238848 0 0 0 0 0 0 0 0 0 -20 1 0 10 0 0 0";
        assert!(parse_proc_stat_is_kthread(kthread_flag_non_ppid2));
    }

    #[test]
    fn test_ebpf_processor_drops_pid_zero_and_non_periodic_bursts() {
        let processor = EbpfTelemetryProcessor::new(
            Arc::new(Mutex::new(TcnEngine::new())),
            Arc::new(Mutex::new(EventSubscriber::new())),
        )
        .with_stage2_verifier(Some(test_stage2_flow_verifier()));

        // PID 0 (swapper/softirq) must never feed beacon tracking or Stage-2 even on periodic 500ms flows.
        for i in 1..=64u64 {
            let frame = encode_raw_frame(
                i * 500_000_000,
                0,
                0,
                3,
                AF_INET,
                40000,
                443,
                128,
                &[10, 0, 0, 9],
                &[203, 0, 113, 99],
                "swapper/0",
            );
            let ev = decode_ebpf_event(&frame).expect("decode");
            let out = processor.process_event(&ev, i * 500);
            assert!(out.flow_alert.is_none());
            assert!(out.stage2_flow.is_none());
            assert!(out.exec_alert.is_none());
        }

        // Fast TLS download bursts (2 ms spacing, mean_dt_s < 0.10 s) must not escalate into Head 2B.
        for i in 1..=64u64 {
            let frame = encode_raw_frame(
                i * 2_000_000,
                12073,
                1000,
                3,
                AF_INET,
                40001,
                443,
                1200,
                &[10, 0, 0, 9],
                &[203, 0, 113, 100],
                "language_server",
            );
            let ev = decode_ebpf_event(&frame).expect("decode");
            let out = processor.process_event(&ev, i * 2);
            assert!(
                out.stage2_flow.is_none(),
                "fast streaming burst must not escalate into Head 2B"
            );
        }

        // High-jitter alternating interactive bursts (1 ms / 600 ms -> mean CV > 0.45) must not escalate.
        let mut ts_ns = 1_000_000_000u64;
        for i in 1..=64u64 {
            ts_ns += if i % 2 == 0 { 1_000_000 } else { 600_000_000 };
            let frame = encode_raw_frame(
                ts_ns,
                11754,
                1000,
                3,
                AF_INET,
                40002,
                443,
                300,
                &[10, 0, 0, 9],
                &[203, 0, 113, 101],
                "antigravity",
            );
            let ev = decode_ebpf_event(&frame).expect("decode");
            let out = processor.process_event(&ev, ts_ns / 1_000_000);
            assert!(
                out.stage2_flow.is_none(),
                "high-jitter interactive HTTPS must not escalate into Head 2B"
            );
        }
    }
}
