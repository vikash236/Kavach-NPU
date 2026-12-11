//! Collector-isolated Linux `fanotify` Tripwire sensor and anti-FP workload policy.
//!
//! Per ADR 010: `FAN_MARK_FILESYSTEM` requires `CAP_SYS_ADMIN` (`fanotify_init(2)`).
//! This module supports running as an isolated collector (`kavach-npu fanotify-collector`)
//! streaming bounded sample events over `AF_UNIX`, or inline in privileged test/soak runs,
//! while unprivileged observer sessions gracefully emit `CoverageDegradedEvent` on `EPERM`.
//!
//! Known exclusions documented in ADR 010: `mmap`/`msync`/`munmap` writes, remote/network
//! filesystems, and cross-mount renames are outside `fanotify` coverage.

use crossbeam_channel::{Receiver, Sender, TrySendError, bounded};
use kavach_core::{
    EnforcementAction, Stage2FileEvaluation, Stage2RuntimeVerifier, is_linux_watch_path,
};
use kavach_events::{CoverageDegradedEvent, CoverageDegradedReason};
use kavach_tripwire::EntropyEngine;
use kavach_tripwire::sliding_window::ProcessBurstEvaluation;
use nix::errno::Errno;
use nix::sys::fanotify::{EventFFlags, Fanotify, InitFlags, MarkFlags, MaskFlags};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet, VecDeque};
use std::fs::File;
use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// Maximum bytes sampled per file event (16 x 4 KiB Tripwire blocks).
pub const MAX_SAMPLE_BYTES: usize = 64 * 1024;

/// Maximum bounded sample queue depth between fanotify reader and entropy worker.
pub const MAX_FANOTIFY_QUEUE_DEPTH: usize = 512;

/// Maximum dedupe cache entries for `(dev, ino, mtime_sec, mtime_nsec, size)`.
pub const MAX_DEDUPE_CACHE_ENTRIES: usize = 4096;

/// Maximum cached process identity entries keyed by `(pid, start_ticks)`.
pub const MAX_PROC_CACHE_ENTRIES: usize = 512;

/// Maximum serialized IPC sample line length (128 KiB).
pub const MAX_COLLECTOR_LINE_BYTES: usize = 128 * 1024;

/// Stable filesystem-object key avoiding path-race bugs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct FileIdentityKey {
    pub dev: u64,
    pub ino: u64,
    pub mtime_sec: i64,
    pub mtime_nsec: i64,
    pub size: u64,
}

/// Bounded LRU-like FIFO dedupe cache for unchanged file writes.
#[derive(Debug)]
pub struct FileDedupeCache {
    capacity: usize,
    order: VecDeque<FileIdentityKey>,
    entries: HashSet<FileIdentityKey>,
}

impl FileDedupeCache {
    pub fn new(capacity: usize) -> Self {
        let cap = capacity.max(1);
        Self {
            capacity: cap,
            order: VecDeque::with_capacity(cap),
            entries: HashSet::with_capacity(cap),
        }
    }

    /// Returns `true` if `key` is new (and records it), `false` if already seen recently.
    pub fn check_and_insert(&mut self, key: FileIdentityKey) -> bool {
        if self.entries.contains(&key) {
            return false;
        }
        if self.order.len() == self.capacity
            && let Some(oldest) = self.order.pop_front()
        {
            self.entries.remove(&oldest);
        }
        self.order.push_back(key);
        self.entries.insert(key);
        true
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// Identity-aware suppression rule (never blanket-matches binary names).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkloadSuppressionRule {
    pub rule_id: String,
    pub executable_sha256: String,
    pub cgroup_prefix: Option<String>,
    pub reason: String,
    pub expires_unix_ms: u64,
}

/// Policy matching verified executable SHA-256 + optional cgroup scope + expiry.
#[derive(Debug, Clone, Default)]
pub struct WorkloadSuppressionPolicy {
    rules: Vec<WorkloadSuppressionRule>,
}

impl WorkloadSuppressionPolicy {
    pub fn new(rules: Vec<WorkloadSuppressionRule>) -> Self {
        Self { rules }
    }

    /// Returns the matching active rule if executable hash, cgroup, and expiry all match.
    pub fn match_workload(
        &self,
        exe_sha256: Option<&str>,
        cgroup: Option<&str>,
        now_unix_ms: u64,
    ) -> Option<&WorkloadSuppressionRule> {
        let hash = exe_sha256?;
        self.rules.iter().find(|rule| {
            if now_unix_ms > rule.expires_unix_ms {
                return false;
            }
            if !rule.executable_sha256.eq_ignore_ascii_case(hash) {
                return false;
            }
            if let Some(ref required_cg) = rule.cgroup_prefix {
                match cgroup {
                    Some(actual_cg) => actual_cg.contains(required_cg),
                    None => false,
                }
            } else {
                true
            }
        })
    }
}

/// Parses field 22 (`starttime` ticks) from `/proc/<pid>/stat`, safely handling `comm` with spaces/parens.
pub fn parse_proc_stat_starttime(raw: &str) -> Option<u64> {
    kavach_core::parse_linux_proc_starttime(raw)
}

/// Parses the primary cgroup v2 path from `/proc/<pid>/cgroup` (line `0::<path>`).
pub fn parse_proc_cgroup(raw: &str) -> Option<String> {
    raw.lines()
        .find_map(|line| line.strip_prefix("0::"))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
}

#[derive(Debug, Clone)]
struct CachedProcIdentity {
    exe_sha256: String,
    cgroup: Option<String>,
}

/// Bounded process identity cache keyed by `(pid, start_ticks)` to defeat PID reuse.
#[derive(Debug)]
pub struct ProcessIdentityCache {
    capacity: usize,
    order: VecDeque<(u32, u64)>,
    entries: HashMap<(u32, u64), CachedProcIdentity>,
}

impl ProcessIdentityCache {
    pub fn new(capacity: usize) -> Self {
        let cap = capacity.max(1);
        Self {
            capacity: cap,
            order: VecDeque::with_capacity(cap),
            entries: HashMap::with_capacity(cap),
        }
    }

    /// Resolves `(start_ticks, exe_sha256, cgroup)` for `pid` from `/proc`, caching by `(pid, start_ticks)`.
    pub fn resolve(&mut self, pid: u32) -> (Option<u64>, Option<String>, Option<String>) {
        if pid == 0 {
            return (None, None, None);
        }
        let stat_raw = match std::fs::read_to_string(format!("/proc/{pid}/stat")) {
            Ok(s) => s,
            Err(_) => return (None, None, None),
        };
        let Some(start_ticks) = parse_proc_stat_starttime(&stat_raw) else {
            return (None, None, None);
        };
        let key = (pid, start_ticks);
        if let Some(cached) = self.entries.get(&key) {
            return (
                Some(start_ticks),
                Some(cached.exe_sha256.clone()),
                cached.cgroup.clone(),
            );
        }

        let cgroup = std::fs::read_to_string(format!("/proc/{pid}/cgroup"))
            .ok()
            .and_then(|raw| parse_proc_cgroup(&raw));

        let exe_sha256 =
            hash_file_bounded(&PathBuf::from(format!("/proc/{pid}/exe")), 16 * 1024 * 1024);
        if let Some(ref hash) = exe_sha256 {
            if self.order.len() == self.capacity
                && let Some(oldest) = self.order.pop_front()
            {
                self.entries.remove(&oldest);
            }
            self.order.push_back(key);
            self.entries.insert(
                key,
                CachedProcIdentity {
                    exe_sha256: hash.clone(),
                    cgroup: cgroup.clone(),
                },
            );
        }

        (Some(start_ticks), exe_sha256, cgroup)
    }
}

fn hash_file_bounded(path: &Path, max_bytes: usize) -> Option<String> {
    let mut file = File::open(path).ok()?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 8192];
    let mut remaining = max_bytes;
    while remaining > 0 {
        let to_read = remaining.min(buf.len());
        let n = file.read(&mut buf[..to_read]).ok()?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        remaining -= n;
    }
    let digest = hasher.finalize();
    let mut hex_out = String::with_capacity(digest.len() * 2);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut hex_out, "{byte:02x}");
    }
    Some(hex_out)
}

/// Normalized sample job emitted by the fanotify collector for async entropy analysis.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FanotifySampleJob {
    pub pid: u32,
    pub start_ticks: Option<u64>,
    pub file_id: FileIdentityKey,
    pub path: String,
    pub is_rename: bool,
    pub payload: Vec<u8>,
    pub timestamp_unix_ms: u64,
    pub cgroup: Option<String>,
    pub exe_sha256: Option<String>,
}

/// Evaluation outcome produced by the Tripwire entropy worker.
#[derive(Debug, Clone, PartialEq)]
pub struct TripwireSampleOutcome {
    pub file_id: FileIdentityKey,
    pub path: String,
    pub pid: u32,
    pub start_ticks: Option<u64>,
    pub burst: Option<ProcessBurstEvaluation>,
    pub stage2: Option<Stage2FileEvaluation>,
    pub suppressed_by: Option<WorkloadSuppressionRule>,
}

/// Pure-Rust Tripwire evaluator pairing `EntropyEngine` with identity-aware suppression and Stage-2 Head 2A escalation.
pub struct FanotifyTripwireEvaluator {
    engine: EntropyEngine,
    suppression: WorkloadSuppressionPolicy,
    stage2: Option<Arc<Stage2RuntimeVerifier>>,
}

impl FanotifyTripwireEvaluator {
    pub fn new(suppression: WorkloadSuppressionPolicy) -> Self {
        Self {
            engine: EntropyEngine::new(),
            suppression,
            stage2: None,
        }
    }

    pub fn with_stage2_verifier(mut self, verifier: Option<Arc<Stage2RuntimeVerifier>>) -> Self {
        self.stage2 = verifier;
        self
    }

    pub fn engine(&self) -> &EntropyEngine {
        &self.engine
    }

    /// Evaluates a sample job without mutating host state (Observer Mode).
    pub fn evaluate_job(&mut self, job: FanotifySampleJob) -> TripwireSampleOutcome {
        if let Some(rule) = self
            .suppression
            .match_workload(
                job.exe_sha256.as_deref(),
                job.cgroup.as_deref(),
                job.timestamp_unix_ms,
            )
            .cloned()
        {
            return TripwireSampleOutcome {
                file_id: job.file_id,
                path: job.path,
                pid: job.pid,
                start_ticks: job.start_ticks,
                burst: None,
                stage2: None,
                suppressed_by: Some(rule),
            };
        }

        let mut burst = self.engine.ingest_operation(
            job.pid,
            &job.path,
            &job.payload,
            job.is_rename,
            job.timestamp_unix_ms,
        );

        let stage2 = self.stage2.as_ref().map(|verifier| {
            let window = &job.payload[..job.payload.len().min(4096)];
            verifier.evaluate_file_write(window, job.timestamp_unix_ms)
        });

        // ADR 010 Observer invariant: never propose host suspension when active-containment is absent.
        if !cfg!(feature = "active-containment")
            && let Some(ref mut eval) = burst
            && eval.recommended_action != EnforcementAction::Alert
        {
            eval.recommended_action = EnforcementAction::Alert;
        }

        TripwireSampleOutcome {
            file_id: job.file_id,
            path: job.path,
            pid: job.pid,
            start_ticks: job.start_ticks,
            burst,
            stage2,
            suppressed_by: None,
        }
    }
}

/// Bounded async worker pool offloading file entropy scoring from the fanotify reader.
pub struct TripwireWorkerPool {
    tx: Sender<FanotifySampleJob>,
    rx: Receiver<TripwireSampleOutcome>,
    dropped_jobs: Arc<AtomicU64>,
    evaluator: Arc<Mutex<FanotifyTripwireEvaluator>>,
}

impl TripwireWorkerPool {
    pub fn spawn(suppression: WorkloadSuppressionPolicy) -> Self {
        Self::spawn_with_stage2(suppression, None)
    }

    pub fn spawn_with_stage2(
        suppression: WorkloadSuppressionPolicy,
        stage2: Option<Arc<Stage2RuntimeVerifier>>,
    ) -> Self {
        let (job_tx, job_rx) = bounded::<FanotifySampleJob>(MAX_FANOTIFY_QUEUE_DEPTH);
        let (out_tx, out_rx) = bounded::<TripwireSampleOutcome>(MAX_FANOTIFY_QUEUE_DEPTH);
        let dropped_jobs = Arc::new(AtomicU64::new(0));
        let evaluator = Arc::new(Mutex::new(
            FanotifyTripwireEvaluator::new(suppression).with_stage2_verifier(stage2),
        ));
        let eval_ref = Arc::clone(&evaluator);
        let dropped_ref = Arc::clone(&dropped_jobs);

        std::thread::spawn(move || {
            while let Ok(job) = job_rx.recv() {
                let outcome = match eval_ref.lock() {
                    Ok(mut guard) => guard.evaluate_job(job),
                    Err(_) => continue,
                };
                if out_tx.try_send(outcome).is_err() {
                    dropped_ref.fetch_add(1, Ordering::Relaxed);
                }
            }
        });

        Self {
            tx: job_tx,
            rx: out_rx,
            dropped_jobs,
            evaluator,
        }
    }

    pub fn try_submit(&self, job: FanotifySampleJob) -> Result<(), CoverageDegradedEvent> {
        match self.tx.try_send(job) {
            Ok(()) => Ok(()),
            Err(TrySendError::Full(j)) => {
                self.dropped_jobs.fetch_add(1, Ordering::Relaxed);
                Err(CoverageDegradedEvent {
                    reason: CoverageDegradedReason::FanotifyQueueOverflow,
                    timestamp_unix_ms: j.timestamp_unix_ms,
                    detail: "fanotify worker pool queue saturated".into(),
                })
            }
            Err(TrySendError::Disconnected(j)) => Err(CoverageDegradedEvent {
                reason: CoverageDegradedReason::FanotifyQueueOverflow,
                timestamp_unix_ms: j.timestamp_unix_ms,
                detail: "fanotify worker pool disconnected".into(),
            }),
        }
    }

    pub fn drain_outcomes(&self, max_items: usize) -> Vec<TripwireSampleOutcome> {
        let mut out = Vec::with_capacity(max_items.min(32));
        for _ in 0..max_items {
            match self.rx.try_recv() {
                Ok(item) => out.push(item),
                Err(_) => break,
            }
        }
        out
    }

    pub fn take_dropped_count(&self) -> u64 {
        self.dropped_jobs.swap(0, Ordering::Relaxed)
    }

    pub fn evaluator(&self) -> &Arc<Mutex<FanotifyTripwireEvaluator>> {
        &self.evaluator
    }
}

/// Errors initializing the `fanotify` group (`EPERM` expected when lacking `CAP_SYS_ADMIN`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FanotifyInitError {
    PermissionDenied,
    Unsupported(String),
}

impl std::fmt::Display for FanotifyInitError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::PermissionDenied => write!(
                f,
                "fanotify_init denied (EPERM): FAN_MARK_MOUNT requires isolated collector with CAP_SYS_ADMIN"
            ),
            Self::Unsupported(msg) => write!(f, "fanotify unavailable: {msg}"),
        }
    }
}

/// Live `fanotify` mount-marking collector (runs only with `CAP_SYS_ADMIN`).
pub struct LiveFanotifyCollector {
    group: Fanotify,
    dedupe: FileDedupeCache,
    proc_cache: ProcessIdentityCache,
    self_pid: i32,
}

impl LiveFanotifyCollector {
    /// Initializes a non-blocking notification-only `fanotify` group on `watch_roots`.
    pub fn init(watch_roots: &[&str]) -> Result<Self, FanotifyInitError> {
        let group = Fanotify::init(
            InitFlags::FAN_CLASS_NOTIF | InitFlags::FAN_NONBLOCK | InitFlags::FAN_CLOEXEC,
            EventFFlags::O_RDONLY | EventFFlags::O_LARGEFILE | EventFFlags::O_CLOEXEC,
        )
        .map_err(|err| match err {
            Errno::EPERM => FanotifyInitError::PermissionDenied,
            other => FanotifyInitError::Unsupported(other.to_string()),
        })?;

        // Note: FAN_Q_OVERFLOW is an outgoing kernel notification event, not a valid fanotify_mark
        // input mask (passing it in mark() can fail with EINVAL). The kernel delivers it automatically.
        // Use FAN_MARK_FILESYSTEM so events across the host superblock still deliver inside
        // hardened `ProtectSystem=strict` / `ReadOnlyPaths=/` mount namespaces.
        let mask = MaskFlags::FAN_CLOSE_WRITE | MaskFlags::FAN_MODIFY;
        let mut marked_devs = HashSet::new();
        for &root in watch_roots {
            let path = Path::new(root);
            if let Ok(meta) = std::fs::metadata(path) {
                if !marked_devs.insert(meta.dev()) {
                    continue;
                }
                group
                    .mark(
                        MarkFlags::FAN_MARK_ADD | MarkFlags::FAN_MARK_FILESYSTEM,
                        mask,
                        None::<i32>,
                        Some(path),
                    )
                    .map_err(|err| match err {
                        Errno::EPERM => FanotifyInitError::PermissionDenied,
                        other => FanotifyInitError::Unsupported(format!("{root}: {other}")),
                    })?;
            }
        }

        Ok(Self {
            group,
            dedupe: FileDedupeCache::new(MAX_DEDUPE_CACHE_ENTRIES),
            proc_cache: ProcessIdentityCache::new(MAX_PROC_CACHE_ENTRIES),
            self_pid: std::process::id() as i32,
        })
    }

    /// Reads pending fanotify events without blocking and produces sample jobs + degraded signals.
    pub fn poll_events(
        &mut self,
        now_unix_ms: u64,
    ) -> (Vec<FanotifySampleJob>, Vec<CoverageDegradedEvent>) {
        let mut jobs = Vec::new();
        let mut degraded = Vec::new();

        let events = match self.group.read_events() {
            Ok(ev) => ev,
            Err(Errno::EAGAIN) => return (jobs, degraded),
            Err(err) => {
                degraded.push(CoverageDegradedEvent {
                    reason: CoverageDegradedReason::FanotifyFsError,
                    timestamp_unix_ms: now_unix_ms,
                    detail: format!("fanotify read_events error: {err}"),
                });
                return (jobs, degraded);
            }
        };

        for ev in events {
            let mask = ev.mask();
            if mask.contains(MaskFlags::FAN_Q_OVERFLOW) {
                degraded.push(CoverageDegradedEvent {
                    reason: CoverageDegradedReason::FanotifyQueueOverflow,
                    timestamp_unix_ms: now_unix_ms,
                    detail: "kernel fanotify queue overflowed (FAN_Q_OVERFLOW)".into(),
                });
                continue;
            }
            if mask.contains(MaskFlags::FAN_FS_ERROR) {
                degraded.push(CoverageDegradedEvent {
                    reason: CoverageDegradedReason::FanotifyFsError,
                    timestamp_unix_ms: now_unix_ms,
                    detail: "filesystem error reported by fanotify (FAN_FS_ERROR)".into(),
                });
                continue;
            }
            if ev.pid() == self.self_pid || ev.pid() <= 0 {
                continue;
            }
            let Some(bfd) = ev.fd() else {
                degraded.push(CoverageDegradedEvent {
                    reason: CoverageDegradedReason::FanotifyHandleUnresolved,
                    timestamp_unix_ms: now_unix_ms,
                    detail: "fanotify event missing file descriptor".into(),
                });
                continue;
            };

            let raw_fd = std::os::unix::io::AsRawFd::as_raw_fd(&bfd);
            let link_path = std::fs::read_link(format!("/proc/self/fd/{raw_fd}")).ok();
            let Some(resolved_path) = link_path else {
                degraded.push(CoverageDegradedEvent {
                    reason: CoverageDegradedReason::FanotifyHandleUnresolved,
                    timestamp_unix_ms: now_unix_ms,
                    detail: "unable to resolve /proc/self/fd path".into(),
                });
                continue;
            };

            if !is_linux_watch_path(&resolved_path) {
                continue;
            }

            let Ok(owned_fd) = bfd.try_clone_to_owned() else {
                continue;
            };
            let mut file = File::from(owned_fd);
            let Ok(meta) = file.metadata() else {
                continue;
            };
            if !meta.is_file() {
                continue;
            }

            let file_id = FileIdentityKey {
                dev: meta.dev(),
                ino: meta.ino(),
                mtime_sec: meta.mtime(),
                mtime_nsec: meta.mtime_nsec(),
                size: meta.size(),
            };
            if !self.dedupe.check_and_insert(file_id) {
                continue;
            }

            let mut payload = vec![0u8; MAX_SAMPLE_BYTES];
            let n = match file.read(&mut payload) {
                Ok(n) => n,
                Err(_) => continue,
            };
            payload.truncate(n);

            let pid = ev.pid() as u32;
            let (start_ticks, exe_sha256, cgroup) = self.proc_cache.resolve(pid);

            jobs.push(FanotifySampleJob {
                pid,
                start_ticks,
                file_id,
                path: resolved_path.to_string_lossy().into_owned(),
                is_rename: mask.contains(MaskFlags::FAN_MOVED_TO),
                payload,
                timestamp_unix_ms: now_unix_ms,
                cgroup,
                exe_sha256,
            });
        }

        (jobs, degraded)
    }
}

/// Framed collector message sent over `AF_UNIX` from isolated collector to detector.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CollectorMessage {
    Sample(FanotifySampleJob),
    Degraded {
        reason: String,
        timestamp_unix_ms: u64,
        detail: String,
    },
}

/// Resolves the collector-to-detector `AF_UNIX` socket path.
pub fn default_collector_socket_path() -> PathBuf {
    if let Some(override_path) = std::env::var_os("KAVACH_FANOTIFY_SOCKET")
        && !override_path.is_empty()
    {
        return PathBuf::from(override_path);
    }
    std::env::var_os("XDG_RUNTIME_DIR")
        .map(PathBuf::from)
        .map(|dir| dir.join("kavach-fanotify.sock"))
        .unwrap_or_else(|| PathBuf::from("/run/kavach/fanotify.sock"))
}

/// Non-blocking `AF_UNIX` client used by isolated `kavach-npu fanotify-collector`.
pub struct CollectorClient {
    stream: UnixStream,
}

impl CollectorClient {
    pub fn connect(path: &Path) -> std::io::Result<Self> {
        let stream = UnixStream::connect(path)?;
        stream.set_write_timeout(Some(Duration::from_millis(50)))?;
        Ok(Self { stream })
    }

    pub fn send(&mut self, msg: &CollectorMessage) -> std::io::Result<()> {
        use std::io::Write;
        let mut line = serde_json::to_string(msg)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        if line.len() >= MAX_COLLECTOR_LINE_BYTES {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "collector message exceeds maximum size",
            ));
        }
        line.push('\n');
        self.stream.write_all(line.as_bytes())
    }
}

/// Non-blocking `AF_UNIX` server receiving `CollectorMessage` lines from `kavach-fanotify-collector`.
pub struct CollectorIngestServer {
    listener: UnixListener,
    socket_path: PathBuf,
    clients: Vec<std::io::BufReader<UnixStream>>,
}

impl CollectorIngestServer {
    pub fn bind(path: &Path) -> std::io::Result<Self> {
        use std::os::unix::fs::PermissionsExt;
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
                        self.clients.push(std::io::BufReader::new(stream));
                    }
                }
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(_) => break,
            }
        }
    }

    /// Drains up to `max_messages` non-blocking collector messages, pruning closed clients.
    pub fn drain_messages(&mut self, max_messages: usize) -> Vec<CollectorMessage> {
        use std::io::BufRead;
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
                        if line.len() <= MAX_COLLECTOR_LINE_BYTES
                            && let Ok(msg) = serde_json::from_str::<CollectorMessage>(line.trim())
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

impl Drop for CollectorIngestServer {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.socket_path);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn high_entropy_sample(seed_offset: u32) -> Vec<u8> {
        let mut out = Vec::with_capacity(8192);
        let mut state = 0xCAFE_BABEu32.wrapping_add(seed_offset * 31);
        for _ in 0..8192 {
            state = state.wrapping_mul(1664525).wrapping_add(1013904223);
            out.push((state >> 16) as u8);
        }
        out
    }

    #[test]
    fn test_file_dedupe_cache_eviction_and_mtime_change() {
        let mut cache = FileDedupeCache::new(2);
        let k1 = FileIdentityKey {
            dev: 1,
            ino: 100,
            mtime_sec: 10,
            mtime_nsec: 0,
            size: 4096,
        };
        let k2 = FileIdentityKey { ino: 101, ..k1 };
        let k3 = FileIdentityKey { ino: 102, ..k1 };
        let k1_modified = FileIdentityKey {
            mtime_sec: 11,
            ..k1
        };

        assert!(cache.check_and_insert(k1));
        assert!(!cache.check_and_insert(k1));
        assert!(cache.check_and_insert(k1_modified));
        assert!(cache.check_and_insert(k2));
        assert_eq!(cache.len(), 2);
        assert!(cache.check_and_insert(k3));
        assert_eq!(cache.len(), 2);
        // k1_modified was evicted when k3 arrived.
        assert!(cache.check_and_insert(k1_modified));
    }

    #[test]
    fn test_parse_proc_stat_handles_spaces_and_parens_in_comm() {
        let line = "1234 (Web Content (1)) S 1 1234 1234 0 -1 4194304 100 0 0 0 10 2 0 0 20 0 4 0 987654 10000 50";
        assert_eq!(parse_proc_stat_starttime(line), Some(987654));
        assert_eq!(parse_proc_stat_starttime("malformed"), None);
    }

    #[test]
    fn test_parse_proc_cgroup_extracts_unified_slice() {
        let raw = "0::/user.slice/user-1000.slice/session-2.scope\n";
        assert_eq!(
            parse_proc_cgroup(raw).as_deref(),
            Some("/user.slice/user-1000.slice/session-2.scope")
        );
    }

    #[test]
    fn test_identity_aware_suppression_does_not_blanket_ignore_by_name() {
        let trusted_hash = "ab".repeat(32);
        let policy = WorkloadSuppressionPolicy::new(vec![WorkloadSuppressionRule {
            rule_id: "cargo-build".into(),
            executable_sha256: trusted_hash.clone(),
            cgroup_prefix: Some("cargo.scope".into()),
            reason: "verified rustc build".into(),
            expires_unix_ms: 50_000,
        }]);
        let mut evaluator = FanotifyTripwireEvaluator::new(policy);

        // Unverified binary writing high entropy in /home must NOT be suppressed.
        for i in 1..=3 {
            let outcome = evaluator.evaluate_job(FanotifySampleJob {
                pid: 9999,
                start_ticks: Some(42),
                file_id: FileIdentityKey {
                    dev: 1,
                    ino: i,
                    mtime_sec: 1,
                    mtime_nsec: 0,
                    size: 8192,
                },
                path: format!("/home/user/docs/file_{i}.locked"),
                is_rename: false,
                payload: high_entropy_sample(i as u32),
                timestamp_unix_ms: 10_000 + i * 5,
                cgroup: Some("/user.slice/cargo.scope".into()),
                exe_sha256: Some("cd".repeat(32)),
            });
            assert!(outcome.suppressed_by.is_none());
            if i == 3 {
                let burst = outcome.burst.expect("must detect high entropy burst");
                assert_eq!(burst.distinct_files.len(), 3);
                #[cfg(not(feature = "active-containment"))]
                assert_eq!(burst.recommended_action, EnforcementAction::Alert);
            }
        }

        // Verified executable + cgroup before expiry IS suppressed with explicit rule reason.
        let suppressed = evaluator.evaluate_job(FanotifySampleJob {
            pid: 8888,
            start_ticks: Some(50),
            file_id: FileIdentityKey {
                dev: 1,
                ino: 99,
                mtime_sec: 1,
                mtime_nsec: 0,
                size: 8192,
            },
            path: "/home/user/archive.zst".into(),
            is_rename: false,
            payload: high_entropy_sample(99),
            timestamp_unix_ms: 20_000,
            cgroup: Some("/user.slice/cargo.scope".into()),
            exe_sha256: Some(trusted_hash),
        });
        assert!(suppressed.burst.is_none());
        assert_eq!(
            suppressed.suppressed_by.expect("suppression rule").rule_id,
            "cargo-build"
        );
    }

    #[test]
    fn test_worker_pool_evaluates_async_samples() {
        let pool = TripwireWorkerPool::spawn(WorkloadSuppressionPolicy::default());
        for i in 1..=3 {
            pool.try_submit(FanotifySampleJob {
                pid: 4444,
                start_ticks: Some(11),
                file_id: FileIdentityKey {
                    dev: 1,
                    ino: i,
                    mtime_sec: 1,
                    mtime_nsec: 0,
                    size: 8192,
                },
                path: format!("/home/user/important_{i}.enc"),
                is_rename: false,
                payload: high_entropy_sample(i as u32),
                timestamp_unix_ms: 1_000 + i * 5,
                cgroup: None,
                exe_sha256: None,
            })
            .expect("submit sample");
        }
        std::thread::sleep(Duration::from_millis(50));
        let outcomes = pool.drain_outcomes(10);
        assert_eq!(outcomes.len(), 3);
        assert!(outcomes.iter().any(|o| o.burst.is_some()));
    }

    #[test]
    fn test_collector_ingest_ipc_roundtrip() {
        let sock =
            std::env::temp_dir().join(format!("kavach-fanotify-ipc-{}.sock", std::process::id()));
        let mut server = CollectorIngestServer::bind(&sock).expect("bind ingest server");
        let mut client = CollectorClient::connect(&sock).expect("connect collector");

        let msg = CollectorMessage::Sample(FanotifySampleJob {
            pid: 777,
            start_ticks: Some(123),
            file_id: FileIdentityKey {
                dev: 8,
                ino: 99,
                mtime_sec: 1,
                mtime_nsec: 2,
                size: 4096,
            },
            path: "/home/user/test.dat".into(),
            is_rename: false,
            payload: vec![1, 2, 3, 4],
            timestamp_unix_ms: 9999,
            cgroup: None,
            exe_sha256: None,
        });
        client.send(&msg).expect("send sample");
        drop(client);

        let msgs = server.drain_messages(10);
        assert_eq!(msgs, vec![msg]);
    }

    #[test]
    fn test_fanotify_stage2_catches_sparse_encryption_missed_by_stage1() {
        use kavach_core::stage2::{
            CalibratedStage2Head, HEAD2A_FEATURE_DIM, HEAD2B_FEATURE_DIM, QuantizedLinear,
            QuantizedMlp, STAGE2_WEIGHTS_SCHEMA_V1, Stage2WeightsBundleV1,
        };

        // Construct a verifier whose Head 2A responds strongly to local sub-block entropy spread (feat[229]).
        let mut w1 = vec![0i8; HEAD2A_FEATURE_DIM * 2];
        w1[229] = 60;
        w1[HEAD2A_FEATURE_DIM + 229] = 60;
        let bundle = Stage2WeightsBundleV1 {
            schema_version: STAGE2_WEIGHTS_SCHEMA_V1.to_string(),
            head2a: CalibratedStage2Head {
                model: QuantizedMlp {
                    dims: vec![HEAD2A_FEATURE_DIM, 2, 1],
                    layers: vec![
                        QuantizedLinear {
                            in_dim: HEAD2A_FEATURE_DIM,
                            out_dim: 2,
                            weights: w1,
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
            head2b: CalibratedStage2Head {
                model: QuantizedMlp {
                    dims: vec![HEAD2B_FEATURE_DIM, 2, 1],
                    layers: vec![
                        QuantizedLinear {
                            in_dim: HEAD2B_FEATURE_DIM,
                            out_dim: 2,
                            weights: vec![1; HEAD2B_FEATURE_DIM * 2],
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
            dataset_manifest_sha256: "a".repeat(64),
            evaluation_report_sha256: "b".repeat(64),
        };
        let verifier = Arc::new(Stage2RuntimeVerifier::new(bundle).expect("verifier"));
        let mut evaluator = FanotifyTripwireEvaluator::new(WorkloadSuppressionPolicy::default())
            .with_stage2_verifier(Some(verifier));

        // 1 KiB uniform-looking stripe inside 4 KiB zeroed file: global Shannon ~4.5 (missed by 7.95 threshold).
        let mut sparse = vec![0u8; 4096];
        for (i, slot) in sparse[..1024].iter_mut().enumerate() {
            *slot = ((i.wrapping_mul(173) ^ (i >> 3)) & 0xFF) as u8;
        }
        let outcome = evaluator.evaluate_job(FanotifySampleJob {
            pid: 5150,
            start_ticks: Some(10),
            file_id: FileIdentityKey {
                dev: 1,
                ino: 42,
                mtime_sec: 1,
                mtime_nsec: 0,
                size: 4096,
            },
            path: "/home/user/doc_sparse.bin".into(),
            is_rename: false,
            payload: sparse,
            timestamp_unix_ms: 5_000,
            cgroup: None,
            exe_sha256: None,
        });
        let burst = outcome.burst.expect("stage1 returns evaluation summary");
        assert!(
            !burst.entropy_summary.is_anomalous && burst.entropy_summary.max_entropy < 7.95,
            "single 4 KiB sparse stripe must fall below Stage-1 scalar 7.95 entropy threshold (got {:?})",
            burst.entropy_summary
        );
        let s2 = outcome.stage2.expect("stage2 evaluated");
        assert!(s2.escalated);
        assert!(s2.detected_malicious);
    }
}
