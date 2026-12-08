//! Linux systemd-journald reader, cursor-gap tracker, and security event normalizer.
//!
//! Operates unprivileged under `systemd-journal` group membership (zero `CAP_SYS_ADMIN`,
//! zero `unsafe`), maintaining bounded queues and emitting `CoverageDegradedEvent` on
//! sequence gaps, boot jumps, or channel saturation.

use crossbeam_channel::{Receiver, TrySendError, bounded};
use kavach_events::{
    CoverageDegradedEvent, CoverageDegradedReason, EventAnomalyAlert, EventProvenance, EventSource,
    EventSubscriber, LinuxSecurityEventRecord, SecurityEventKind,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::VecDeque;
use std::io::{BufRead, BufReader};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;

/// Maximum JSON line length accepted from journald (64 KiB).
pub const MAX_JOURNAL_LINE_BYTES: usize = 64 * 1024;

/// Maximum bounded channel depth for live journal streaming.
pub const MAX_JOURNAL_QUEUE_DEPTH: usize = 1024;

/// Maximum degraded coverage events retained per consumer.
pub const MAX_DEGRADED_HISTORY: usize = 64;

/// Persisted cursor/sequence state for journal gap detection across restarts.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct JournalCursorState {
    pub boot_id: Option<String>,
    pub seqnum_id: Option<String>,
    pub last_seqnum: Option<u64>,
    pub cursor: Option<String>,
}

impl JournalCursorState {
    /// Loads persisted cursor state if present; returns default if missing or unreadable.
    pub fn load_from_file(path: &Path) -> Self {
        match std::fs::read_to_string(path) {
            Ok(raw) => serde_json::from_str(&raw).unwrap_or_default(),
            Err(_) => Self::default(),
        }
    }

    /// Atomically persists cursor state via temp file + rename.
    pub fn save_atomic(&self, path: &Path) -> std::io::Result<()> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let json = serde_json::to_string_pretty(self)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        let tmp_path = path.with_extension("tmp");
        std::fs::write(&tmp_path, json)?;
        std::fs::rename(&tmp_path, path)
    }
}

/// Parsed fields extracted from a single `journalctl -o json` record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JournalEntry {
    pub cursor: Option<String>,
    pub boot_id: Option<String>,
    pub seqnum_id: Option<String>,
    pub seqnum: Option<u64>,
    pub timestamp_unix_ms: u64,
    pub pid: u32,
    pub uid: Option<u32>,
    pub comm: String,
    pub syslog_identifier: String,
    pub unit: String,
    pub message: String,
}

fn json_str_field(obj: &serde_json::Map<String, Value>, key: &str) -> Option<String> {
    match obj.get(key)? {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Array(bytes) => {
            let raw: Vec<u8> = bytes
                .iter()
                .filter_map(|v| v.as_u64().and_then(|n| u8::try_from(n).ok()))
                .collect();
            Some(String::from_utf8_lossy(&raw).into_owned())
        }
        _ => None,
    }
}

/// Parses a single JSON line produced by `journalctl -o json`.
pub fn parse_journal_json_line(line: &str) -> Result<JournalEntry, String> {
    if line.len() > MAX_JOURNAL_LINE_BYTES {
        return Err(format!(
            "journal JSON line exceeds {MAX_JOURNAL_LINE_BYTES} bytes"
        ));
    }

    let value: Value =
        serde_json::from_str(line).map_err(|e| format!("invalid journal JSON: {e}"))?;
    let obj = value
        .as_object()
        .ok_or_else(|| "journal JSON entry is not an object".to_string())?;

    let cursor = json_str_field(obj, "__CURSOR");
    let boot_id = json_str_field(obj, "_BOOT_ID");
    let seqnum_id = json_str_field(obj, "__SEQNUM_ID");
    let seqnum = json_str_field(obj, "__SEQNUM").and_then(|s| s.parse::<u64>().ok());

    let timestamp_unix_ms = json_str_field(obj, "__REALTIME_TIMESTAMP")
        .and_then(|s| s.parse::<u64>().ok())
        .map(|us| us / 1000)
        .unwrap_or(0);

    let pid = json_str_field(obj, "_PID")
        .and_then(|s| s.parse::<u32>().ok())
        .unwrap_or(0);
    let uid = json_str_field(obj, "_UID").and_then(|s| s.parse::<u32>().ok());

    let comm = json_str_field(obj, "_COMM").unwrap_or_default();
    let syslog_identifier = json_str_field(obj, "SYSLOG_IDENTIFIER").unwrap_or_default();
    let unit = json_str_field(obj, "UNIT")
        .or_else(|| json_str_field(obj, "_SYSTEMD_UNIT"))
        .unwrap_or_default();
    let message = json_str_field(obj, "MESSAGE").unwrap_or_default();

    Ok(JournalEntry {
        cursor,
        boot_id,
        seqnum_id,
        seqnum,
        timestamp_unix_ms,
        pid,
        uid,
        comm,
        syslog_identifier,
        unit,
        message,
    })
}

/// Tracks journal sequence continuity and raises `CoverageDegradedEvent` on gaps.
#[derive(Debug, Default)]
pub struct JournalCursorTracker {
    state: JournalCursorState,
}

impl JournalCursorTracker {
    pub fn new(initial_state: JournalCursorState) -> Self {
        Self {
            state: initial_state,
        }
    }

    pub fn state(&self) -> &JournalCursorState {
        &self.state
    }

    /// Advances cursor state and reports if sequence numbers skipped or boot ID changed.
    pub fn advance(&mut self, entry: &JournalEntry) -> Option<CoverageDegradedEvent> {
        let mut degraded = None;

        if let (Some(prev_boot), Some(curr_boot)) = (&self.state.boot_id, &entry.boot_id)
            && prev_boot != curr_boot
        {
            degraded = Some(CoverageDegradedEvent {
                reason: CoverageDegradedReason::JournalCursorGap {
                    boot_id: Some(curr_boot.clone()),
                },
                timestamp_unix_ms: entry.timestamp_unix_ms,
                detail: format!("journal boot_id changed from {prev_boot} to {curr_boot}"),
            });
        } else if let (Some(prev_id), Some(curr_id), Some(prev_seq), Some(curr_seq)) = (
            &self.state.seqnum_id,
            &entry.seqnum_id,
            self.state.last_seqnum,
            entry.seqnum,
        ) && prev_id == curr_id
            && curr_seq > prev_seq.saturating_add(1)
        {
            let missed = curr_seq.saturating_sub(prev_seq + 1);
            degraded = Some(CoverageDegradedEvent {
                reason: CoverageDegradedReason::JournalCursorGap {
                    boot_id: entry.boot_id.clone(),
                },
                timestamp_unix_ms: entry.timestamp_unix_ms,
                detail: format!(
                    "journal sequence gap detected: missed {missed} record(s) ({prev_seq} -> {curr_seq})"
                ),
            });
        }

        if entry.boot_id.is_some() {
            self.state.boot_id = entry.boot_id.clone();
        }
        if entry.seqnum_id.is_some() {
            self.state.seqnum_id = entry.seqnum_id.clone();
        }
        if entry.seqnum.is_some() {
            self.state.last_seqnum = entry.seqnum;
        }
        if entry.cursor.is_some() {
            self.state.cursor = entry.cursor.clone();
        }

        degraded
    }
}

fn extract_pam_user(msg: &str) -> String {
    for prefix in ["for user ", "user=", "for invalid user ", "for "] {
        if let Some(idx) = msg.find(prefix) {
            let rest = &msg[idx + prefix.len()..];
            let token = rest
                .split(|c: char| c.is_whitespace() || c == '(' || c == ';' || c == ':')
                .next()
                .unwrap_or("")
                .trim();
            if !token.is_empty() {
                return token.to_string();
            }
        }
    }
    "unknown".to_string()
}

/// Classifies a parsed journal entry into an OS-neutral `LinuxSecurityEventRecord` if security-relevant.
pub fn classify_journal_entry(entry: &JournalEntry) -> Option<LinuxSecurityEventRecord> {
    let id = if !entry.syslog_identifier.is_empty() {
        entry.syslog_identifier.as_str()
    } else {
        entry.comm.as_str()
    };
    let msg = entry.message.as_str();
    let msg_lower = msg.to_ascii_lowercase();

    let make_record =
        |kind: SecurityEventKind, raw_event_id: &str, user: String, target: String| {
            LinuxSecurityEventRecord::new(kind, entry.timestamp_unix_ms, entry.pid, user, target)
                .with_provenance(EventProvenance {
                    source: Some(EventSource::Journal),
                    cursor_or_serial: entry.cursor.clone(),
                    boot_id: entry.boot_id.clone(),
                    raw_event_id: Some(raw_event_id.to_string()),
                })
        };

    // 1. Audit/journal tampering signals
    if (id == "systemd-journald" || id == "journalctl" || id == "auditd")
        && (msg_lower.contains("deleted") && msg_lower.contains("journal")
            || msg_lower.contains("audit log") && msg_lower.contains("deleted")
            || msg_lower.contains("auditd") && msg_lower.contains("stopped"))
    {
        return Some(make_record(
            SecurityEventKind::AuditLogTampered,
            "JOURNAL_OR_AUDIT_TAMPER",
            entry
                .uid
                .map(|u| format!("uid:{u}"))
                .unwrap_or_else(|| "root".to_string()),
            id.to_string(),
        ));
    }

    // 2. Persistence / systemd unit installation or reload
    if (id == "systemd" || id == "systemctl")
        && (msg_lower.contains("created symlink") && msg_lower.contains("systemd/system")
            || msg_lower.contains("unit") && msg_lower.contains("installed"))
    {
        let target = if entry.unit.is_empty() {
            msg.to_string()
        } else {
            entry.unit.clone()
        };
        return Some(make_record(
            SecurityEventKind::ServiceOrUnitInstall,
            "SYSTEMD_UNIT_INSTALL",
            entry
                .uid
                .map(|u| format!("uid:{u}"))
                .unwrap_or_else(|| "root".to_string()),
            target,
        ));
    }

    // 3. Authentication failures (PAM / sshd / sudo)
    if (id == "sshd"
        || id == "sudo"
        || id == "su"
        || id == "login"
        || msg_lower.contains("pam_unix"))
        && (msg_lower.contains("authentication failure")
            || msg_lower.contains("failed password")
            || msg_lower.contains("invalid user")
            || msg_lower.contains("incorrect password")
            || msg_lower.contains("not in sudoers"))
    {
        let user = extract_pam_user(msg);
        return Some(make_record(
            SecurityEventKind::AuthFailure,
            "PAM_OR_SSH_AUTH_FAILURE",
            user,
            id.to_string(),
        ));
    }

    // 4. Authentication successes (PAM session opened / sshd accepted)
    if (id == "sshd"
        || id == "sudo"
        || id == "su"
        || id == "login"
        || msg_lower.contains("pam_unix"))
        && (msg_lower.contains("session opened for user")
            || msg_lower.contains("accepted publickey")
            || msg_lower.contains("accepted password"))
    {
        let user = extract_pam_user(msg);
        return Some(make_record(
            SecurityEventKind::AuthSuccess,
            "PAM_OR_SSH_AUTH_SUCCESS",
            user,
            id.to_string(),
        ));
    }

    // 5. Kernel faults / driver bugs
    if id == "kernel"
        && (msg.contains("BUG:")
            || msg.contains("Oops:")
            || msg_lower.contains("kernel panic")
            || msg_lower.contains("general protection fault"))
    {
        return Some(make_record(
            SecurityEventKind::KernelFault,
            "KERNEL_FAULT",
            "kernel".to_string(),
            "kernel".to_string(),
        ));
    }

    None
}

/// Outcome of processing a single journal JSON entry.
#[derive(Debug, Clone, PartialEq)]
pub struct JournalIngestOutcome {
    pub alert: Option<EventAnomalyAlert>,
    pub degraded: Option<CoverageDegradedEvent>,
    pub classified: bool,
}

/// Bridges journal entries into `EventSubscriber` while tracking cursor continuity.
pub struct JournalConsumer {
    subscriber: Arc<Mutex<EventSubscriber>>,
    tracker: JournalCursorTracker,
    degraded_events: VecDeque<CoverageDegradedEvent>,
}

impl JournalConsumer {
    pub fn new(subscriber: Arc<Mutex<EventSubscriber>>, initial: JournalCursorState) -> Self {
        Self {
            subscriber,
            tracker: JournalCursorTracker::new(initial),
            degraded_events: VecDeque::with_capacity(MAX_DEGRADED_HISTORY),
        }
    }

    pub fn cursor_state(&self) -> &JournalCursorState {
        self.tracker.state()
    }

    pub fn degraded_events(&self) -> &VecDeque<CoverageDegradedEvent> {
        &self.degraded_events
    }

    fn record_degraded(&mut self, event: CoverageDegradedEvent) {
        if self.degraded_events.len() == MAX_DEGRADED_HISTORY {
            self.degraded_events.pop_front();
        }
        self.degraded_events.push_back(event);
    }

    /// Parses, checks cursor continuity, classifies, and feeds `EventSubscriber`.
    pub fn process_json_line(&mut self, line: &str) -> Result<JournalIngestOutcome, String> {
        let entry = parse_journal_json_line(line)?;
        let degraded = self.tracker.advance(&entry);
        if let Some(ref deg) = degraded {
            self.record_degraded(deg.clone());
        }

        let mut alert = None;
        let mut classified = false;
        if let Some(record) = classify_journal_entry(&entry) {
            classified = true;
            if let Ok(mut sub) = self.subscriber.lock() {
                alert = sub.ingest_linux_event(record);
            }
        }

        Ok(JournalIngestOutcome {
            alert,
            degraded,
            classified,
        })
    }
}

/// Bounded non-blocking live follower around `journalctl --follow -o json`.
pub struct JournalctlStream {
    child: Child,
    rx: Receiver<String>,
    dropped_lines: Arc<AtomicU64>,
    stop: Arc<AtomicBool>,
    reader_handle: Option<JoinHandle<()>>,
}

impl JournalctlStream {
    /// Starts following live journal entries from `after_cursor` (if provided).
    pub fn spawn(after_cursor: Option<&str>) -> std::io::Result<Self> {
        let mut cmd = Command::new("journalctl");
        cmd.args(["--follow", "--output=json", "--lines=0", "--quiet"]);
        if let Some(cursor) = after_cursor {
            cmd.arg(format!("--after-cursor={cursor}"));
        }
        cmd.stdout(Stdio::piped()).stderr(Stdio::null());

        let mut child = cmd.spawn()?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| std::io::Error::other("journalctl stdout unavailable"))?;

        let (tx, rx) = bounded::<String>(MAX_JOURNAL_QUEUE_DEPTH);
        let dropped_lines = Arc::new(AtomicU64::new(0));
        let dropped_clone = Arc::clone(&dropped_lines);
        let stop = Arc::new(AtomicBool::new(false));
        let stop_clone = Arc::clone(&stop);

        let reader_handle = std::thread::spawn(move || {
            let mut reader = BufReader::new(stdout);
            let mut line = String::new();
            while !stop_clone.load(Ordering::Relaxed) {
                line.clear();
                match reader.read_line(&mut line) {
                    Ok(0) => break,
                    Ok(_) => {
                        let trimmed = line.trim_end_matches(['\r', '\n']);
                        if trimmed.is_empty() {
                            continue;
                        }
                        if trimmed.len() > MAX_JOURNAL_LINE_BYTES {
                            dropped_clone.fetch_add(1, Ordering::Relaxed);
                            continue;
                        }
                        if let Err(TrySendError::Full(_)) = tx.try_send(trimmed.to_string()) {
                            dropped_clone.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                    Err(_) => break,
                }
            }
        });

        Ok(Self {
            child,
            rx,
            dropped_lines,
            stop,
            reader_handle: Some(reader_handle),
        })
    }

    /// Drains up to `max_lines` buffered journal JSON lines without blocking.
    pub fn drain_lines(&self, max_lines: usize) -> Vec<String> {
        let mut out = Vec::with_capacity(max_lines.min(64));
        for _ in 0..max_lines {
            match self.rx.try_recv() {
                Ok(line) => out.push(line),
                Err(_) => break,
            }
        }
        out
    }

    /// Returns and resets the number of lines dropped due to full bounded queue or oversized input.
    pub fn take_dropped_count(&self) -> u64 {
        self.dropped_lines.swap(0, Ordering::Relaxed)
    }
}

impl Drop for JournalctlStream {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        let _ = self.child.kill();
        let _ = self.child.wait();
        if let Some(handle) = self.reader_handle.take() {
            let _ = handle.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kavach_events::CorrelationPattern;

    #[test]
    fn test_parse_journal_json_and_byte_array_message() {
        let line = r#"{"__CURSOR":"c1","_BOOT_ID":"b1","__SEQNUM_ID":"s1","__SEQNUM":"10","__REALTIME_TIMESTAMP":"1700000000123000","_PID":"4321","_UID":"0","_COMM":"sshd","SYSLOG_IDENTIFIER":"sshd","MESSAGE":[70,97,105,108,101,100,32,112,97,115,115,119,111,114,100,32,102,111,114,32,97,108,105,99,101]}"#;
        let entry = parse_journal_json_line(line).expect("parse journal");
        assert_eq!(entry.cursor.as_deref(), Some("c1"));
        assert_eq!(entry.seqnum, Some(10));
        assert_eq!(entry.timestamp_unix_ms, 1_700_000_000_123);
        assert_eq!(entry.pid, 4321);
        assert_eq!(entry.message, "Failed password for alice");
    }

    #[test]
    fn test_oversized_and_malformed_journal_lines_rejected() {
        assert!(parse_journal_json_line("not json").is_err());
        let giant = format!(
            "{{\"MESSAGE\":\"{}\"}}",
            "a".repeat(MAX_JOURNAL_LINE_BYTES + 10)
        );
        assert!(parse_journal_json_line(&giant).is_err());
    }

    #[test]
    fn test_cursor_gap_and_boot_jump_raise_degraded() {
        let sub = Arc::new(Mutex::new(EventSubscriber::new()));
        let mut consumer = JournalConsumer::new(sub, JournalCursorState::default());

        let l1 = r#"{"__CURSOR":"c1","_BOOT_ID":"b1","__SEQNUM_ID":"s1","__SEQNUM":"100","__REALTIME_TIMESTAMP":"1000000","_COMM":"sshd","MESSAGE":"ok"}"#;
        let out1 = consumer.process_json_line(l1).expect("line 1");
        assert!(out1.degraded.is_none());

        // Skip seqnum 101 -> gap
        let l2 = r#"{"__CURSOR":"c2","_BOOT_ID":"b1","__SEQNUM_ID":"s1","__SEQNUM":"102","__REALTIME_TIMESTAMP":"2000000","_COMM":"sshd","MESSAGE":"ok"}"#;
        let out2 = consumer.process_json_line(l2).expect("line 2");
        assert!(matches!(
            out2.degraded.as_ref().map(|d| &d.reason),
            Some(CoverageDegradedReason::JournalCursorGap { .. })
        ));

        // Boot change -> gap
        let l3 = r#"{"__CURSOR":"c3","_BOOT_ID":"b2","__SEQNUM_ID":"s2","__SEQNUM":"1","__REALTIME_TIMESTAMP":"3000000","_COMM":"sshd","MESSAGE":"ok"}"#;
        let out3 = consumer.process_json_line(l3).expect("line 3");
        assert!(matches!(
            out3.degraded.as_ref().map(|d| &d.reason),
            Some(CoverageDegradedReason::JournalCursorGap { .. })
        ));
    }

    #[test]
    fn test_journal_ssh_brute_force_correlation_with_provenance() {
        let sub = Arc::new(Mutex::new(EventSubscriber::new()));
        let mut consumer = JournalConsumer::new(sub.clone(), JournalCursorState::default());

        for i in 0..3 {
            let ts = (1_000_000 + i * 1000) * 1000;
            let seq = 10 + i;
            let line = format!(
                r#"{{"__CURSOR":"cur-{seq}","_BOOT_ID":"boot-xyz","__SEQNUM_ID":"sid-1","__SEQNUM":"{seq}","__REALTIME_TIMESTAMP":"{ts}","_PID":"900","SYSLOG_IDENTIFIER":"sshd","MESSAGE":"Failed password for vikash from 10.0.0.5"}}"#
            );
            let res = consumer.process_json_line(&line).expect("fail line");
            assert!(res.classified);
            assert!(res.alert.is_none());
        }

        let success_line = r#"{"__CURSOR":"cur-13","_BOOT_ID":"boot-xyz","__SEQNUM_ID":"sid-1","__SEQNUM":"13","__REALTIME_TIMESTAMP":"1005000000","_PID":"900","SYSLOG_IDENTIFIER":"sshd","MESSAGE":"Accepted publickey for vikash from 10.0.0.5"}"#;
        let res = consumer
            .process_json_line(success_line)
            .expect("success line");
        let alert = res.alert.expect("must correlate brute force");
        assert!(matches!(
            alert.pattern,
            CorrelationPattern::BruteForceCompromised {
                failed_count: 3,
                ..
            }
        ));
        assert_eq!(alert.provenance.source, Some(EventSource::Journal));
        assert_eq!(alert.provenance.cursor_or_serial.as_deref(), Some("cur-13"));
        assert_eq!(alert.provenance.boot_id.as_deref(), Some("boot-xyz"));
    }

    #[test]
    fn test_cursor_state_atomic_roundtrip() {
        let dir = std::env::temp_dir().join(format!("kavach-cur-{}", std::process::id()));
        let path = dir.join("journal_cursor.json");
        let state = JournalCursorState {
            boot_id: Some("b1".into()),
            seqnum_id: Some("s1".into()),
            last_seqnum: Some(42),
            cursor: Some("cur-42".into()),
        };
        state.save_atomic(&path).expect("save atomic");
        let loaded = JournalCursorState::load_from_file(&path);
        assert_eq!(loaded, state);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
