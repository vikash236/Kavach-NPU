//! Authenticated AF_UNIX alert stream and per-user desktop notification client.
//!
//! Per ADR 010: `journald`/JSONL stdout remains the authoritative alert sink.
//! The system observer broadcasts rate-limited alerts over a `0660` `AF_UNIX` stream
//! socket so an unprivileged `systemd --user` notifier (`kavach-npu notify-agent`)
//! can display alerts on its own session D-Bus without system-to-user impersonation.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

/// Maximum concurrent alert stream subscribers.
pub const MAX_ALERT_SUBSCRIBERS: usize = 16;

/// Maximum serialized alert JSON line length (8 KiB).
pub const MAX_ALERT_LINE_BYTES: usize = 8 * 1024;

/// Default per-key desktop notification rate limit window (5 seconds).
pub const DEFAULT_ALERT_RATE_LIMIT_MS: u64 = 5_000;

/// Resolves the default `AF_UNIX` alert broadcast socket path.
pub fn default_alert_socket_path() -> PathBuf {
    if let Some(override_path) = std::env::var_os("KAVACH_ALERT_SOCKET")
        && !override_path.is_empty()
    {
        return PathBuf::from(override_path);
    }
    std::env::var_os("XDG_RUNTIME_DIR")
        .map(PathBuf::from)
        .map(|dir| dir.join("kavach-alerts.sock"))
        .unwrap_or_else(|| PathBuf::from("/run/kavach/alerts.sock"))
}

/// Severity level for broadcasted observer alerts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AlertSeverity {
    Info,
    Warn,
    Alert,
}

impl AlertSeverity {
    fn notify_urgency(self) -> &'static str {
        match self {
            Self::Info => "low",
            Self::Warn => "normal",
            Self::Alert => "critical",
        }
    }
}

/// Structured alert broadcast to authenticated user-session notifiers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObserverAlertRecord {
    pub timestamp_unix_ms: u64,
    pub severity: AlertSeverity,
    pub subsystem: String,
    pub title: String,
    pub summary: String,
    pub source: Option<String>,
    pub cursor_or_serial: Option<String>,
}

/// Non-blocking, rate-limited `AF_UNIX` alert broadcast server.
pub struct AlertBroadcaster {
    listener: UnixListener,
    socket_path: PathBuf,
    subscribers: Vec<UnixStream>,
    last_sent_ms: HashMap<String, u64>,
    rate_limit_ms: u64,
}

impl AlertBroadcaster {
    /// Binds a non-blocking `0660` `AF_UNIX` alert socket at `path`.
    /// Group `kavach` write access is required so `kavach-notify` user sessions can `connect(2)`
    /// inside the `0750` `kavach:kavach` runtime directory without opening alerts to other users.
    /// Note: parent directories under `/run/kavach` must be pre-created by `systemd`
    /// (`RuntimeDirectory=kavach`); this function does not mkdir system paths.
    pub fn bind(path: &Path, rate_limit_ms: u64) -> std::io::Result<Self> {
        let _ = std::fs::remove_file(path);
        let listener = UnixListener::bind(path)?;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o660))?;
        listener.set_nonblocking(true)?;
        Ok(Self {
            listener,
            socket_path: path.to_path_buf(),
            subscribers: Vec::with_capacity(MAX_ALERT_SUBSCRIBERS),
            last_sent_ms: HashMap::new(),
            rate_limit_ms,
        })
    }

    pub fn subscriber_count(&self) -> usize {
        self.subscribers.len()
    }

    /// Accepts pending subscriber connections up to `MAX_ALERT_SUBSCRIBERS` without blocking.
    pub fn accept_pending(&mut self) {
        while self.subscribers.len() < MAX_ALERT_SUBSCRIBERS {
            match self.listener.accept() {
                Ok((stream, _)) => {
                    if stream
                        .set_write_timeout(Some(Duration::from_millis(50)))
                        .is_ok()
                    {
                        self.subscribers.push(stream);
                    }
                }
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(_) => break,
            }
        }
    }

    /// Broadcasts an alert to active subscribers if not rate-limited; prunes dead/slow peers.
    /// Returns `true` if broadcast was attempted (not suppressed by rate-limit), `false` if throttled.
    pub fn publish(&mut self, record: &ObserverAlertRecord) -> bool {
        self.accept_pending();

        let rate_key = format!("{}:{}", record.subsystem, record.title);
        if let Some(&prev_ms) = self.last_sent_ms.get(&rate_key)
            && record.timestamp_unix_ms.saturating_sub(prev_ms) < self.rate_limit_ms
        {
            return false;
        }
        // Bound rate-limiter map size by pruning expired windows first, then oldest if still full.
        if self.last_sent_ms.len() >= 256 {
            let now_ms = record.timestamp_unix_ms;
            let limit_ms = self.rate_limit_ms;
            self.last_sent_ms
                .retain(|_, ts| now_ms.saturating_sub(*ts) < limit_ms);
            if self.last_sent_ms.len() >= 256
                && let Some(oldest_key) = self
                    .last_sent_ms
                    .iter()
                    .min_by_key(|(_, ts)| *ts)
                    .map(|(k, _)| k.clone())
            {
                self.last_sent_ms.remove(&oldest_key);
            }
        }
        self.last_sent_ms.insert(rate_key, record.timestamp_unix_ms);

        let Ok(mut line) = serde_json::to_string(record) else {
            return false;
        };
        if line.len() >= MAX_ALERT_LINE_BYTES {
            let compact = ObserverAlertRecord {
                timestamp_unix_ms: record.timestamp_unix_ms,
                severity: record.severity,
                subsystem: record.subsystem.chars().take(64).collect(),
                title: record.title.chars().take(128).collect(),
                summary: record.summary.chars().take(512).collect(),
                source: record.source.clone(),
                cursor_or_serial: record.cursor_or_serial.clone(),
            };
            let Ok(re_serialized) = serde_json::to_string(&compact) else {
                return false;
            };
            line = re_serialized;
            if line.len() >= MAX_ALERT_LINE_BYTES {
                return false;
            }
        }
        line.push('\n');
        let bytes = line.as_bytes();

        self.subscribers
            .retain_mut(|stream| stream.write_all(bytes).is_ok());
        true
    }
}

impl Drop for AlertBroadcaster {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.socket_path);
    }
}

/// Sanitizes untrusted alert text before passing to `notify-send` (no control chars or markup).
pub fn sanitize_notification_text(raw: &str, max_chars: usize) -> String {
    raw.chars()
        .map(|c| match c {
            c if c.is_control() => ' ',
            '<' | '>' | '&' => '_',
            other => other,
        })
        .take(max_chars)
        .collect::<String>()
        .trim()
        .to_string()
}

/// Dispatches a desktop notification via `notify-send` in the user's session.
pub fn dispatch_desktop_notification(record: &ObserverAlertRecord) -> Result<(), String> {
    let title = sanitize_notification_text(&format!("[{}] {}", record.subsystem, record.title), 96);
    let body = sanitize_notification_text(&record.summary, 256);
    let urgency = format!("--urgency={}", record.severity.notify_urgency());

    let status = Command::new("notify-send")
        .args(["--app-name=Kavach-NPU", &urgency, "--", &title, &body])
        .status()
        .map_err(|e| format!("failed to invoke notify-send: {e}"))?;

    if status.success() {
        Ok(())
    } else {
        Err(format!("notify-send exited with status: {status}"))
    }
}

/// Client subscriber reading newline-delimited `ObserverAlertRecord` frames from `AF_UNIX`.
pub struct AlertStreamClient {
    reader: BufReader<UnixStream>,
}

impl AlertStreamClient {
    /// Connects to the observer alert stream socket.
    pub fn connect(path: &Path) -> std::io::Result<Self> {
        let stream = UnixStream::connect(path)?;
        Ok(Self {
            reader: BufReader::new(stream),
        })
    }

    /// Reads the next bounded alert record; returns `Ok(None)` on clean EOF.
    pub fn read_next(&mut self) -> Result<Option<ObserverAlertRecord>, String> {
        let mut line = String::new();
        let n = (&mut self.reader)
            .take((MAX_ALERT_LINE_BYTES + 1) as u64)
            .read_line(&mut line)
            .map_err(|e| format!("alert stream read error: {e}"))?;
        if n == 0 {
            return Ok(None);
        }
        if line.len() > MAX_ALERT_LINE_BYTES {
            return Err(format!("alert line exceeded {MAX_ALERT_LINE_BYTES} bytes"));
        }
        let record: ObserverAlertRecord =
            serde_json::from_str(line.trim()).map_err(|e| format!("invalid alert JSON: {e}"))?;
        Ok(Some(record))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sanitize_notification_text_strips_controls_and_markup() {
        let dirty = "<b>Alert</b>\n\tfor & user\x07";
        let clean = sanitize_notification_text(dirty, 64);
        assert_eq!(clean, "_b_Alert_/b_  for _ user");
    }

    #[test]
    fn test_alert_broadcaster_publishes_and_rate_limits() {
        let sock =
            std::env::temp_dir().join(format!("kavach-alert-test-{}.sock", std::process::id()));
        let mut broadcaster =
            AlertBroadcaster::bind(&sock, DEFAULT_ALERT_RATE_LIMIT_MS).expect("bind alert sock");

        let mut client = AlertStreamClient::connect(&sock).expect("connect alert client");
        broadcaster.accept_pending();
        assert_eq!(broadcaster.subscriber_count(), 1);

        let rec1 = ObserverAlertRecord {
            timestamp_unix_ms: 10_000,
            severity: AlertSeverity::Alert,
            subsystem: "events".into(),
            title: "BruteForceCompromised".into(),
            summary: "3 failed SSH logins followed by success".into(),
            source: Some("Journal".into()),
            cursor_or_serial: Some("cur-1".into()),
        };
        assert!(broadcaster.publish(&rec1));

        // Same key within 5000ms must be throttled.
        let mut rec_throttled = rec1.clone();
        rec_throttled.timestamp_unix_ms = 12_000;
        assert!(!broadcaster.publish(&rec_throttled));

        // After 5000ms window passes, publish succeeds again.
        let mut rec2 = rec1.clone();
        rec2.timestamp_unix_ms = 15_500;
        assert!(broadcaster.publish(&rec2));

        let read1 = client.read_next().expect("read 1").expect("some 1");
        assert_eq!(read1, rec1);
        let read2 = client.read_next().expect("read 2").expect("some 2");
        assert_eq!(read2, rec2);
    }

    #[test]
    fn test_alert_broadcaster_prunes_disconnected_client() {
        let sock =
            std::env::temp_dir().join(format!("kavach-alert-prune-{}.sock", std::process::id()));
        let mut broadcaster =
            AlertBroadcaster::bind(&sock, DEFAULT_ALERT_RATE_LIMIT_MS).expect("bind alert sock");

        let client = AlertStreamClient::connect(&sock).expect("connect");
        broadcaster.accept_pending();
        assert_eq!(broadcaster.subscriber_count(), 1);
        drop(client);

        let rec = ObserverAlertRecord {
            timestamp_unix_ms: 20_000,
            severity: AlertSeverity::Warn,
            subsystem: "health".into(),
            title: "JournalCursorGap".into(),
            summary: "missed 1 sequence".into(),
            source: Some("Journal".into()),
            cursor_or_serial: None,
        };
        // BrokenPipe write prunes the disconnected client cleanly (first write may hit EOF/EPIPE).
        let _ = broadcaster.publish(&rec);
        let mut rec2 = rec;
        rec2.timestamp_unix_ms = 30_000;
        let _ = broadcaster.publish(&rec2);
        assert_eq!(broadcaster.subscriber_count(), 0);
    }

    #[test]
    fn test_alert_broadcaster_oversized_utf8_produces_valid_json() {
        let sock =
            std::env::temp_dir().join(format!("kavach-alert-utf8-{}.sock", std::process::id()));
        let mut broadcaster =
            AlertBroadcaster::bind(&sock, DEFAULT_ALERT_RATE_LIMIT_MS).expect("bind alert sock");
        let mut client = AlertStreamClient::connect(&sock).expect("connect");
        broadcaster.accept_pending();

        let huge_utf8 = "🔒".repeat(3_000); // 12,000 bytes (> MAX_ALERT_LINE_BYTES)
        let rec = ObserverAlertRecord {
            timestamp_unix_ms: 40_000,
            severity: AlertSeverity::Alert,
            subsystem: "tripwire".into(),
            title: "MassiveSummary".into(),
            summary: huge_utf8,
            source: Some("Fanotify".into()),
            cursor_or_serial: None,
        };
        assert!(broadcaster.publish(&rec));
        let parsed = client.read_next().expect("valid JSON").expect("some");
        assert_eq!(parsed.summary.chars().count(), 512);
    }
}
