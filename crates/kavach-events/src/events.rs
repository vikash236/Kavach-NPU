//! Security event telemetry, provenance tracking, and lineage sequence correlation.

use kavach_core::EnforcementAction;
use sha2::{Digest, Sha256};
use std::collections::VecDeque;

/// Size of the rolling event sequence window for NPU Head 3 (16 events per README).
pub const EVENT_SEQUENCE_WINDOW_SIZE: usize = 16;

/// Number of features per event in the NPU Head 3 input tensor: [1, 16, 4].
pub const EVENT_FEATURES_PER_ROW: usize = 4;

/// OS-neutral event categories encoded by Head 3's rolling sequence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SecurityEventKind {
    AuthSuccess,
    AuthFailure,
    ServiceOrUnitInstall,
    AuditLogTampered,
    SuspiciousScriptOrExec,
    KernelFault,
}

impl SecurityEventKind {
    /// Stable integer tag used in deterministic evidence digests.
    pub fn stable_tag(self) -> u32 {
        match self {
            Self::AuthSuccess => 1,
            Self::AuthFailure => 2,
            Self::ServiceOrUnitInstall => 3,
            Self::AuditLogTampered => 4,
            Self::SuspiciousScriptOrExec => 5,
            Self::KernelFault => 6,
        }
    }

    /// Normalized category weight for NPU feature encoding (0.0..=1.0).
    pub fn severity_weight(self) -> f32 {
        match self {
            Self::AuthSuccess => 0.1,
            Self::AuthFailure => 0.4,
            Self::SuspiciousScriptOrExec => 0.6,
            Self::ServiceOrUnitInstall => 0.8,
            Self::KernelFault => 0.9,
            Self::AuditLogTampered => 1.0,
        }
    }
}

/// Telemetry origin of a normalized security event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EventSource {
    WindowsEventLog,
    Journal,
    Audit,
    Ebpf,
    Synthetic,
}

/// Source-specific provenance retained alongside OS-neutral event records.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct EventProvenance {
    pub source: Option<EventSource>,
    /// Journal cursor, audit serial, or source-specific sequence identifier.
    pub cursor_or_serial: Option<String>,
    /// Boot identifier used to detect journal/audit continuity across reboots.
    pub boot_id: Option<String>,
    /// Raw OS-native identifier (e.g. `"4624"`, `"PAM_AUTH_ERR"`, `"sched_process_exec"`).
    pub raw_event_id: Option<String>,
}

/// Coverage degradation conditions raised when telemetry cannot guarantee completeness.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CoverageDegradedReason {
    FanotifyQueueOverflow,
    FanotifyFsError,
    FanotifyHandleUnresolved,
    JournalCursorGap {
        boot_id: Option<String>,
    },
    AuditSerialGap,
    EbpfRingBufferDropped {
        dropped_count: u64,
    },
    UnsupportedNetworkFilesystem {
        mount_target: String,
        fstype: String,
    },
}

/// Structured health signal emitted when sensor coverage degrades.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoverageDegradedEvent {
    pub reason: CoverageDegradedReason,
    pub timestamp_unix_ms: u64,
    pub detail: String,
}

/// Critical correlated Windows event identifiers monitored by Kavach.
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CriticalEventId {
    /// Successful logon (Event 4624).
    LogonSuccess = 4624,
    /// Failed logon attempt (Event 4625).
    LogonFailure = 4625,
    /// New unauthorized Windows service installation (Event 7045).
    ServiceInstall = 7045,
    /// Service created (Event 4697).
    ServiceCreated = 4697,
    /// Audit log cleared (attacker covering tracks - Event 1102).
    AuditLogCleared = 1102,
    /// Obfuscated PowerShell ScriptBlock execution (Event 4104).
    PowerShellScriptBlock = 4104,
    /// BugCheck / BSOD indicating kernel driver exploitation (Event 1001).
    BugCheck = 1001,
}

impl CriticalEventId {
    /// Maps Windows Event IDs to the OS-neutral Head 3 taxonomy.
    pub fn security_kind(self) -> SecurityEventKind {
        match self {
            Self::LogonSuccess => SecurityEventKind::AuthSuccess,
            Self::LogonFailure => SecurityEventKind::AuthFailure,
            Self::ServiceInstall | Self::ServiceCreated => SecurityEventKind::ServiceOrUnitInstall,
            Self::AuditLogCleared => SecurityEventKind::AuditLogTampered,
            Self::PowerShellScriptBlock => SecurityEventKind::SuspiciousScriptOrExec,
            Self::BugCheck => SecurityEventKind::KernelFault,
        }
    }

    /// Attempts to parse a raw Windows Event ID into a CriticalEventId.
    pub fn from_u32(val: u32) -> Option<Self> {
        match val {
            4624 => Some(Self::LogonSuccess),
            4625 => Some(Self::LogonFailure),
            7045 => Some(Self::ServiceInstall),
            4697 => Some(Self::ServiceCreated),
            1102 => Some(Self::AuditLogCleared),
            4104 => Some(Self::PowerShellScriptBlock),
            1001 => Some(Self::BugCheck),
            _ => None,
        }
    }

    /// Normalized category weight for NPU feature encoding (0.0..=1.0).
    pub fn severity_weight(&self) -> f32 {
        self.security_kind().severity_weight()
    }
}

/// A structured record representing a captured Windows security event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecurityEventRecord {
    pub event_id: CriticalEventId,
    pub timestamp_unix_ms: u64,
    pub process_id: u32,
    pub subject_user: String,
    pub target_resource: String,
}

/// Linux-originated event retaining native OS kind and provenance metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinuxSecurityEventRecord {
    pub kind: SecurityEventKind,
    pub timestamp_unix_ms: u64,
    pub process_id: u32,
    pub subject_user: String,
    pub target_resource: String,
    pub provenance: EventProvenance,
}

impl LinuxSecurityEventRecord {
    /// Constructs a Linux security event with default empty provenance.
    pub fn new(
        kind: SecurityEventKind,
        timestamp_unix_ms: u64,
        process_id: u32,
        subject_user: impl Into<String>,
        target_resource: impl Into<String>,
    ) -> Self {
        Self {
            kind,
            timestamp_unix_ms,
            process_id,
            subject_user: subject_user.into(),
            target_resource: target_resource.into(),
            provenance: EventProvenance::default(),
        }
    }

    /// Attaches source provenance metadata to the Linux event record.
    pub fn with_provenance(mut self, provenance: EventProvenance) -> Self {
        self.provenance = provenance;
        self
    }
}

/// Canonical OS-neutral event stored in the rolling Head 3 window.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NormalizedSecurityEvent {
    pub kind: SecurityEventKind,
    pub timestamp_unix_ms: u64,
    pub process_id: u32,
    pub subject_user: String,
    pub target_resource: String,
    pub provenance: EventProvenance,
}

impl From<SecurityEventRecord> for NormalizedSecurityEvent {
    fn from(record: SecurityEventRecord) -> Self {
        Self {
            kind: record.event_id.security_kind(),
            timestamp_unix_ms: record.timestamp_unix_ms,
            process_id: record.process_id,
            subject_user: record.subject_user,
            target_resource: record.target_resource,
            provenance: EventProvenance {
                source: Some(EventSource::WindowsEventLog),
                cursor_or_serial: None,
                boot_id: None,
                raw_event_id: Some((record.event_id as u32).to_string()),
            },
        }
    }
}

impl From<LinuxSecurityEventRecord> for NormalizedSecurityEvent {
    fn from(record: LinuxSecurityEventRecord) -> Self {
        Self {
            kind: record.kind,
            timestamp_unix_ms: record.timestamp_unix_ms,
            process_id: record.process_id,
            subject_user: record.subject_user,
            target_resource: record.target_resource,
            provenance: record.provenance,
        }
    }
}

/// Correlation patterns recognized across event sequences.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CorrelationPattern {
    /// Multiple failed logons followed by a successful logon on the same account.
    BruteForceCompromised {
        username: String,
        failed_count: usize,
    },
    /// Unauthorized service or unit installation for persistence.
    PersistenceServiceInstalled { service_name: String },
    /// Audit log was cleared or tampered with (defense evasion).
    AuditLogTampering,
    /// Potentially obfuscated script or suspicious process execution.
    SuspiciousScriptExecution { process_id: u32 },
}

/// An anomaly alert generated by the event intelligence engine.
#[derive(Debug, Clone, PartialEq)]
pub struct EventAnomalyAlert {
    pub pattern: CorrelationPattern,
    pub timestamp_ms: u64,
    pub recommended_action: EnforcementAction,
    pub corroborating_evidence_count: u8,
    pub evidence_digest: [u8; 32],
    pub provenance: EventProvenance,
}

/// Rolling sequence buffer and correlator preserving native kind and provenance.
#[derive(Debug, Default)]
pub struct EventSequenceTracker {
    events: VecDeque<NormalizedSecurityEvent>,
}

impl EventSequenceTracker {
    /// Creates a new empty event sequence tracker.
    pub fn new() -> Self {
        Self {
            events: VecDeque::with_capacity(EVENT_SEQUENCE_WINDOW_SIZE),
        }
    }

    /// Records a Windows event into the normalized rolling window.
    pub fn record_event(&mut self, record: SecurityEventRecord) -> Option<EventAnomalyAlert> {
        self.record_normalized_event(record.into())
    }

    /// Records a Linux event directly with its native kind and provenance intact.
    pub fn record_linux_event(
        &mut self,
        record: LinuxSecurityEventRecord,
    ) -> Option<EventAnomalyAlert> {
        self.record_normalized_event(record.into())
    }

    /// Records a canonical normalized event, maintains the 16-event window, and correlates patterns.
    pub fn record_normalized_event(
        &mut self,
        event: NormalizedSecurityEvent,
    ) -> Option<EventAnomalyAlert> {
        if self.events.len() == EVENT_SEQUENCE_WINDOW_SIZE {
            self.events.pop_front();
        }
        self.events.push_back(event.clone());

        self.correlate_recent(&event)
    }

    /// Returns a read-only view of the rolling normalized event window.
    pub fn recent_events(&self) -> &VecDeque<NormalizedSecurityEvent> {
        &self.events
    }

    /// Returns the number of events currently held in the window.
    pub fn len(&self) -> usize {
        self.events.len()
    }

    /// Returns true if the tracker holds no events.
    pub fn is_empty(&self) -> bool {
        self.events.is_empty()
    }

    /// Formats the rolling 16 events into the [16, 4] feature matrix for NPU Head 3.
    pub fn build_tensor_matrix(
        &self,
    ) -> [[f32; EVENT_FEATURES_PER_ROW]; EVENT_SEQUENCE_WINDOW_SIZE] {
        let mut matrix = [[0.0f32; EVENT_FEATURES_PER_ROW]; EVENT_SEQUENCE_WINDOW_SIZE];
        let n = self.events.len();

        let mut prev_ts = if n > 0 {
            self.events[0].timestamp_unix_ms
        } else {
            0
        };

        for (i, event) in self.events.iter().enumerate() {
            let dt_ms = (event.timestamp_unix_ms.saturating_sub(prev_ts) as f32).max(0.0);
            prev_ts = event.timestamp_unix_ms;

            // Feature 0: Event severity weight
            matrix[i][0] = event.kind.severity_weight();

            // Feature 1: Normalized delta-t (0..60s -> 0.0..1.0)
            matrix[i][1] = (dt_ms / 60_000.0).clamp(0.0, 1.0);

            // Feature 2: Hash of subject user name
            let mut hasher = Sha256::new();
            hasher.update(event.subject_user.as_bytes());
            let user_hash: [u8; 32] = hasher.finalize().into();
            matrix[i][2] = (user_hash[0] as f32) / 255.0;

            // Feature 3: PID normalized
            matrix[i][3] = ((event.process_id % 65536) as f32) / 65536.0;
        }

        matrix
    }

    fn build_alert(
        latest: &NormalizedSecurityEvent,
        pattern: CorrelationPattern,
        corroborating_evidence_count: u8,
        evidence_digest: [u8; 32],
    ) -> EventAnomalyAlert {
        EventAnomalyAlert {
            pattern,
            timestamp_ms: latest.timestamp_unix_ms,
            recommended_action: EnforcementAction::Alert,
            corroborating_evidence_count,
            evidence_digest,
            provenance: latest.provenance.clone(),
        }
    }

    /// Internal correlation analyzer checking for known multi-event attack patterns.
    fn correlate_recent(&self, latest: &NormalizedSecurityEvent) -> Option<EventAnomalyAlert> {
        let mut hasher = Sha256::new();
        hasher.update(latest.kind.stable_tag().to_be_bytes());
        hasher.update(latest.timestamp_unix_ms.to_be_bytes());
        hasher.update(latest.process_id.to_be_bytes());
        hasher.update(latest.subject_user.as_bytes());
        hasher.update(latest.target_resource.as_bytes());
        if let Some(raw_id) = &latest.provenance.raw_event_id {
            hasher.update(raw_id.as_bytes());
        }
        let evidence_digest: [u8; 32] = hasher.finalize().into();

        match latest.kind {
            SecurityEventKind::AuditLogTampered => Some(Self::build_alert(
                latest,
                CorrelationPattern::AuditLogTampering,
                2,
                evidence_digest,
            )),
            SecurityEventKind::ServiceOrUnitInstall => Some(Self::build_alert(
                latest,
                CorrelationPattern::PersistenceServiceInstalled {
                    service_name: latest.target_resource.clone(),
                },
                2,
                evidence_digest,
            )),
            SecurityEventKind::AuthSuccess => {
                let recent_failures = self
                    .events
                    .iter()
                    .filter(|e| {
                        e.kind == SecurityEventKind::AuthFailure
                            && e.subject_user == latest.subject_user
                            && latest.timestamp_unix_ms.saturating_sub(e.timestamp_unix_ms)
                                <= 60_000
                    })
                    .count();

                if recent_failures >= 3 {
                    Some(Self::build_alert(
                        latest,
                        CorrelationPattern::BruteForceCompromised {
                            username: latest.subject_user.clone(),
                            failed_count: recent_failures,
                        },
                        3,
                        evidence_digest,
                    ))
                } else {
                    None
                }
            }
            SecurityEventKind::SuspiciousScriptOrExec => Some(Self::build_alert(
                latest,
                CorrelationPattern::SuspiciousScriptExecution {
                    process_id: latest.process_id,
                },
                1,
                evidence_digest,
            )),
            SecurityEventKind::AuthFailure | SecurityEventKind::KernelFault => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_audit_log_cleared_detection() {
        let mut tracker = EventSequenceTracker::new();
        let record = SecurityEventRecord {
            event_id: CriticalEventId::AuditLogCleared,
            timestamp_unix_ms: 1_700_000_000_000,
            process_id: 1234,
            subject_user: "SYSTEM".into(),
            target_resource: "Security".into(),
        };

        let alert = tracker
            .record_event(record)
            .expect("must alert on log clear");
        assert_eq!(alert.pattern, CorrelationPattern::AuditLogTampering);
        assert_eq!(alert.provenance.source, Some(EventSource::WindowsEventLog));
        assert_eq!(alert.provenance.raw_event_id.as_deref(), Some("1102"));
    }

    #[test]
    fn test_brute_force_followed_by_success() {
        let mut tracker = EventSequenceTracker::new();
        let base_ts = 1_700_000_000_000u64;

        // 3 failed logons
        for i in 0..3 {
            tracker.record_event(SecurityEventRecord {
                event_id: CriticalEventId::LogonFailure,
                timestamp_unix_ms: base_ts + (i * 1000),
                process_id: 600,
                subject_user: "Administrator".into(),
                target_resource: "Workstation".into(),
            });
        }

        // Followed by logon success
        let success = SecurityEventRecord {
            event_id: CriticalEventId::LogonSuccess,
            timestamp_unix_ms: base_ts + 4000,
            process_id: 600,
            subject_user: "Administrator".into(),
            target_resource: "Workstation".into(),
        };

        let alert = tracker
            .record_event(success)
            .expect("must alert on brute force success");
        assert!(matches!(
            alert.pattern,
            CorrelationPattern::BruteForceCompromised {
                failed_count: 3,
                ..
            }
        ));
    }

    #[test]
    fn test_tensor_matrix_dimensions() {
        let mut tracker = EventSequenceTracker::new();
        for i in 0..EVENT_SEQUENCE_WINDOW_SIZE {
            tracker.record_event(SecurityEventRecord {
                event_id: CriticalEventId::LogonSuccess,
                timestamp_unix_ms: 1_000_000 + (i as u64 * 1000),
                process_id: 1000 + i as u32,
                subject_user: "testuser".into(),
                target_resource: "domain".into(),
            });
        }

        let matrix = tracker.build_tensor_matrix();
        assert_eq!(matrix.len(), EVENT_SEQUENCE_WINDOW_SIZE);
        assert_eq!(matrix[0].len(), EVENT_FEATURES_PER_ROW);
    }

    #[test]
    fn test_linux_event_preserves_native_kind_and_provenance() {
        let mut tracker = EventSequenceTracker::new();
        let prov = EventProvenance {
            source: Some(EventSource::Journal),
            cursor_or_serial: Some("s=123;i=45".into()),
            boot_id: Some("boot-abc".into()),
            raw_event_id: Some("systemd.unit.install".into()),
        };
        let alert = tracker
            .record_linux_event(
                LinuxSecurityEventRecord::new(
                    SecurityEventKind::ServiceOrUnitInstall,
                    1_700_000_000_500,
                    777,
                    "root",
                    "/etc/systemd/system/evil.service",
                )
                .with_provenance(prov.clone()),
            )
            .expect("must alert on unit install");

        assert_eq!(
            alert.pattern,
            CorrelationPattern::PersistenceServiceInstalled {
                service_name: "/etc/systemd/system/evil.service".into()
            }
        );
        assert_eq!(alert.provenance, prov);
        let stored = tracker.recent_events().back().expect("stored event");
        assert_eq!(stored.kind, SecurityEventKind::ServiceOrUnitInstall);
        assert_eq!(stored.provenance, prov);
    }

    #[test]
    fn test_linux_brute_force_correlation_retains_ebpf_or_journal_provenance() {
        let mut tracker = EventSequenceTracker::new();
        for i in 0..3 {
            tracker.record_linux_event(
                LinuxSecurityEventRecord::new(
                    SecurityEventKind::AuthFailure,
                    10_000 + i * 500,
                    400,
                    "hell-gamer",
                    "sshd",
                )
                .with_provenance(EventProvenance {
                    source: Some(EventSource::Journal),
                    raw_event_id: Some("PAM_AUTH_ERR".into()),
                    ..Default::default()
                }),
            );
        }

        let alert = tracker
            .record_linux_event(
                LinuxSecurityEventRecord::new(
                    SecurityEventKind::AuthSuccess,
                    12_000,
                    400,
                    "hell-gamer",
                    "sshd",
                )
                .with_provenance(EventProvenance {
                    source: Some(EventSource::Journal),
                    cursor_or_serial: Some("cur-99".into()),
                    boot_id: Some("boot-1".into()),
                    raw_event_id: Some("PAM_SESSION_OPEN".into()),
                }),
            )
            .expect("brute force alert");

        assert!(matches!(
            alert.pattern,
            CorrelationPattern::BruteForceCompromised {
                failed_count: 3,
                ..
            }
        ));
        assert_eq!(alert.provenance.source, Some(EventSource::Journal));
        assert_eq!(alert.provenance.cursor_or_serial.as_deref(), Some("cur-99"));
    }
}
