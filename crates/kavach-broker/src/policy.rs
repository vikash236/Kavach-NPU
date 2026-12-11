//! Broker-side Protocol v2 policy, replay, sequence, and protected-target enforcement per ADR 012.

use kavach_core::wire::MAX_EXPIRY_WINDOW_MS;
use kavach_core::{
    AllowlistManifest, DispatchError, NetworkQuarantineSpec, PlatformKind, VerdictV2,
    VerdictV2Action,
};
use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr};

/// Maximum entries retained in the broker replay cache.
pub const MAX_REPLAY_CACHE_ENTRIES: usize = 4096;

/// Maximum tracked suspended process entries.
pub const MAX_SUSPENDED_RECORDS: usize = 1024;

/// Maximum distinct detector instances tracked before denying unknown active IDs.
pub const MAX_TRACKED_INSTANCES: usize = 256;

/// Time after which an inactive detector instance's sequence entry is stale and reclaimable (1 hour).
/// Exceeds `MAX_EXPIRY_WINDOW_MS` + replay grace so reclaimed IDs cannot replay valid verdicts.
pub const MAX_INSTANCE_STALE_MS: u64 = 3_600_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct InstanceSeqState {
    last_seq: u64,
    last_seen_ms: u64,
}

/// Check whether an IP address is protected from quarantine (loopback, unspecified, link-local).
pub fn is_protected_ip(ip: IpAddr) -> bool {
    kavach_core::is_protected_quarantine_ip(ip)
}

/// Checks whether a cgroup v2 path belongs to critical system, desktop-compositor, or Kavach services.
pub fn is_protected_cgroup(cgroup: &str) -> bool {
    cgroup == "/init.scope"
        || cgroup.starts_with("/system.slice/systemd-")
        || cgroup.starts_with("/system.slice/dbus")
        || cgroup.starts_with("/system.slice/kavach-")
        || cgroup.starts_with("/system.slice/display-manager")
        || cgroup.starts_with("/system.slice/gdm")
        || cgroup.contains("/org.gnome.Shell")
        || cgroup.contains("/session.slice/dbus")
        || cgroup.contains("/session.slice/xdg-desktop-portal")
        || cgroup.contains("/session.slice/pipewire")
        || cgroup.contains("/session.slice/wireplumber")
}

/// Checks whether a resolved executable path belongs to critical OS/compositor infrastructure.
pub fn is_protected_system_exe(exe_path: &str) -> bool {
    let is_sys_prefix = exe_path.starts_with("/usr/bin/")
        || exe_path.starts_with("/usr/lib/")
        || exe_path.starts_with("/usr/libexec/")
        || exe_path.starts_with("/usr/sbin/")
        || exe_path.starts_with("/bin/")
        || exe_path.starts_with("/sbin/");
    if !is_sys_prefix {
        return false;
    }
    let Some(name) = std::path::Path::new(exe_path)
        .file_name()
        .and_then(|n| n.to_str())
    else {
        return false;
    };
    matches!(
        name,
        "gnome-shell"
            | "Xwayland"
            | "Xorg"
            | "mutter"
            | "kwin_wayland"
            | "kwin_x11"
            | "sway"
            | "Hyprland"
            | "dbus-daemon"
            | "dbus-broker"
            | "dbus-broker-launch"
            | "systemd"
            | "systemd-journald"
            | "pipewire"
            | "wireplumber"
    )
}

/// Checks whether a PID is protected from containment.
pub fn is_protected_pid(
    pid: u32,
    broker_pid: u32,
    observer_pid: Option<u32>,
    cgroup: Option<&str>,
) -> bool {
    if pid <= 1 || pid == broker_pid || Some(pid) == observer_pid {
        return true;
    }
    if let Some(cg) = cgroup
        && is_protected_cgroup(cg)
    {
        return true;
    }
    false
}

/// Recorded reversible process suspension tracked for TTL expiry / thaw.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SuspendedProcessRecord {
    pub pid: u32,
    pub start_ticks: u64,
    pub expires_at_unix_ms: u64,
}

/// Authorized enforcement plan emitted by `LinuxBrokerPolicy::evaluate`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BrokerDecision {
    AlertOnly {
        evidence_digest: [u8; 32],
    },
    SuspendProcess {
        pid: u32,
        start_ticks: u64,
        evidence_digest: [u8; 32],
    },
    KillProcess {
        pid: u32,
        start_ticks: u64,
        evidence_digest: [u8; 32],
    },
    QuarantineNetwork {
        spec: NetworkQuarantineSpec,
        evidence_digest: [u8; 32],
    },
    SuspendAndQuarantine {
        pid: u32,
        start_ticks: u64,
        spec: NetworkQuarantineSpec,
        evidence_digest: [u8; 32],
    },
}

/// Privileged broker policy evaluator (never trusts detector assertions).
#[derive(Debug)]
pub struct LinuxBrokerPolicy {
    active_policy_generation: u64,
    hard_kill_enabled: bool,
    minimum_corroborating_evidence: u8,
    trusted_model_sha256: [u8; 32],
    is_model_degraded: bool,
    broker_pid: u32,
    observer_pid: Option<u32>,
    replay_order: VecDeque<[u8; 16]>,
    replay_cache: HashMap<[u8; 16], u64>,
    instance_last_seq: HashMap<[u8; 16], InstanceSeqState>,
    allowlist: Option<AllowlistManifest>,
    suspended: Vec<SuspendedProcessRecord>,
    suspend_ttl_ms: u64,
}

impl LinuxBrokerPolicy {
    pub fn new(
        active_policy_generation: u64,
        hard_kill_enabled: bool,
        minimum_corroborating_evidence: u8,
        trusted_model_sha256: [u8; 32],
        is_model_degraded: bool,
        suspend_ttl_seconds: u32,
    ) -> Self {
        Self {
            active_policy_generation,
            hard_kill_enabled,
            minimum_corroborating_evidence: minimum_corroborating_evidence.max(3),
            trusted_model_sha256,
            is_model_degraded,
            broker_pid: std::process::id(),
            observer_pid: None,
            replay_order: VecDeque::with_capacity(MAX_REPLAY_CACHE_ENTRIES),
            replay_cache: HashMap::with_capacity(MAX_REPLAY_CACHE_ENTRIES),
            instance_last_seq: HashMap::new(),
            allowlist: None,
            suspended: Vec::new(),
            suspend_ttl_ms: (suspend_ttl_seconds as u64) * 1000,
        }
    }

    pub fn set_observer_pid(&mut self, pid: Option<u32>) {
        self.observer_pid = pid;
    }

    pub fn set_allowlist(&mut self, allowlist: Option<AllowlistManifest>) {
        self.allowlist = allowlist;
    }

    pub fn has_allowlist(&self) -> bool {
        self.allowlist.is_some()
    }

    pub fn suspended_records(&self) -> &[SuspendedProcessRecord] {
        &self.suspended
    }

    pub fn take_expired_suspensions(&mut self, now_unix_ms: u64) -> Vec<SuspendedProcessRecord> {
        let mut expired = Vec::new();
        let mut keep = Vec::with_capacity(self.suspended.len());
        for rec in self.suspended.drain(..) {
            if now_unix_ms >= rec.expires_at_unix_ms {
                expired.push(rec);
            } else {
                keep.push(rec);
            }
        }
        self.suspended = keep;
        expired
    }

    fn purge_expired_replay(&mut self, now_unix_ms: u64) {
        while let Some(front) = self.replay_order.front().copied() {
            if let Some(&retain_until) = self.replay_cache.get(&front)
                && retain_until >= now_unix_ms
            {
                break;
            }
            self.replay_order.pop_front();
            self.replay_cache.remove(&front);
        }
    }

    fn insert_replay(&mut self, request_id: [u8; 16], retain_until: u64) {
        if self.replay_order.len() == MAX_REPLAY_CACHE_ENTRIES
            && let Some(oldest) = self.replay_order.pop_front()
        {
            self.replay_cache.remove(&oldest);
        }
        self.replay_order.push_back(request_id);
        self.replay_cache.insert(request_id, retain_until);
    }

    /// Evaluates a Protocol v2 verdict against ADR 012 gates and protected-target invariants.
    pub fn evaluate(
        &mut self,
        verdict: &VerdictV2,
        target_cgroup: Option<&str>,
        now_unix_ms: u64,
    ) -> Result<BrokerDecision, DispatchError> {
        self.evaluate_target(verdict, target_cgroup, None, None, now_unix_ms)
    }

    /// Evaluates a Protocol v2 verdict including live `/proc/<pid>/exe` allowlist identity verification.
    pub fn evaluate_target(
        &mut self,
        verdict: &VerdictV2,
        target_cgroup: Option<&str>,
        target_exe_path: Option<&str>,
        target_exe_sha256: Option<&str>,
        now_unix_ms: u64,
    ) -> Result<BrokerDecision, DispatchError> {
        if verdict.protocol_version.major != 2 {
            return Err(DispatchError::VersionMismatch);
        }
        if verdict.platform_kind != PlatformKind::LinuxProcStartTicks {
            return Err(DispatchError::ActionDenied);
        }
        if now_unix_ms > verdict.expires_at_unix_ms {
            return Err(DispatchError::Expired);
        }
        if verdict.expires_at_unix_ms > now_unix_ms.saturating_add(MAX_EXPIRY_WINDOW_MS) {
            return Err(DispatchError::ActionDenied);
        }

        self.purge_expired_replay(now_unix_ms);
        if self.replay_cache.contains_key(&verdict.request_id) {
            return Err(DispatchError::ReplayDetected);
        }

        if let Some(state) = self.instance_last_seq.get(&verdict.detector_instance_id) {
            if verdict.connection_seq <= state.last_seq {
                return Err(DispatchError::ReplayDetected);
            }
        } else if self.instance_last_seq.len() >= MAX_TRACKED_INSTANCES {
            self.instance_last_seq.retain(|_, st| {
                now_unix_ms.saturating_sub(st.last_seen_ms) <= MAX_INSTANCE_STALE_MS
            });
            if self.instance_last_seq.len() >= MAX_TRACKED_INSTANCES {
                return Err(DispatchError::ActionDenied);
            }
        }

        if verdict.policy_generation != self.active_policy_generation {
            return Err(DispatchError::ActionDenied);
        }
        if self.is_model_degraded || verdict.model_bundle_sha256 != self.trusted_model_sha256 {
            return Err(DispatchError::ActionDenied);
        }

        if verdict.requested_action.requires_process() {
            if verdict.target_process_id == 0
                || verdict.target_start_ticks == 0
                || is_protected_pid(
                    verdict.target_process_id,
                    self.broker_pid,
                    self.observer_pid,
                    target_cgroup,
                )
                || target_exe_path.is_some_and(is_protected_system_exe)
            {
                return Err(DispatchError::ActionDenied);
            }

            if let Some(ref allowlist) = self.allowlist
                && let (Some(exe_path), Some(exe_sha)) = (target_exe_path, target_exe_sha256)
                && allowlist.is_exempt(exe_sha, None, Some(exe_path))
            {
                return Err(DispatchError::ActionDenied);
            }
        }

        if verdict.requested_action == VerdictV2Action::HardKill
            && (!self.hard_kill_enabled
                || verdict.corroborating_evidence_count < self.minimum_corroborating_evidence)
        {
            return Err(DispatchError::ActionDenied);
        }

        if verdict.requested_action.requires_network() {
            match verdict.network_target {
                Some(spec) if !is_protected_ip(spec.addr) => {
                    // Also guard IPv4-mapped IPv6 loopback (::ffff:127.0.0.1).
                    if let IpAddr::V6(v6) = spec.addr
                        && let Some(v4) = v6.to_ipv4_mapped()
                        && v4 == Ipv4Addr::LOCALHOST
                    {
                        return Err(DispatchError::ActionDenied);
                    }
                }
                _ => return Err(DispatchError::ActionDenied),
            }
        }

        // Record replay nonce & monotonic sequence only after all policy gates pass.
        self.insert_replay(
            verdict.request_id,
            verdict.expires_at_unix_ms.saturating_add(60_000),
        );
        self.instance_last_seq.insert(
            verdict.detector_instance_id,
            InstanceSeqState {
                last_seq: verdict.connection_seq,
                last_seen_ms: now_unix_ms,
            },
        );

        match verdict.requested_action {
            VerdictV2Action::Alert => Ok(BrokerDecision::AlertOnly {
                evidence_digest: verdict.evidence_digest,
            }),
            VerdictV2Action::SuspendAndAlert => {
                if self.suspended.len() < MAX_SUSPENDED_RECORDS {
                    self.suspended.push(SuspendedProcessRecord {
                        pid: verdict.target_process_id,
                        start_ticks: verdict.target_start_ticks,
                        expires_at_unix_ms: now_unix_ms.saturating_add(self.suspend_ttl_ms),
                    });
                }
                Ok(BrokerDecision::SuspendProcess {
                    pid: verdict.target_process_id,
                    start_ticks: verdict.target_start_ticks,
                    evidence_digest: verdict.evidence_digest,
                })
            }
            VerdictV2Action::HardKill => Ok(BrokerDecision::KillProcess {
                pid: verdict.target_process_id,
                start_ticks: verdict.target_start_ticks,
                evidence_digest: verdict.evidence_digest,
            }),
            VerdictV2Action::QuarantineNetwork => Ok(BrokerDecision::QuarantineNetwork {
                spec: verdict.network_target.expect("validated above"),
                evidence_digest: verdict.evidence_digest,
            }),
            VerdictV2Action::SuspendAndQuarantine => {
                if self.suspended.len() < MAX_SUSPENDED_RECORDS {
                    self.suspended.push(SuspendedProcessRecord {
                        pid: verdict.target_process_id,
                        start_ticks: verdict.target_start_ticks,
                        expires_at_unix_ms: now_unix_ms.saturating_add(self.suspend_ttl_ms),
                    });
                }
                Ok(BrokerDecision::SuspendAndQuarantine {
                    pid: verdict.target_process_id,
                    start_ticks: verdict.target_start_ticks,
                    spec: verdict.network_target.expect("validated above"),
                    evidence_digest: verdict.evidence_digest,
                })
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kavach_core::ArtifactVersion;

    fn sample_v2(action: VerdictV2Action, pid: u32, seq: u64) -> VerdictV2 {
        VerdictV2 {
            protocol_version: ArtifactVersion { major: 2, minor: 0 },
            request_id: [seq as u8; 16],
            issued_at_unix_ms: 10_000,
            expires_at_unix_ms: 20_000,
            detector_instance_id: [0xAB; 16],
            connection_seq: seq,
            platform_kind: PlatformKind::LinuxProcStartTicks,
            requested_action: action,
            evidence_digest: [0x55; 32],
            model_bundle_sha256: [0x77; 32],
            policy_generation: 1,
            target_process_id: pid,
            target_start_ticks: 9001,
            corroborating_evidence_count: 3,
            network_target: Some(NetworkQuarantineSpec {
                addr: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5)),
                port: 443,
                protocol: 6,
                ttl_seconds: 300,
            }),
            reserved: [0, 0, 0],
        }
    }

    #[test]
    fn test_rejects_windows_platform_and_protected_pid_and_loopback() {
        let mut policy = LinuxBrokerPolicy::new(1, false, 3, [0x77; 32], false, 60);
        policy.set_observer_pid(Some(500));

        // 1. WindowsFiletime rejected on Linux broker
        let mut win_v = sample_v2(VerdictV2Action::SuspendAndAlert, 4000, 1);
        win_v.platform_kind = PlatformKind::WindowsFiletime;
        assert_eq!(
            policy.evaluate(&win_v, None, 15_000),
            Err(DispatchError::ActionDenied)
        );

        // 2. PID 1, observer PID 500, and systemd cgroup all rejected
        assert_eq!(
            policy.evaluate(
                &sample_v2(VerdictV2Action::SuspendAndAlert, 1, 1),
                None,
                15_000
            ),
            Err(DispatchError::ActionDenied)
        );
        assert_eq!(
            policy.evaluate(
                &sample_v2(VerdictV2Action::SuspendAndAlert, 500, 1),
                None,
                15_000
            ),
            Err(DispatchError::ActionDenied)
        );
        assert_eq!(
            policy.evaluate(
                &sample_v2(VerdictV2Action::SuspendAndAlert, 4000, 1),
                Some("/system.slice/systemd-journald.service"),
                15_000
            ),
            Err(DispatchError::ActionDenied)
        );
        assert_eq!(
            policy.evaluate(
                &sample_v2(VerdictV2Action::SuspendAndAlert, 4000, 1),
                Some("/system.slice/kavach-observer.service"),
                15_000
            ),
            Err(DispatchError::ActionDenied)
        );
        assert_eq!(
            policy.evaluate_target(
                &sample_v2(VerdictV2Action::SuspendAndAlert, 4000, 1),
                Some("/user.slice/user-1000.slice/user@1000.service/session.slice/org.gnome.Shell@wayland.service"),
                Some("/usr/bin/gnome-shell"),
                None,
                15_000
            ),
            Err(DispatchError::ActionDenied)
        );
        assert_eq!(
            policy.evaluate_target(
                &sample_v2(VerdictV2Action::SuspendAndAlert, 4000, 1),
                Some("/user.slice/user-1000.slice/session-2.scope"),
                Some("/usr/bin/gnome-shell"),
                None,
                15_000
            ),
            Err(DispatchError::ActionDenied)
        );

        // 3. Loopback IP quarantine rejected
        let mut loop_v = sample_v2(VerdictV2Action::QuarantineNetwork, 0, 1);
        loop_v.network_target = Some(NetworkQuarantineSpec {
            addr: IpAddr::V4(Ipv4Addr::LOCALHOST),
            port: 0,
            protocol: 6,
            ttl_seconds: 60,
        });
        assert_eq!(
            policy.evaluate(&loop_v, None, 15_000),
            Err(DispatchError::ActionDenied)
        );
    }

    #[test]
    fn test_monotonic_sequence_replay_and_ttl_expiry() {
        let mut policy = LinuxBrokerPolicy::new(1, false, 3, [0x77; 32], false, 60);

        let v1 = sample_v2(VerdictV2Action::SuspendAndAlert, 4000, 10);
        assert!(matches!(
            policy.evaluate(&v1, Some("/user.slice/app.scope"), 15_000),
            Ok(BrokerDecision::SuspendProcess { pid: 4000, .. })
        ));

        // Duplicate request_id -> ReplayDetected
        assert_eq!(
            policy.evaluate(&v1, None, 15_100),
            Err(DispatchError::ReplayDetected)
        );

        // Out-of-order lower connection_seq -> ReplayDetected
        let v_old_seq = sample_v2(VerdictV2Action::SuspendAndAlert, 4001, 9);
        assert_eq!(
            policy.evaluate(&v_old_seq, None, 15_200),
            Err(DispatchError::ReplayDetected)
        );

        // HardKill denied when hard_kill_enabled=false
        let kill_v = sample_v2(VerdictV2Action::HardKill, 4002, 11);
        assert_eq!(
            policy.evaluate(&kill_v, None, 15_300),
            Err(DispatchError::ActionDenied)
        );

        // Suspension expires cleanly after TTL (60s -> 75_000)
        assert!(policy.take_expired_suspensions(50_000).is_empty());
        assert_eq!(policy.take_expired_suspensions(76_000).len(), 1);
    }

    #[test]
    fn test_instance_cap_does_not_clear_and_future_expiry_overflow_rejected() {
        let mut policy = LinuxBrokerPolicy::new(1, false, 3, [0x77; 32], false, 60);

        // 1. Future expiry near u64::MAX must be denied without overflow/panic.
        let mut future_v = sample_v2(VerdictV2Action::Alert, 0, 1);
        future_v.expires_at_unix_ms = u64::MAX;
        future_v.issued_at_unix_ms = u64::MAX - 10;
        assert_eq!(
            policy.evaluate(&future_v, None, 15_000),
            Err(DispatchError::ActionDenied)
        );

        // 2. Filling MAX_TRACKED_INSTANCES must NOT wipe earlier instance sequence state.
        for i in 0..MAX_TRACKED_INSTANCES {
            let mut v = sample_v2(VerdictV2Action::Alert, 0, 10);
            let mut id = [0u8; 16];
            id[..2].copy_from_slice(&(i as u16).to_be_bytes());
            v.detector_instance_id = id;
            v.request_id = id;
            policy
                .evaluate(&v, None, 15_000)
                .expect("instance slot within bound");
        }

        // 257th unknown instance denied instead of clearing the map.
        let mut extra = sample_v2(VerdictV2Action::Alert, 0, 1);
        extra.detector_instance_id = [0xFF; 16];
        extra.request_id = [0xFE; 16];
        assert_eq!(
            policy.evaluate(&extra, None, 15_000),
            Err(DispatchError::ActionDenied)
        );

        // Instance 0 still enforces monotonic seq > 10.
        let mut replay_inst0 = sample_v2(VerdictV2Action::Alert, 0, 5);
        replay_inst0.detector_instance_id = [0u8; 16];
        replay_inst0.request_id = [0xDD; 16];
        assert_eq!(
            policy.evaluate(&replay_inst0, None, 15_000),
            Err(DispatchError::ReplayDetected)
        );

        // Once earlier entries age past MAX_INSTANCE_STALE_MS, stale slots are reclaimed
        // without wiping any fresh active instance.
        let stale_check_now = 15_000 + MAX_INSTANCE_STALE_MS + 1;
        // Refresh instance 0 at an intermediate time so only 1..255 go stale.
        let mut active_inst0 = sample_v2(VerdictV2Action::Alert, 0, 11);
        active_inst0.detector_instance_id = [0u8; 16];
        active_inst0.request_id = [0xDC; 16];
        active_inst0.expires_at_unix_ms = stale_check_now - 10_000 + 20_000;
        policy
            .evaluate(&active_inst0, None, stale_check_now - 10_000)
            .expect("refresh instance 0");

        let mut rotated = sample_v2(VerdictV2Action::Alert, 0, 1);
        rotated.detector_instance_id = [0xEE; 16];
        rotated.request_id = [0xED; 16];
        rotated.expires_at_unix_ms = stale_check_now + 20_000;
        policy
            .evaluate(&rotated, None, stale_check_now)
            .expect("stale instances reclaimed after TTL");

        // Refreshed instance 0 was NOT cleared and still rejects seq <= 11.
        let mut replay_refreshed = sample_v2(VerdictV2Action::Alert, 0, 11);
        replay_refreshed.detector_instance_id = [0u8; 16];
        replay_refreshed.request_id = [0xDB; 16];
        replay_refreshed.expires_at_unix_ms = stale_check_now + 20_000;
        assert_eq!(
            policy.evaluate(&replay_refreshed, None, stale_check_now),
            Err(DispatchError::ReplayDetected)
        );
    }

    #[test]
    fn test_allowlist_exemption_blocks_process_containment() {
        let mut policy = LinuxBrokerPolicy::new(1, false, 3, [0x77; 32], false, 60);
        let exe_hash = "ab".repeat(32);
        policy.set_allowlist(Some(AllowlistManifest {
            artifact_version: ArtifactVersion { major: 1, minor: 0 },
            allowlist_id: "test".into(),
            issued_at: "2026-01-01T00:00:00Z".into(),
            expires_at: "2027-01-01T00:00:00Z".into(),
            policy_generation: 1,
            signed_payload_sha256: "00".repeat(32),
            key_id: "k1".into(),
            entries: vec![kavach_core::AllowlistEntry {
                entry_id: "trusted-rustc".into(),
                image_sha256: exe_hash.clone(),
                authenticode: None,
                product_name: "rustc".into(),
                allowed_actions: vec!["suspend_and_alert".into()],
                path_scope: vec!["/usr/bin/rustc".into()],
                expires_at: "2027-01-01T00:00:00Z".into(),
            }],
            signature: String::new(),
        }));

        let v = sample_v2(VerdictV2Action::SuspendAndAlert, 4005, 1);
        assert_eq!(
            policy.evaluate_target(&v, None, Some("/usr/bin/rustc"), Some(&exe_hash), 15_000),
            Err(DispatchError::ActionDenied)
        );
    }
}
