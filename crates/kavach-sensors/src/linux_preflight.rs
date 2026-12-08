//! Linux deployment compatibility preflight checks per ADR 010 and linux-port-plan.md.
//!
//! Performs read-only sysfs/procfs inspection (zero subprocesses, zero unsafe) to verify
//! BTF, LSM lockdown, cgroup v2, journald, audit netlink, watch-root filesystems, and NPU state.

use kavach_core::{LINUX_WATCH_ROOTS, NpuHardwareInfo};
use serde::Serialize;
use std::fmt;
use std::path::Path;

/// Kernel LSM lockdown state read from `/sys/kernel/security/lockdown`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum LockdownMode {
    None,
    Integrity,
    Confidentiality,
    Unavailable,
    Unknown(String),
}

impl fmt::Display for LockdownMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::None => write!(f, "none"),
            Self::Integrity => write!(f, "integrity"),
            Self::Confidentiality => write!(f, "confidentiality"),
            Self::Unavailable => write!(f, "unavailable"),
            Self::Unknown(raw) => write!(f, "unknown({raw})"),
        }
    }
}

/// Resolved filesystem mount details for a configured Linux watch root.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct WatchMountInfo {
    pub watch_root: String,
    pub mount_point: String,
    pub fstype: String,
    pub is_network_fs: bool,
}

/// Read-only host compatibility report for Phase 2+ Linux telemetry collectors.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LinuxPreflightReport {
    pub kernel_release: Option<String>,
    pub btf_available: bool,
    pub bpf_fs_mounted: bool,
    pub lockdown_mode: LockdownMode,
    pub cgroup_v2_available: bool,
    pub journald_socket_present: bool,
    pub audit_netlink_present: bool,
    pub npu_device_detected: bool,
    pub npu_driver_version: Option<String>,
    pub xrt_runtime_dir: Option<String>,
    pub watch_mounts: Vec<WatchMountInfo>,
    pub warnings: Vec<String>,
}

impl LinuxPreflightReport {
    /// Collects live compatibility state from the local Linux host.
    pub fn collect() -> Self {
        let kernel_release = std::fs::read_to_string("/proc/sys/kernel/osrelease")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());

        let btf_available = Path::new("/sys/kernel/btf/vmlinux").is_file();
        let lockdown_mode = std::fs::read_to_string("/sys/kernel/security/lockdown")
            .map(|s| parse_lockdown_mode(&s))
            .unwrap_or(LockdownMode::Unavailable);
        let cgroup_v2_available = Path::new("/sys/fs/cgroup/cgroup.controllers").is_file();
        let journald_socket_present = Path::new("/run/systemd/journal/socket").exists();

        let audit_netlink_present = std::fs::read_to_string("/proc/net/netlink")
            .map(|s| parse_netlink_has_audit(&s))
            .unwrap_or(false);

        let mounts_raw = std::fs::read_to_string("/proc/mounts").unwrap_or_default();
        let mounts = parse_proc_mounts(&mounts_raw);
        let bpf_fs_mounted = mounts.iter().any(|(_, fstype)| fstype == "bpf");
        let watch_mounts = resolve_watch_mounts(&mounts, &LINUX_WATCH_ROOTS);

        let hw = NpuHardwareInfo::probe();

        Self::from_collected(
            kernel_release,
            btf_available,
            bpf_fs_mounted,
            lockdown_mode,
            cgroup_v2_available,
            journald_socket_present,
            audit_netlink_present,
            hw.device_detected,
            hw.driver_version,
            hw.runtime_bin_dir.map(|p| p.display().to_string()),
            watch_mounts,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn from_collected(
        kernel_release: Option<String>,
        btf_available: bool,
        bpf_fs_mounted: bool,
        lockdown_mode: LockdownMode,
        cgroup_v2_available: bool,
        journald_socket_present: bool,
        audit_netlink_present: bool,
        npu_device_detected: bool,
        npu_driver_version: Option<String>,
        xrt_runtime_dir: Option<String>,
        watch_mounts: Vec<WatchMountInfo>,
    ) -> Self {
        let mut warnings = Vec::new();

        if !btf_available {
            warnings.push(
                "BTF (/sys/kernel/btf/vmlinux) missing: CO-RE eBPF probes unavailable".to_string(),
            );
        }
        if !bpf_fs_mounted {
            warnings.push("bpffs (/sys/fs/bpf) not mounted: pinned BPF maps disabled".to_string());
        }
        match &lockdown_mode {
            LockdownMode::Integrity => warnings.push(
                "kernel lockdown=[integrity]: prefer stable tracepoints over kprobes/destructive BPF helpers"
                    .to_string(),
            ),
            LockdownMode::Confidentiality => warnings.push(
                "kernel lockdown=[confidentiality]: eBPF kernel telemetry reads may be restricted"
                    .to_string(),
            ),
            _ => {}
        }
        if !cgroup_v2_available {
            warnings.push(
                "cgroup v2 unified hierarchy not detected at /sys/fs/cgroup/cgroup.controllers"
                    .to_string(),
            );
        }
        if !journald_socket_present {
            warnings
                .push("systemd-journald socket missing at /run/systemd/journal/socket".to_string());
        }
        if !audit_netlink_present {
            warnings.push(
                "NETLINK_AUDIT (protocol 9) socket not active in /proc/net/netlink; Phase 2 will rely on journald + eBPF"
                    .to_string(),
            );
        }
        for mount in &watch_mounts {
            if mount.is_network_fs {
                warnings.push(format!(
                    "watch root {} resides on network filesystem {} ({}): fanotify misses remote writes",
                    mount.watch_root, mount.fstype, mount.mount_point
                ));
            }
        }
        warnings.push(
            "fanotify FAN_MARK_MOUNT / FAN_REPORT_PIDFD requires isolated collector with CAP_SYS_ADMIN (mmap writes are out of scope)"
                .to_string(),
        );

        Self {
            kernel_release,
            btf_available,
            bpf_fs_mounted,
            lockdown_mode,
            cgroup_v2_available,
            journald_socket_present,
            audit_netlink_present,
            npu_device_detected,
            npu_driver_version,
            xrt_runtime_dir,
            watch_mounts,
            warnings,
        }
    }

    /// True if host satisfies CO-RE eBPF prerequisites without confidentiality lockdown block.
    pub fn ebpf_ready(&self) -> bool {
        self.btf_available
            && self.cgroup_v2_available
            && !matches!(self.lockdown_mode, LockdownMode::Confidentiality)
    }

    /// True if all configured watch roots reside on local filesystems observable by fanotify.
    pub fn fanotify_mounts_supported(&self) -> bool {
        !self.watch_mounts.is_empty() && self.watch_mounts.iter().all(|m| !m.is_network_fs)
    }

    /// Serializes the compatibility report as formatted JSON.
    pub fn to_json_pretty(&self) -> Result<String, String> {
        serde_json::to_string_pretty(self).map_err(|e| format!("failed to serialize report: {e}"))
    }
}

impl fmt::Display for LinuxPreflightReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "=== Kavach-NPU Linux Deployment Preflight ===")?;
        writeln!(
            f,
            "  Kernel Release:          {}",
            self.kernel_release.as_deref().unwrap_or("UNKNOWN")
        )?;
        writeln!(f, "  Kernel BTF (vmlinux):    {}", self.btf_available)?;
        writeln!(f, "  BPF Filesystem (/sys/fs/bpf): {}", self.bpf_fs_mounted)?;
        writeln!(f, "  LSM Lockdown Mode:       {}", self.lockdown_mode)?;
        writeln!(f, "  cgroup v2 Unified:       {}", self.cgroup_v2_available)?;
        writeln!(
            f,
            "  systemd-journald Socket: {}",
            self.journald_socket_present
        )?;
        writeln!(
            f,
            "  Audit Netlink Active:    {}",
            self.audit_netlink_present
        )?;
        writeln!(f, "  eBPF Readiness Gate:     {}", self.ebpf_ready())?;
        writeln!(
            f,
            "  fanotify Local Mounts:   {}",
            self.fanotify_mounts_supported()
        )?;
        writeln!(f, "  AMD XDNA NPU Detected:   {}", self.npu_device_detected)?;
        writeln!(
            f,
            "  XRT Runtime Directory:   {}",
            self.xrt_runtime_dir.as_deref().unwrap_or("MISSING")
        )?;
        writeln!(f, "  Watch Roots:")?;
        for m in &self.watch_mounts {
            writeln!(
                f,
                "    - {} -> mount={} fstype={} network_fs={}",
                m.watch_root, m.mount_point, m.fstype, m.is_network_fs
            )?;
        }
        if !self.warnings.is_empty() {
            writeln!(f, "  Notes & Warnings:")?;
            for w in &self.warnings {
                writeln!(f, "    [!] {w}")?;
            }
        }
        Ok(())
    }
}

/// Parses `/sys/kernel/security/lockdown` (e.g. `none [integrity] confidentiality`).
pub fn parse_lockdown_mode(raw: &str) -> LockdownMode {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return LockdownMode::Unavailable;
    }
    if let Some(start) = trimmed.find('[')
        && let Some(rel_end) = trimmed[start + 1..].find(']')
    {
        let token = trimmed[start + 1..start + 1 + rel_end].trim();
        return match token {
            "none" => LockdownMode::None,
            "integrity" => LockdownMode::Integrity,
            "confidentiality" => LockdownMode::Confidentiality,
            other => LockdownMode::Unknown(other.to_string()),
        };
    }
    match trimmed {
        "none" => LockdownMode::None,
        "integrity" => LockdownMode::Integrity,
        "confidentiality" => LockdownMode::Confidentiality,
        other => LockdownMode::Unknown(other.to_string()),
    }
}

/// Checks `/proc/net/netlink` for active protocol 9 (`NETLINK_AUDIT`) sockets.
pub fn parse_netlink_has_audit(raw: &str) -> bool {
    raw.lines().skip(1).any(|line| {
        let mut cols = line.split_whitespace();
        let _sk = cols.next();
        cols.next() == Some("9")
    })
}

/// Unescapes `/proc/mounts` octal sequences (`\040`, `\011`, `\012`, `\134`).
fn unescape_mount_field(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'\\'
            && i + 3 < bytes.len()
            && bytes[i + 1..i + 4]
                .iter()
                .all(|b| (b'0'..=b'7').contains(b))
        {
            let oct = &input[i + 1..i + 4];
            if let Ok(val) = u8::from_str_radix(oct, 8) {
                out.push(val);
                i += 4;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Parses `(mount_point, fstype)` pairs from `/proc/mounts` content.
pub fn parse_proc_mounts(raw: &str) -> Vec<(String, String)> {
    raw.lines()
        .filter_map(|line| {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                return None;
            }
            let mut cols = trimmed.split_whitespace();
            let _source = cols.next()?;
            let target = unescape_mount_field(cols.next()?);
            let fstype = cols.next()?.to_string();
            Some((target, fstype))
        })
        .collect()
}

/// Returns true for known remote/network filesystems unsupported by local `fanotify`.
pub fn is_network_fstype(fstype: &str) -> bool {
    matches!(
        fstype,
        "nfs"
            | "nfs4"
            | "cifs"
            | "smb3"
            | "smbfs"
            | "fuse.sshfs"
            | "9p"
            | "afs"
            | "ceph"
            | "glusterfs"
    )
}

/// Matches each watch root against the longest mount-point prefix in `mounts`.
pub fn resolve_watch_mounts(mounts: &[(String, String)], roots: &[&str]) -> Vec<WatchMountInfo> {
    roots
        .iter()
        .map(|&root| {
            let root_path = Path::new(root);
            let best = mounts
                .iter()
                .filter(|(mp, _)| root_path.starts_with(Path::new(mp)))
                .max_by_key(|(mp, _)| mp.len());

            match best {
                Some((mp, fstype)) => WatchMountInfo {
                    watch_root: root.to_string(),
                    mount_point: mp.clone(),
                    fstype: fstype.clone(),
                    is_network_fs: is_network_fstype(fstype),
                },
                None => WatchMountInfo {
                    watch_root: root.to_string(),
                    mount_point: "unmatched".to_string(),
                    fstype: "unknown".to_string(),
                    is_network_fs: false,
                },
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_lockdown_modes() {
        assert_eq!(
            parse_lockdown_mode("none [integrity] confidentiality\n"),
            LockdownMode::Integrity
        );
        assert_eq!(
            parse_lockdown_mode("[none] integrity confidentiality"),
            LockdownMode::None
        );
        assert_eq!(
            parse_lockdown_mode("none integrity [confidentiality]"),
            LockdownMode::Confidentiality
        );
        assert_eq!(parse_lockdown_mode(""), LockdownMode::Unavailable);
        assert_eq!(
            parse_lockdown_mode("none [custom]"),
            LockdownMode::Unknown("custom".into())
        );
    }

    #[test]
    fn test_parse_netlink_audit_detection() {
        let sample = "sk Eth Pid Groups Rmem Wmem Dump Locks Drops Inode\n\
                      0000 0 6901 00000440 0 0 0 2 0 53674\n\
                      0000 9 1120 00000001 0 0 0 2 0 11223\n";
        assert!(parse_netlink_has_audit(sample));

        let without_audit = "sk Eth Pid Groups Rmem Wmem Dump Locks Drops Inode\n\
                             0000 0 6901 00000440 0 0 0 2 0 53674\n";
        assert!(!parse_netlink_has_audit(without_audit));
    }

    #[test]
    fn test_parse_mounts_and_network_fs_flagging() {
        let mounts_txt = "/dev/nvme0n1p5 / ext4 rw,relatime 0 0\n\
                          10.0.0.5:/export/home /home nfs4 rw,relatime 0 0\n\
                          //nas/opt\\040share /opt cifs rw 0 0\n\
                          malformed_line\n";
        let parsed = parse_proc_mounts(mounts_txt);
        let resolved = resolve_watch_mounts(&parsed, &["/home", "/etc", "/opt"]);
        assert_eq!(resolved.len(), 3);

        assert_eq!(resolved[0].watch_root, "/home");
        assert_eq!(resolved[0].fstype, "nfs4");
        assert!(resolved[0].is_network_fs);

        assert_eq!(resolved[1].watch_root, "/etc");
        assert_eq!(resolved[1].mount_point, "/");
        assert_eq!(resolved[1].fstype, "ext4");
        assert!(!resolved[1].is_network_fs);

        assert_eq!(resolved[2].watch_root, "/opt");
        assert_eq!(resolved[2].fstype, "cifs");
        assert!(resolved[2].is_network_fs);
    }

    #[test]
    fn test_preflight_report_warnings_and_json() {
        let report = LinuxPreflightReport::from_collected(
            Some("7.0.0-48-generic".into()),
            false,
            false,
            LockdownMode::Confidentiality,
            false,
            false,
            false,
            true,
            Some("2.25".into()),
            Some("/opt/xilinx/xrt".into()),
            vec![WatchMountInfo {
                watch_root: "/home".into(),
                mount_point: "/home".into(),
                fstype: "nfs4".into(),
                is_network_fs: true,
            }],
        );
        assert!(!report.ebpf_ready());
        assert!(!report.fanotify_mounts_supported());
        assert!(report.warnings.iter().any(|w| w.contains("BTF")));
        assert!(report.warnings.iter().any(|w| w.contains("nfs4")));
        assert!(report.warnings.iter().any(|w| w.contains("CAP_SYS_ADMIN")));

        let json = report.to_json_pretty().expect("json serialize");
        assert!(json.contains("7.0.0-48-generic"));
        assert!(json.contains("\"confidentiality\""));
    }
}
