//! PID-reuse-safe Linux process containment (`pidfd_open` + post-open `starttime` check)
//! and `systemd` `LISTEN_FDS` socket adoption per ADR 012.
//!
//! Syscall `unsafe` blocks are strictly confined to this module and compiled ONLY when
//! `--features active-containment` is enabled on Linux.

use std::path::PathBuf;

/// Parses field 22 (`starttime` ticks) from `/proc/<pid>/stat`, safely handling `comm` parens.
pub fn parse_proc_starttime(raw: &str) -> Option<u64> {
    let rparen = raw.rfind(')')?;
    let after_comm = raw.get(rparen + 1..)?.trim_start();
    after_comm
        .split_whitespace()
        .nth(19)
        .and_then(|tok| tok.parse::<u64>().ok())
}

/// Reads live `starttime` ticks for `pid` from `/proc/<pid>/stat`.
pub fn read_proc_starttime(pid: u32) -> Result<u64, String> {
    let raw = std::fs::read_to_string(format!("/proc/{pid}/stat"))
        .map_err(|e| format!("failed reading /proc/{pid}/stat: {e}"))?;
    parse_proc_starttime(&raw).ok_or_else(|| format!("malformed /proc/{pid}/stat starttime field"))
}

/// Reads the cgroup v2 unified slice path for `pid` from `/proc/<pid>/cgroup`.
pub fn read_proc_cgroup(pid: u32) -> Option<String> {
    let raw = std::fs::read_to_string(format!("/proc/{pid}/cgroup")).ok()?;
    raw.lines()
        .find_map(|line| line.strip_prefix("0::"))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
}

/// Resolves executable path `/proc/<pid>/exe` if readable.
pub fn read_proc_exe(pid: u32) -> Option<PathBuf> {
    std::fs::read_link(format!("/proc/{pid}/exe")).ok()
}

/// Parses `LISTEN_PID` / `LISTEN_FDS` for `systemd` socket activation.
pub fn parse_systemd_listen_fds(
    listen_pid: Option<&str>,
    listen_fds: Option<&str>,
    current_pid: u32,
) -> usize {
    let Some(pid_ok) = listen_pid.and_then(|s| s.trim().parse::<u32>().ok()) else {
        return 0;
    };
    if pid_ok != current_pid {
        return 0;
    }
    listen_fds
        .and_then(|s| s.trim().parse::<usize>().ok())
        .unwrap_or(0)
}

#[cfg(feature = "active-containment")]
pub mod containment_exec {
    use super::read_proc_starttime;
    use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::net::UnixListener;

    /// Verified `pidfd` handle guaranteeing no PID-reuse race between check and signal.
    pub struct VerifiedPidFd {
        fd: OwnedFd,
    }

    impl VerifiedPidFd {
        /// Opens `pidfd_open(pid, 0)` and verifies post-open `/proc/<pid>/stat` field 22.
        pub fn open_verified(pid: u32, expected_start_ticks: u64) -> Result<Self, String> {
            if pid <= 1 {
                return Err(format!("refusing to open pidfd for protected PID {pid}"));
            }
            // SAFETY: SYS_pidfd_open takes integer pid and flags=0 and returns a new fd or -1.
            let raw_fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid as libc::pid_t, 0u32) };
            if raw_fd < 0 {
                let err = std::io::Error::last_os_error();
                return Err(format!("pidfd_open({pid}) failed: {err}"));
            }
            // SAFETY: raw_fd was just returned non-negative by SYS_pidfd_open and is owned exclusively.
            let fd = unsafe { OwnedFd::from_raw_fd(raw_fd as std::os::unix::io::RawFd) };

            // Post-open verification eliminates PID-reuse TOCTOU.
            let actual_ticks = read_proc_starttime(pid)?;
            if actual_ticks != expected_start_ticks {
                return Err(format!(
                    "PID reuse detected for {pid}: expected start_ticks={expected_start_ticks}, actual={actual_ticks}"
                ));
            }
            Ok(Self { fd })
        }

        /// Sends `signal` (`SIGSTOP`, `SIGCONT`, `SIGKILL`) directly to the held `pidfd`.
        pub fn send_signal(&self, signal: libc::c_int) -> Result<(), String> {
            // SAFETY: fd is a valid owned pidfd; siginfo=NULL and flags=0 per pidfd_send_signal(2).
            let rc = unsafe {
                libc::syscall(
                    libc::SYS_pidfd_send_signal,
                    self.fd.as_raw_fd(),
                    signal,
                    std::ptr::null::<libc::siginfo_t>(),
                    0u32,
                )
            };
            if rc < 0 {
                let err = std::io::Error::last_os_error();
                return Err(format!("pidfd_send_signal({signal}) failed: {err}"));
            }
            Ok(())
        }
    }

    /// Adopts systemd socket-activated FD `3` when `LISTEN_PID`/`LISTEN_FDS` match.
    pub fn adopt_systemd_socket() -> Option<UnixListener> {
        let count = super::parse_systemd_listen_fds(
            std::env::var("LISTEN_PID").ok().as_deref(),
            std::env::var("LISTEN_FDS").ok().as_deref(),
            std::process::id(),
        );
        if count == 0 {
            return None;
        }
        // SAFETY: systemd passes the first activated listening socket at FD 3 when LISTEN_FDS >= 1.
        Some(unsafe { UnixListener::from_raw_fd(3) })
    }
}

#[cfg(not(feature = "active-containment"))]
pub mod containment_exec {
    use std::os::unix::net::UnixListener;

    pub struct VerifiedPidFd;

    impl VerifiedPidFd {
        pub fn open_verified(_pid: u32, _expected_start_ticks: u64) -> Result<Self, String> {
            Err("active-containment feature is not compiled into kavach-broker".to_string())
        }

        pub fn send_signal(&self, _signal: i32) -> Result<(), String> {
            Err("active-containment feature is not compiled into kavach-broker".to_string())
        }
    }

    pub fn adopt_systemd_socket() -> Option<UnixListener> {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_self_proc_starttime_and_listen_fds_parsing() {
        let self_pid = std::process::id();
        let ticks = read_proc_starttime(self_pid).expect("read self starttime");
        assert!(ticks > 0);
        assert!(read_proc_exe(self_pid).is_some());

        assert_eq!(parse_systemd_listen_fds(Some("100"), Some("1"), 100), 1);
        assert_eq!(parse_systemd_listen_fds(Some("101"), Some("1"), 100), 0);
        assert_eq!(parse_systemd_listen_fds(None, Some("1"), 100), 0);
    }

    #[cfg(feature = "active-containment")]
    #[test]
    fn test_pidfd_open_rejects_mismatch_and_verifies_self() {
        let self_pid = std::process::id();
        let ticks = read_proc_starttime(self_pid).expect("self ticks");

        // Mismatched start_ticks must be rejected.
        assert!(containment_exec::VerifiedPidFd::open_verified(self_pid, ticks + 99).is_err());

        // Valid start_ticks succeeds and signal 0 (no-op liveness check) succeeds.
        let pfd = containment_exec::VerifiedPidFd::open_verified(self_pid, ticks)
            .expect("open verified self pidfd");
        pfd.send_signal(0).expect("signal 0 check");
    }
}
