//! Authenticated `AF_UNIX` server (`SO_PEERCRED` + `LISTEN_FDS` + Protocol v2) for `kavach-broker`.

use crate::policy::{BrokerDecision, LinuxBrokerPolicy};
use crate::sys_containment::{read_proc_cgroup, read_proc_exe};
#[cfg(feature = "active-containment")]
use crate::{
    nftables::{apply_nft_script, render_quarantine_element_script},
    sys_containment::containment_exec::VerifiedPidFd,
};
use kavach_core::allowlist::sha256_file_hex;
use kavach_core::{DispatchError, VERDICT_V2_WIRE_SIZE, VerdictV2};
use nix::sys::socket::{getsockopt, sockopt::PeerCredentials};
use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Default socket path owned by `systemd` `kavach-broker.socket`.
pub const DEFAULT_BROKER_SOCKET_PATH: &str = "/run/kavach/broker.sock";

/// Authenticated peer credentials from `SO_PEERCRED`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BrokerPeerCreds {
    pub pid: i32,
    pub uid: u32,
    pub gid: u32,
}

pub fn read_peer_creds(stream: &UnixStream) -> Result<BrokerPeerCreds, DispatchError> {
    let creds =
        getsockopt(stream, PeerCredentials).map_err(|_| DispatchError::AuthenticationFailed)?;
    Ok(BrokerPeerCreds {
        pid: creds.pid(),
        uid: creds.uid(),
        gid: creds.gid(),
    })
}

fn dispatch_err_to_code(err: DispatchError) -> u8 {
    match err {
        DispatchError::VersionMismatch => 1,
        DispatchError::ReplayDetected => 2,
        DispatchError::MalformedMessage => 3,
        DispatchError::AuthenticationFailed => 4,
        DispatchError::Expired => 5,
        DispatchError::ActionDenied => 6,
        DispatchError::BrokerUnreachable => 7,
    }
}

fn wire_v2_err_to_dispatch(err: kavach_core::WireV2Error) -> DispatchError {
    match err {
        kavach_core::WireV2Error::UnsupportedMajorVersion(_) => DispatchError::VersionMismatch,
        _ => DispatchError::MalformedMessage,
    }
}

/// Privileged Linux broker server handling authenticated Protocol v2 requests.
pub struct LinuxBrokerServer {
    listener: UnixListener,
    socket_path: Option<PathBuf>,
    allowed_uid: u32,
}

impl LinuxBrokerServer {
    /// Adopts a `systemd` socket-activated FD if present, otherwise binds `path` (`0660`).
    pub fn bind_or_adopt(path: &Path, allowed_uid: u32) -> std::io::Result<Self> {
        if let Some(adopted) = crate::sys_containment::containment_exec::adopt_systemd_socket() {
            return Ok(Self {
                listener: adopted,
                socket_path: None,
                allowed_uid,
            });
        }
        let _ = std::fs::remove_file(path);
        let listener = UnixListener::bind(path)?;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o660))?;
        Ok(Self {
            listener,
            socket_path: Some(path.to_path_buf()),
            allowed_uid,
        })
    }

    pub fn set_nonblocking(&self, nonblocking: bool) -> std::io::Result<()> {
        self.listener.set_nonblocking(nonblocking)
    }

    /// Accepts one connection, validates `SO_PEERCRED` + Protocol v2, evaluates policy, and executes.
    pub fn accept_and_handle_once(
        &self,
        policy: &mut LinuxBrokerPolicy,
        now_unix_ms: u64,
        execute_mutations: bool,
    ) -> Result<(BrokerPeerCreds, BrokerDecision), DispatchError> {
        let (mut stream, _) = self
            .listener
            .accept()
            .map_err(|_| DispatchError::BrokerUnreachable)?;
        let _ = stream.set_read_timeout(Some(Duration::from_millis(250)));
        let _ = stream.set_write_timeout(Some(Duration::from_millis(250)));

        let peer = read_peer_creds(&stream)?;
        if peer.uid != self.allowed_uid {
            let _ = stream.write_all(&[dispatch_err_to_code(DispatchError::AuthenticationFailed)]);
            return Err(DispatchError::AuthenticationFailed);
        }
        policy.set_observer_pid(u32::try_from(peer.pid).ok());

        let mut frame = [0u8; VERDICT_V2_WIRE_SIZE];
        if stream.read_exact(&mut frame).is_err() {
            let _ = stream.write_all(&[dispatch_err_to_code(DispatchError::MalformedMessage)]);
            return Err(DispatchError::MalformedMessage);
        }

        let verdict = match VerdictV2::from_slice(&frame) {
            Ok(v) => v,
            Err(e) => {
                let d_err = wire_v2_err_to_dispatch(e);
                let _ = stream.write_all(&[dispatch_err_to_code(d_err)]);
                return Err(d_err);
            }
        };

        let (target_cgroup, target_exe_path, target_exe_sha256) =
            if verdict.requested_action.requires_process() {
                let cgroup = read_proc_cgroup(verdict.target_process_id);
                let exe = read_proc_exe(verdict.target_process_id);
                let exe_str = exe.as_ref().map(|p| p.to_string_lossy().into_owned());
                // Hash `/proc/<pid>/exe` directly instead of resolving the target path under
                // `/home` (which `ProtectHome=yes` hides) and to bind verification to the live inode.
                let sha = if policy.has_allowlist()
                    && exe_str
                        .as_deref()
                        .is_some_and(|p| !p.ends_with(" (deleted)"))
                {
                    let proc_exe =
                        PathBuf::from(format!("/proc/{}/exe", verdict.target_process_id));
                    sha256_file_hex(&proc_exe).ok()
                } else {
                    None
                };
                (cgroup, exe_str, sha)
            } else {
                (None, None, None)
            };

        let decision = match policy.evaluate_target(
            &verdict,
            target_cgroup.as_deref(),
            target_exe_path.as_deref(),
            target_exe_sha256.as_deref(),
            now_unix_ms,
        ) {
            Ok(d) => d,
            Err(d_err) => {
                let _ = stream.write_all(&[dispatch_err_to_code(d_err)]);
                return Err(d_err);
            }
        };

        #[cfg(feature = "active-containment")]
        if execute_mutations && let Err(exec_err) = execute_decision(&decision) {
            eprintln!(
                "{{\"level\":\"error\",\"event\":\"broker_execution_failed\",\"error\":\"{}\"}}",
                exec_err.replace('"', "'")
            );
            let _ = stream.write_all(&[dispatch_err_to_code(DispatchError::ActionDenied)]);
            return Err(DispatchError::ActionDenied);
        }
        #[cfg(not(feature = "active-containment"))]
        if execute_mutations {
            let _ = stream.write_all(&[dispatch_err_to_code(DispatchError::ActionDenied)]);
            return Err(DispatchError::ActionDenied);
        }

        stream
            .write_all(&[0u8])
            .map_err(|_| DispatchError::BrokerUnreachable)?;
        Ok((peer, decision))
    }
}

impl Drop for LinuxBrokerServer {
    fn drop(&mut self) {
        if let Some(ref path) = self.socket_path {
            let _ = std::fs::remove_file(path);
        }
    }
}

#[cfg(feature = "active-containment")]
fn execute_decision(decision: &BrokerDecision) -> Result<(), String> {
    match decision {
        BrokerDecision::AlertOnly { .. } => Ok(()),
        BrokerDecision::SuspendProcess {
            pid, start_ticks, ..
        } => {
            let pfd = VerifiedPidFd::open_verified(*pid, *start_ticks)?;
            pfd.send_signal(libc::SIGSTOP)
        }
        BrokerDecision::KillProcess {
            pid, start_ticks, ..
        } => {
            let pfd = VerifiedPidFd::open_verified(*pid, *start_ticks)?;
            pfd.send_signal(libc::SIGKILL)
        }
        BrokerDecision::QuarantineNetwork { spec, .. } => {
            let script = render_quarantine_element_script(spec)?;
            apply_nft_script(&script)
        }
        BrokerDecision::SuspendAndQuarantine {
            pid,
            start_ticks,
            spec,
            ..
        } => {
            let pfd = VerifiedPidFd::open_verified(*pid, *start_ticks)?;
            pfd.send_signal(libc::SIGSTOP)?;
            let script = render_quarantine_element_script(spec)?;
            apply_nft_script(&script)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kavach_core::{ArtifactVersion, NetworkQuarantineSpec, PlatformKind, VerdictV2Action};
    use std::net::{IpAddr, Ipv4Addr};

    fn current_uid() -> u32 {
        nix::unistd::Uid::current().as_raw()
    }

    #[test]
    fn test_broker_server_rejects_wrong_uid_and_accepts_valid_alert() {
        let sock =
            std::env::temp_dir().join(format!("kavach-broker-test-{}.sock", std::process::id()));
        let uid = current_uid();

        // 1. Wrong expected UID -> AuthenticationFailed
        let srv_reject =
            LinuxBrokerServer::bind_or_adopt(&sock, uid.saturating_add(1)).expect("bind broker");
        let c_sock = sock.clone();
        let h1 = std::thread::spawn(move || {
            let mut stream = UnixStream::connect(c_sock).expect("connect");
            let mut resp = [0u8; 1];
            stream.read_exact(&mut resp).expect("read resp");
            resp[0]
        });
        let mut policy = LinuxBrokerPolicy::new(1, false, 3, [0x77; 32], false, 60);
        assert_eq!(
            srv_reject.accept_and_handle_once(&mut policy, 15_000, false),
            Err(DispatchError::AuthenticationFailed)
        );
        assert_eq!(h1.join().expect("join"), 4);
        drop(srv_reject);

        // 2. Valid UID + valid Alert verdict -> Ok + response 0
        let srv_ok = LinuxBrokerServer::bind_or_adopt(&sock, uid).expect("bind broker ok");
        let v = VerdictV2 {
            protocol_version: ArtifactVersion { major: 2, minor: 0 },
            request_id: [0x12; 16],
            issued_at_unix_ms: 10_000,
            expires_at_unix_ms: 20_000,
            detector_instance_id: [0x34; 16],
            connection_seq: 1,
            platform_kind: PlatformKind::LinuxProcStartTicks,
            requested_action: VerdictV2Action::Alert,
            evidence_digest: [0x56; 32],
            model_bundle_sha256: [0x77; 32],
            policy_generation: 1,
            target_process_id: 0,
            target_start_ticks: 0,
            corroborating_evidence_count: 1,
            network_target: Some(NetworkQuarantineSpec {
                addr: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10)),
                port: 443,
                protocol: 6,
                ttl_seconds: 60,
            }),
            reserved: [0, 0, 0],
        };
        let wire = v.to_wire();
        let c_sock2 = sock.clone();
        let h2 = std::thread::spawn(move || {
            let mut stream = UnixStream::connect(c_sock2).expect("connect");
            stream.write_all(&wire).expect("write wire");
            let mut resp = [0u8; 1];
            stream.read_exact(&mut resp).expect("read resp");
            resp[0]
        });
        let (_, decision) = srv_ok
            .accept_and_handle_once(&mut policy, 15_000, false)
            .expect("valid alert accepted");
        assert!(matches!(decision, BrokerDecision::AlertOnly { .. }));
        assert_eq!(h2.join().expect("join"), 0);

        // 3. Authenticated caller's own PID is automatically bound to observer_pid and denied targeting.
        let srv_self = LinuxBrokerServer::bind_or_adopt(&sock, uid).expect("bind broker self");
        let self_pid = std::process::id();
        let mut self_v = VerdictV2 {
            request_id: [0x99; 16],
            connection_seq: 2,
            requested_action: VerdictV2Action::SuspendAndAlert,
            target_process_id: self_pid,
            target_start_ticks: 9001,
            ..v
        };
        self_v.model_bundle_sha256 = [0x77; 32];
        let wire_self = self_v.to_wire();
        let c_sock3 = sock.clone();
        let h3 = std::thread::spawn(move || {
            let mut stream = UnixStream::connect(c_sock3).expect("connect");
            stream.write_all(&wire_self).expect("write wire");
            let mut resp = [0u8; 1];
            stream.read_exact(&mut resp).expect("read resp");
            resp[0]
        });
        assert_eq!(
            srv_self.accept_and_handle_once(&mut policy, 15_100, false),
            Err(DispatchError::ActionDenied)
        );
        assert_eq!(h3.join().expect("join"), 6);
    }
}
