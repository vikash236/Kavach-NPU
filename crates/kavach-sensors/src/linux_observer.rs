//! Linux observer-only AF_UNIX verdict framing and Protocol v2 broker client (zero `unsafe`).

use kavach_core::wire::VERDICT_WIRE_SIZE;
use kavach_core::{
    ArtifactVersion, DispatchError, MAX_NETWORK_TTL_SECONDS, NetworkQuarantineSpec, PlatformKind,
    Verdict, VerdictDispatcher, VerdictV2, VerdictV2Action, read_linux_proc_starttime,
};
use nix::sys::socket::{getsockopt, sockopt::PeerCredentials};
use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub fn default_socket_path() -> PathBuf {
    if let Some(override_path) = std::env::var_os("KAVACH_OBSERVER_SOCKET")
        && !override_path.is_empty()
    {
        return PathBuf::from(override_path);
    }
    std::env::var_os("XDG_RUNTIME_DIR")
        .map(PathBuf::from)
        .map(|dir| dir.join("kavach-observer.sock"))
        .unwrap_or_else(|| PathBuf::from("/run/kavach/observer.sock"))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerIdentity {
    pub pid: i32,
    pub uid: u32,
    pub gid: u32,
}

pub fn peer_identity(stream: &UnixStream) -> Result<PeerIdentity, DispatchError> {
    let credentials =
        getsockopt(stream, PeerCredentials).map_err(|_| DispatchError::AuthenticationFailed)?;
    Ok(PeerIdentity {
        pid: credentials.pid(),
        uid: credentials.uid(),
        gid: credentials.gid(),
    })
}

/// Default `VerdictV2` validity window used when dispatching to `kavach-broker`.
const DEFAULT_VERDICT_VALIDITY_MS: u64 = 15_000;

fn dispatch_wire_bytes(socket_path: &str, wire: &[u8]) -> Result<(), DispatchError> {
    let mut stream =
        UnixStream::connect(socket_path).map_err(|_| DispatchError::BrokerUnreachable)?;
    stream
        .set_read_timeout(Some(Duration::from_millis(2000)))
        .map_err(|_| DispatchError::BrokerUnreachable)?;
    stream
        .set_write_timeout(Some(Duration::from_millis(250)))
        .map_err(|_| DispatchError::BrokerUnreachable)?;
    stream
        .write_all(wire)
        .map_err(|_| DispatchError::BrokerUnreachable)?;
    let mut response = [0u8; 1];
    stream
        .read_exact(&mut response)
        .map_err(|_| DispatchError::BrokerUnreachable)?;
    match response[0] {
        0 => Ok(()),
        1 => Err(DispatchError::VersionMismatch),
        2 => Err(DispatchError::ReplayDetected),
        3 => Err(DispatchError::MalformedMessage),
        4 => Err(DispatchError::AuthenticationFailed),
        5 => Err(DispatchError::Expired),
        6 => Err(DispatchError::ActionDenied),
        _ => Err(DispatchError::BrokerUnreachable),
    }
}

#[derive(Debug, Clone)]
pub struct UnixVerdictDispatcher {
    socket_path: String,
}

impl UnixVerdictDispatcher {
    pub fn new(socket_path: impl Into<String>) -> Self {
        Self {
            socket_path: socket_path.into(),
        }
    }
}

impl VerdictDispatcher for UnixVerdictDispatcher {
    fn dispatch(&self, verdict: &Verdict) -> Result<(), DispatchError> {
        dispatch_wire_bytes(&self.socket_path, &verdict.to_wire())
    }
}

/// Low-privilege Protocol v2 Unix-socket dispatcher targeting `kavach-broker`.
#[derive(Debug, Clone)]
pub struct UnixBrokerV2Dispatcher {
    socket_path: String,
}

impl UnixBrokerV2Dispatcher {
    pub fn new(socket_path: impl Into<String>) -> Self {
        Self {
            socket_path: socket_path.into(),
        }
    }

    pub fn dispatch_v2(&self, verdict: &VerdictV2) -> Result<(), DispatchError> {
        dispatch_wire_bytes(&self.socket_path, &verdict.to_wire())
    }
}

/// Stateful Protocol v2 client managing monotonic `connection_seq` and unique `request_id` nonces.
#[derive(Debug, Clone)]
pub struct LinuxBrokerV2Client {
    dispatcher: UnixBrokerV2Dispatcher,
    detector_instance_id: [u8; 16],
    connection_seq: u64,
    model_bundle_sha256: [u8; 32],
    policy_generation: u64,
    quarantine_ttl_seconds: u32,
}

impl LinuxBrokerV2Client {
    /// Initializes a Protocol v2 client for a running unprivileged detector instance.
    pub fn new(
        socket_path: impl Into<String>,
        model_bundle_sha256: [u8; 32],
        policy_generation: u64,
        quarantine_ttl_seconds: u32,
    ) -> Self {
        let pid = std::process::id();
        let start_ticks = read_linux_proc_starttime(pid).unwrap_or(0);
        let now_ns = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let mut hasher = Sha256::new();
        hasher.update(pid.to_le_bytes());
        hasher.update(start_ticks.to_le_bytes());
        hasher.update(now_ns.to_le_bytes());
        let digest = hasher.finalize();
        let mut detector_instance_id = [0u8; 16];
        detector_instance_id.copy_from_slice(&digest[..16]);

        Self {
            dispatcher: UnixBrokerV2Dispatcher::new(socket_path),
            detector_instance_id,
            connection_seq: 0,
            model_bundle_sha256,
            policy_generation,
            quarantine_ttl_seconds: quarantine_ttl_seconds.clamp(1, MAX_NETWORK_TTL_SECONDS),
        }
    }

    pub fn quarantine_ttl_seconds(&self) -> u32 {
        self.quarantine_ttl_seconds
    }

    /// Computes a deterministic 32-byte evidence digest for a detector trigger.
    pub fn build_evidence_digest(tag: &str, pid: u32, detail: &str) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(tag.as_bytes());
        hasher.update(b":");
        hasher.update(pid.to_le_bytes());
        hasher.update(b":");
        hasher.update(detail.as_bytes());
        let digest = hasher.finalize();
        let mut out = [0u8; 32];
        out.copy_from_slice(&digest);
        out
    }

    fn next_verdict(
        &mut self,
        target: BrokerV2Target,
        corroborating_evidence_count: u8,
        evidence_digest: [u8; 32],
        now_unix_ms: u64,
    ) -> VerdictV2 {
        let (requested_action, target_process_id, target_start_ticks, network_target) = match target
        {
            BrokerV2Target::Process { pid, start_ticks } => {
                (VerdictV2Action::SuspendAndAlert, pid, start_ticks, None)
            }
            BrokerV2Target::Network(spec) => (VerdictV2Action::QuarantineNetwork, 0, 0, Some(spec)),
        };

        self.connection_seq = self.connection_seq.saturating_add(1).max(1);
        let mut hasher = Sha256::new();
        hasher.update(self.detector_instance_id);
        hasher.update(self.connection_seq.to_le_bytes());
        hasher.update(target_process_id.to_le_bytes());
        hasher.update(now_unix_ms.to_le_bytes());
        hasher.update(evidence_digest);
        let req_hash = hasher.finalize();
        let mut request_id = [0u8; 16];
        request_id.copy_from_slice(&req_hash[..16]);

        VerdictV2 {
            protocol_version: ArtifactVersion { major: 2, minor: 0 },
            request_id,
            issued_at_unix_ms: now_unix_ms,
            expires_at_unix_ms: now_unix_ms.saturating_add(DEFAULT_VERDICT_VALIDITY_MS),
            detector_instance_id: self.detector_instance_id,
            connection_seq: self.connection_seq,
            platform_kind: PlatformKind::LinuxProcStartTicks,
            requested_action,
            evidence_digest,
            model_bundle_sha256: self.model_bundle_sha256,
            policy_generation: self.policy_generation,
            target_process_id,
            target_start_ticks,
            corroborating_evidence_count,
            network_target,
            reserved: [0u8; 3],
        }
    }

    /// Requests reversible process suspension (`SIGSTOP` via broker `pidfd`) for verified `(pid, start_ticks)`.
    pub fn submit_process_suspend(
        &mut self,
        target_process_id: u32,
        target_start_ticks: u64,
        corroborating_evidence_count: u8,
        evidence_digest: [u8; 32],
        now_unix_ms: u64,
    ) -> Result<(), DispatchError> {
        let verdict = self.next_verdict(
            BrokerV2Target::Process {
                pid: target_process_id,
                start_ticks: target_start_ticks,
            },
            corroborating_evidence_count,
            evidence_digest,
            now_unix_ms,
        );
        self.dispatcher.dispatch_v2(&verdict)
    }

    /// Requests bounded `nftables` network quarantine for the verified remote flow target.
    pub fn submit_network_quarantine(
        &mut self,
        mut spec: NetworkQuarantineSpec,
        corroborating_evidence_count: u8,
        evidence_digest: [u8; 32],
        now_unix_ms: u64,
    ) -> Result<(), DispatchError> {
        spec.ttl_seconds = self.quarantine_ttl_seconds;
        let verdict = self.next_verdict(
            BrokerV2Target::Network(spec),
            corroborating_evidence_count,
            evidence_digest,
            now_unix_ms,
        );
        self.dispatcher.dispatch_v2(&verdict)
    }
}

enum BrokerV2Target {
    Process { pid: u32, start_ticks: u64 },
    Network(NetworkQuarantineSpec),
}

pub struct UnixVerdictServer {
    listener: UnixListener,
    socket_path: PathBuf,
}

impl UnixVerdictServer {
    /// Binds the `AF_UNIX` observer socket with `0600` permissions.
    /// Note: `/run/kavach` must be pre-created by `systemd` (`RuntimeDirectory=kavach`).
    pub fn bind(path: &Path) -> std::io::Result<Self> {
        let _ = std::fs::remove_file(path);
        let listener = UnixListener::bind(path)?;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
        Ok(Self {
            listener,
            socket_path: path.to_path_buf(),
        })
    }
    pub fn accept_once(&self) -> Result<PeerIdentity, DispatchError> {
        let (mut stream, _) = self
            .listener
            .accept()
            .map_err(|_| DispatchError::BrokerUnreachable)?;
        stream
            .set_read_timeout(Some(Duration::from_millis(50)))
            .map_err(|_| DispatchError::BrokerUnreachable)?;
        stream
            .set_write_timeout(Some(Duration::from_millis(50)))
            .map_err(|_| DispatchError::BrokerUnreachable)?;
        let peer = peer_identity(&stream)?;
        let mut frame = [0u8; VERDICT_WIRE_SIZE];
        let result = stream
            .read_exact(&mut frame)
            .map_err(|_| DispatchError::MalformedMessage)
            .and_then(|_| Verdict::from_slice(&frame).map_err(DispatchError::from));
        let code = match &result {
            Ok(_) => 6,
            Err(DispatchError::VersionMismatch) => 1,
            Err(DispatchError::MalformedMessage) => 3,
            Err(DispatchError::AuthenticationFailed) => 4,
            _ => 3,
        };
        stream
            .write_all(&[code])
            .map_err(|_| DispatchError::BrokerUnreachable)?;
        match result {
            Ok(_) => Ok(peer),
            Err(error) => Err(error),
        }
    }
    pub fn set_nonblocking(&self, value: bool) -> std::io::Result<()> {
        self.listener.set_nonblocking(value)
    }
}

impl Drop for UnixVerdictServer {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.socket_path);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_path(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!("kavach-{name}-{}", std::process::id()))
    }

    fn valid_frame() -> [u8; VERDICT_WIRE_SIZE] {
        Verdict {
            protocol_version: kavach_core::ArtifactVersion { major: 1, minor: 0 },
            request_id: [1; 16],
            issued_at_unix_ms: 1,
            expires_at_unix_ms: 2,
            detector_instance_id: [2; 16],
            requested_action: kavach_core::EnforcementAction::Alert,
            evidence_digest: [3; 32],
            model_bundle_sha256: [4; 32],
            policy_generation: 1,
            target_process_id: 0,
            target_process_start_filetime: 0,
            corroborating_evidence_count: 1,
            flags: 0,
        }
        .to_wire()
    }

    #[test]
    fn malformed_frame_is_rejected() {
        let path = test_path("malformed");
        let server = UnixVerdictServer::bind(&path).expect("bind test socket");
        let client_path = path.clone();
        let handle = std::thread::spawn(move || {
            let mut stream = UnixStream::connect(client_path).expect("connect");
            let mut frame = valid_frame();
            frame[138] = 1;
            stream.write_all(&frame).expect("write");
            let mut response = [0u8; 1];
            stream.read_exact(&mut response).expect("response");
            response[0]
        });
        assert_eq!(server.accept_once(), Err(DispatchError::MalformedMessage));
        assert_eq!(handle.join().expect("join"), 3);
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn version_mismatch_is_reported() {
        let path = test_path("version");
        let server = UnixVerdictServer::bind(&path).expect("bind");
        let client_path = path.clone();
        let handle = std::thread::spawn(move || {
            let mut frame = valid_frame();
            frame[0..2].copy_from_slice(&2u16.to_be_bytes());
            let mut stream = UnixStream::connect(client_path).expect("connect");
            stream.write_all(&frame).expect("write");
            let mut response = [0; 1];
            stream.read_exact(&mut response).expect("response");
            response[0]
        });
        assert_eq!(server.accept_once(), Err(DispatchError::VersionMismatch));
        assert_eq!(handle.join().expect("join"), 1);
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn valid_frame_is_denied_in_observer_mode() {
        let path = test_path("valid");
        let server = UnixVerdictServer::bind(&path).expect("bind");
        let client_path = path.clone();
        let handle = std::thread::spawn(move || {
            let mut stream = UnixStream::connect(client_path).expect("connect");
            stream.write_all(&valid_frame()).expect("write");
            let mut response = [0; 1];
            stream.read_exact(&mut response).expect("response");
            response[0]
        });
        assert!(server.accept_once().is_ok());
        assert_eq!(handle.join().expect("join"), 6);
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn broker_v2_client_roundtrip_and_code_mapping() {
        let path = test_path("v2-client");
        let _ = std::fs::remove_file(&path);
        let listener = UnixListener::bind(&path).expect("bind mock broker");
        let path_str = path.to_string_lossy().into_owned();

        let server_thread = std::thread::spawn(move || {
            let mut frames = Vec::new();
            for reply_code in [0u8, 6u8] {
                let (mut stream, _) = listener.accept().expect("accept v2");
                let mut buf = [0u8; kavach_core::VERDICT_V2_WIRE_SIZE];
                stream.read_exact(&mut buf).expect("read v2 frame");
                let parsed = VerdictV2::from_wire(&buf).expect("valid v2 wire");
                frames.push(parsed);
                stream.write_all(&[reply_code]).expect("write ack");
            }
            frames
        });

        let mut client = LinuxBrokerV2Client::new(&path_str, [0x11; 32], 2, 25);
        assert_eq!(
            client.submit_process_suspend(4321, 98765, 2, [0xaa; 32], 1_700_000_000_000),
            Ok(())
        );
        let net = NetworkQuarantineSpec {
            addr: std::net::IpAddr::V4(std::net::Ipv4Addr::new(172, 31, 0, 20)),
            port: 4444,
            protocol: 6,
            ttl_seconds: 999,
        };
        assert_eq!(
            client.submit_network_quarantine(net, 1, [0xbb; 32], 1_700_000_000_100),
            Err(DispatchError::ActionDenied)
        );

        let frames = server_thread.join().expect("join");
        assert_eq!(frames.len(), 2);
        assert_eq!(frames[0].connection_seq, 1);
        assert_eq!(frames[0].requested_action, VerdictV2Action::SuspendAndAlert);
        assert_eq!(frames[0].target_process_id, 4321);
        assert_eq!(frames[0].target_start_ticks, 98765);
        assert_eq!(frames[1].connection_seq, 2);
        assert_eq!(
            frames[1].requested_action,
            VerdictV2Action::QuarantineNetwork
        );
        assert_eq!(frames[1].network_target.expect("net").ttl_seconds, 25);
        assert_ne!(frames[0].request_id, frames[1].request_id);
        let _ = std::fs::remove_file(path);
    }
}
