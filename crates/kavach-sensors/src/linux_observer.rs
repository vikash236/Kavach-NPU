//! Linux observer-only AF_UNIX verdict framing. This module never mutates host state.

use kavach_core::wire::VERDICT_WIRE_SIZE;
use kavach_core::{DispatchError, Verdict, VerdictDispatcher};
use nix::sys::socket::{getsockopt, sockopt::PeerCredentials};
use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::time::Duration;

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
        let mut stream =
            UnixStream::connect(&self.socket_path).map_err(|_| DispatchError::BrokerUnreachable)?;
        stream
            .set_read_timeout(Some(Duration::from_millis(50)))
            .map_err(|_| DispatchError::BrokerUnreachable)?;
        stream
            .set_write_timeout(Some(Duration::from_millis(50)))
            .map_err(|_| DispatchError::BrokerUnreachable)?;
        stream
            .write_all(&verdict.to_wire())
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
}
