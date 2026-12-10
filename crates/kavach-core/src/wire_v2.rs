//! Binary wire codec for the 174-byte Verdict Protocol v2 contract per ADR 012 and verdict-v2.md.

use crate::ArtifactVersion;
use crate::wire::MAX_EXPIRY_WINDOW_MS;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Exact byte length of a Protocol v2 Verdict wire payload.
pub const VERDICT_V2_WIRE_SIZE: usize = 174;

/// Supported Protocol v2 major version.
pub const SUPPORTED_PROTOCOL_V2_MAJOR: u16 = 2;

/// Maximum network quarantine TTL in seconds (1 hour).
pub const MAX_NETWORK_TTL_SECONDS: u32 = 3600;

/// Platform start-time clock semantics declared explicitly in Protocol v2.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum PlatformKind {
    WindowsFiletime = 1,
    LinuxProcStartTicks = 2,
}

impl PlatformKind {
    fn from_u8(val: u8) -> Result<Self, WireV2Error> {
        match val {
            1 => Ok(Self::WindowsFiletime),
            2 => Ok(Self::LinuxProcStartTicks),
            other => Err(WireV2Error::InvalidPlatformKind(other)),
        }
    }
}

/// Protocol v2 containment action types.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum VerdictV2Action {
    Alert = 0,
    SuspendAndAlert = 1,
    HardKill = 2,
    QuarantineNetwork = 3,
    SuspendAndQuarantine = 4,
}

impl VerdictV2Action {
    fn from_u8(val: u8) -> Result<Self, WireV2Error> {
        match val {
            0 => Ok(Self::Alert),
            1 => Ok(Self::SuspendAndAlert),
            2 => Ok(Self::HardKill),
            3 => Ok(Self::QuarantineNetwork),
            4 => Ok(Self::SuspendAndQuarantine),
            other => Err(WireV2Error::InvalidAction(other)),
        }
    }

    pub fn requires_process(self) -> bool {
        matches!(
            self,
            Self::SuspendAndAlert | Self::HardKill | Self::SuspendAndQuarantine
        )
    }

    pub fn requires_network(self) -> bool {
        matches!(self, Self::QuarantineNetwork | Self::SuspendAndQuarantine)
    }
}

/// Explicit bounded network quarantine target in Protocol v2.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NetworkQuarantineSpec {
    pub addr: IpAddr,
    pub port: u16,
    pub protocol: u8,
    pub ttl_seconds: u32,
}

/// Protocol v2 Verdict contract separating Windows FILETIME from Linux `/proc/<pid>/stat` ticks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerdictV2 {
    pub protocol_version: ArtifactVersion,
    pub request_id: [u8; 16],
    pub issued_at_unix_ms: u64,
    pub expires_at_unix_ms: u64,
    pub detector_instance_id: [u8; 16],
    pub connection_seq: u64,
    pub platform_kind: PlatformKind,
    pub requested_action: VerdictV2Action,
    pub evidence_digest: [u8; 32],
    pub model_bundle_sha256: [u8; 32],
    pub policy_generation: u64,
    pub target_process_id: u32,
    pub target_start_ticks: u64,
    pub corroborating_evidence_count: u8,
    pub network_target: Option<NetworkQuarantineSpec>,
    pub reserved: [u8; 3],
}

/// Validation and decoding errors for Protocol v2 frames.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WireV2Error {
    InvalidLength { expected: usize, actual: usize },
    UnsupportedMajorVersion(u16),
    InvalidPlatformKind(u8),
    InvalidAction(u8),
    ZeroConnectionSeq,
    TimestampOrderViolation { issued_at: u64, expires_at: u64 },
    ExcessiveExpiryWindow { delta_ms: u64 },
    ZeroTargetProcessId { action: VerdictV2Action },
    ZeroTargetStartTicks { action: VerdictV2Action },
    MissingNetworkTarget { action: VerdictV2Action },
    InvalidNetworkAddressFamily(u8),
    InvalidNetworkProtocol(u8),
    InvalidNetworkTtl(u32),
    NonzeroReservedBytes([u8; 3]),
}

impl std::fmt::Display for WireV2Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for WireV2Error {}

fn read_u32_be(buf: &[u8], offset: usize) -> u32 {
    u32::from_be_bytes([
        buf[offset],
        buf[offset + 1],
        buf[offset + 2],
        buf[offset + 3],
    ])
}

fn read_u64_be(buf: &[u8], offset: usize) -> u64 {
    u64::from_be_bytes([
        buf[offset],
        buf[offset + 1],
        buf[offset + 2],
        buf[offset + 3],
        buf[offset + 4],
        buf[offset + 5],
        buf[offset + 6],
        buf[offset + 7],
    ])
}

impl VerdictV2 {
    /// Serializes into a big-endian 174-byte wire buffer.
    pub fn to_wire(&self) -> [u8; VERDICT_V2_WIRE_SIZE] {
        let mut buf = [0u8; VERDICT_V2_WIRE_SIZE];
        buf[0..2].copy_from_slice(&self.protocol_version.major.to_be_bytes());
        buf[2..4].copy_from_slice(&self.protocol_version.minor.to_be_bytes());
        buf[4..20].copy_from_slice(&self.request_id);
        buf[20..28].copy_from_slice(&self.issued_at_unix_ms.to_be_bytes());
        buf[28..36].copy_from_slice(&self.expires_at_unix_ms.to_be_bytes());
        buf[36..52].copy_from_slice(&self.detector_instance_id);
        buf[52..60].copy_from_slice(&self.connection_seq.to_be_bytes());
        buf[60] = self.platform_kind as u8;
        buf[61] = self.requested_action as u8;
        buf[62..94].copy_from_slice(&self.evidence_digest);
        buf[94..126].copy_from_slice(&self.model_bundle_sha256);
        buf[126..134].copy_from_slice(&self.policy_generation.to_be_bytes());
        buf[134..138].copy_from_slice(&self.target_process_id.to_be_bytes());
        buf[138..146].copy_from_slice(&self.target_start_ticks.to_be_bytes());
        buf[146] = self.corroborating_evidence_count;

        if let Some(net) = self.network_target {
            match net.addr {
                IpAddr::V4(v4) => {
                    buf[147] = 4;
                    buf[148..152].copy_from_slice(&v4.octets());
                }
                IpAddr::V6(v6) => {
                    buf[147] = 6;
                    buf[148..164].copy_from_slice(&v6.octets());
                }
            }
            buf[164..166].copy_from_slice(&net.port.to_be_bytes());
            buf[166] = net.protocol;
            buf[167..171].copy_from_slice(&net.ttl_seconds.to_be_bytes());
        }

        buf[171..174].copy_from_slice(&self.reserved);
        buf
    }

    /// Strictly deserializes and validates a 174-byte Protocol v2 payload.
    pub fn from_wire(buf: &[u8; VERDICT_V2_WIRE_SIZE]) -> Result<Self, WireV2Error> {
        let major = u16::from_be_bytes([buf[0], buf[1]]);
        if major != SUPPORTED_PROTOCOL_V2_MAJOR {
            return Err(WireV2Error::UnsupportedMajorVersion(major));
        }
        let minor = u16::from_be_bytes([buf[2], buf[3]]);

        let mut request_id = [0u8; 16];
        request_id.copy_from_slice(&buf[4..20]);

        let issued_at_unix_ms = read_u64_be(buf, 20);
        let expires_at_unix_ms = read_u64_be(buf, 28);
        if issued_at_unix_ms > expires_at_unix_ms {
            return Err(WireV2Error::TimestampOrderViolation {
                issued_at: issued_at_unix_ms,
                expires_at: expires_at_unix_ms,
            });
        }
        let delta = expires_at_unix_ms - issued_at_unix_ms;
        if delta > MAX_EXPIRY_WINDOW_MS {
            return Err(WireV2Error::ExcessiveExpiryWindow { delta_ms: delta });
        }

        let mut detector_instance_id = [0u8; 16];
        detector_instance_id.copy_from_slice(&buf[36..52]);

        let connection_seq = read_u64_be(buf, 52);
        if connection_seq == 0 {
            return Err(WireV2Error::ZeroConnectionSeq);
        }

        let platform_kind = PlatformKind::from_u8(buf[60])?;
        let requested_action = VerdictV2Action::from_u8(buf[61])?;

        let mut evidence_digest = [0u8; 32];
        evidence_digest.copy_from_slice(&buf[62..94]);
        let mut model_bundle_sha256 = [0u8; 32];
        model_bundle_sha256.copy_from_slice(&buf[94..126]);

        let policy_generation = read_u64_be(buf, 126);
        let target_process_id = read_u32_be(buf, 134);
        let target_start_ticks = read_u64_be(buf, 138);

        if requested_action.requires_process() {
            if target_process_id == 0 {
                return Err(WireV2Error::ZeroTargetProcessId {
                    action: requested_action,
                });
            }
            if target_start_ticks == 0 {
                return Err(WireV2Error::ZeroTargetStartTicks {
                    action: requested_action,
                });
            }
        }

        let corroborating_evidence_count = buf[146];
        let net_af = buf[147];
        let port = u16::from_be_bytes([buf[164], buf[165]]);
        let protocol = buf[166];
        let ttl_seconds = read_u32_be(buf, 167);

        let network_target = match net_af {
            0 => None,
            4 => {
                if !matches!(protocol, 0 | 6 | 17) {
                    return Err(WireV2Error::InvalidNetworkProtocol(protocol));
                }
                if ttl_seconds == 0 || ttl_seconds > MAX_NETWORK_TTL_SECONDS {
                    return Err(WireV2Error::InvalidNetworkTtl(ttl_seconds));
                }
                let addr = IpAddr::V4(Ipv4Addr::new(buf[148], buf[149], buf[150], buf[151]));
                Some(NetworkQuarantineSpec {
                    addr,
                    port,
                    protocol,
                    ttl_seconds,
                })
            }
            6 => {
                if !matches!(protocol, 0 | 6 | 17) {
                    return Err(WireV2Error::InvalidNetworkProtocol(protocol));
                }
                if ttl_seconds == 0 || ttl_seconds > MAX_NETWORK_TTL_SECONDS {
                    return Err(WireV2Error::InvalidNetworkTtl(ttl_seconds));
                }
                let mut octets = [0u8; 16];
                octets.copy_from_slice(&buf[148..164]);
                Some(NetworkQuarantineSpec {
                    addr: IpAddr::V6(Ipv6Addr::from(octets)),
                    port,
                    protocol,
                    ttl_seconds,
                })
            }
            other => return Err(WireV2Error::InvalidNetworkAddressFamily(other)),
        };

        if requested_action.requires_network() && network_target.is_none() {
            return Err(WireV2Error::MissingNetworkTarget {
                action: requested_action,
            });
        }

        let reserved = [buf[171], buf[172], buf[173]];
        if reserved != [0, 0, 0] {
            return Err(WireV2Error::NonzeroReservedBytes(reserved));
        }

        Ok(Self {
            protocol_version: ArtifactVersion { major, minor },
            request_id,
            issued_at_unix_ms,
            expires_at_unix_ms,
            detector_instance_id,
            connection_seq,
            platform_kind,
            requested_action,
            evidence_digest,
            model_bundle_sha256,
            policy_generation,
            target_process_id,
            target_start_ticks,
            corroborating_evidence_count,
            network_target,
            reserved,
        })
    }

    pub fn from_slice(slice: &[u8]) -> Result<Self, WireV2Error> {
        if slice.len() != VERDICT_V2_WIRE_SIZE {
            return Err(WireV2Error::InvalidLength {
                expected: VERDICT_V2_WIRE_SIZE,
                actual: slice.len(),
            });
        }
        let mut buf = [0u8; VERDICT_V2_WIRE_SIZE];
        buf.copy_from_slice(slice);
        Self::from_wire(&buf)
    }
}

/// Parses field 22 (`starttime` ticks) from `/proc/<pid>/stat`, safely handling `comm` parens.
pub fn parse_linux_proc_starttime(raw: &str) -> Option<u64> {
    let rparen = raw.rfind(')')?;
    let after_comm = raw.get(rparen + 1..)?.trim_start();
    // After ') ', fields start at field 3 (state); field 22 is index 19 (0-based).
    after_comm
        .split_whitespace()
        .nth(19)
        .and_then(|tok| tok.parse::<u64>().ok())
}

/// Reads live `starttime` ticks for `pid` from `/proc/<pid>/stat`.
#[cfg(target_os = "linux")]
pub fn read_linux_proc_starttime(pid: u32) -> Result<u64, String> {
    let raw = std::fs::read_to_string(format!("/proc/{pid}/stat"))
        .map_err(|e| format!("failed reading /proc/{pid}/stat: {e}"))?;
    parse_linux_proc_starttime(&raw)
        .ok_or_else(|| format!("malformed /proc/{pid}/stat starttime field"))
}

/// Decodes a 64-character SHA-256 hex digest into a 32-byte array.
pub fn decode_sha256_hex(hex_str: &str) -> Result<[u8; 32], String> {
    let bytes = hex::decode(hex_str).map_err(|e| format!("invalid sha256 hex: {e}"))?;
    <[u8; 32]>::try_from(bytes.as_slice())
        .map_err(|_| format!("invalid sha256 byte length: {}", bytes.len()))
}

/// Returns true for addresses protected from network quarantine (loopback, unspecified, link-local).
pub fn is_protected_quarantine_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback() || v4.is_unspecified() || v4.is_link_local(),
        IpAddr::V6(v6) => {
            if v6.is_loopback() || v6.is_unspecified() || (v6.segments()[0] & 0xffc0) == 0xfe80 {
                return true;
            }
            v6.to_ipv4_mapped()
                .is_some_and(|v4| v4.is_loopback() || v4.is_unspecified() || v4.is_link_local())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_v2(action: VerdictV2Action) -> VerdictV2 {
        VerdictV2 {
            protocol_version: ArtifactVersion { major: 2, minor: 0 },
            request_id: [0x11; 16],
            issued_at_unix_ms: 1_700_000_000_000,
            expires_at_unix_ms: 1_700_000_010_000,
            detector_instance_id: [0x22; 16],
            connection_seq: 1,
            platform_kind: PlatformKind::LinuxProcStartTicks,
            requested_action: action,
            evidence_digest: [0x33; 32],
            model_bundle_sha256: [0x44; 32],
            policy_generation: 1,
            target_process_id: 4242,
            target_start_ticks: 987_654,
            corroborating_evidence_count: 3,
            network_target: Some(NetworkQuarantineSpec {
                addr: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7)),
                port: 443,
                protocol: 6,
                ttl_seconds: 300,
            }),
            reserved: [0, 0, 0],
        }
    }

    #[test]
    fn test_verdict_v2_roundtrip() {
        let v = sample_v2(VerdictV2Action::SuspendAndQuarantine);
        let wire = v.to_wire();
        assert_eq!(wire.len(), VERDICT_V2_WIRE_SIZE);
        assert_eq!(VerdictV2::from_slice(&wire), Ok(v));
    }

    #[test]
    fn test_verdict_v2_rejects_malformed_and_invalid_constraints() {
        assert!(matches!(
            VerdictV2::from_slice(&[0u8; 10]),
            Err(WireV2Error::InvalidLength { .. })
        ));

        let mut v = sample_v2(VerdictV2Action::SuspendAndAlert);
        v.connection_seq = 0;
        assert_eq!(
            VerdictV2::from_slice(&v.to_wire()),
            Err(WireV2Error::ZeroConnectionSeq)
        );

        let mut v = sample_v2(VerdictV2Action::SuspendAndAlert);
        v.target_start_ticks = 0;
        assert_eq!(
            VerdictV2::from_slice(&v.to_wire()),
            Err(WireV2Error::ZeroTargetStartTicks {
                action: VerdictV2Action::SuspendAndAlert
            })
        );

        let mut v = sample_v2(VerdictV2Action::QuarantineNetwork);
        v.network_target = None;
        assert_eq!(
            VerdictV2::from_slice(&v.to_wire()),
            Err(WireV2Error::MissingNetworkTarget {
                action: VerdictV2Action::QuarantineNetwork
            })
        );

        let mut v = sample_v2(VerdictV2Action::QuarantineNetwork);
        v.network_target = Some(NetworkQuarantineSpec {
            addr: IpAddr::V6(Ipv6Addr::LOCALHOST),
            port: 8443,
            protocol: 6,
            ttl_seconds: 9999,
        });
        assert_eq!(
            VerdictV2::from_slice(&v.to_wire()),
            Err(WireV2Error::InvalidNetworkTtl(9999))
        );

        let mut wire = sample_v2(VerdictV2Action::Alert).to_wire();
        wire[171] = 1;
        assert_eq!(
            VerdictV2::from_slice(&wire),
            Err(WireV2Error::NonzeroReservedBytes([1, 0, 0]))
        );
    }
}
