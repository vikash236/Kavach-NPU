//! Contracts shared by the unprivileged detector and enforcement broker.

use serde::{Deserialize, Serialize};

/// Version identifier shared by versioned Kavach artifacts under ADR 003 and ADR 006.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactVersion {
    /// Breaking compatibility generation.
    pub major: u16,
    /// Backward-compatible addition generation within `major`.
    pub minor: u16,
}

pub mod allowlist;
pub mod config;
pub mod keys;
pub mod manifest;
pub mod npu;
pub mod npu_backend;
pub mod stage2;
pub mod tensor;
pub mod wire;
pub mod wire_v2;
pub use allowlist::{
    AllowlistEntry, AllowlistError, AllowlistManifest, AuthenticodeIdentity, ElfIdentity,
    LINUX_WATCH_ROOTS, current_utc_rfc3339, is_linux_watch_excluded, is_linux_watch_path,
    utc_rfc3339_after_days,
};
pub use config::{
    AllowlistConfig, ConfigError, ContainmentConfig, KavachConfig, ModelConfig, WslConfig,
};
pub use keys::{
    PINNED_REFERENCE_KEY_ID, PINNED_REFERENCE_PUBLIC_KEY, pinned_reference_verifying_key,
};
pub use manifest::{
    DegradedReason, ModelManifest, OnnxMetadata, Stage2WeightsRef, TensorContract, decode_base64,
    encode_base64,
};
pub use npu::{NpuError, NpuSession, NpuState};
pub use npu_backend::{ExecutionProviderBackend, NpuEngine, NpuHardwareInfo, resolve_npu_paths};
pub use stage2::{
    CalibratedStage2Head, HEAD2A_FEATURE_DIM, HEAD2B_FEATURE_DIM, HEAD2B_SEQ_STEPS,
    HEAD2B_STEP_FEATURES, QuantizedLinear, QuantizedMlp, STAGE2_WEIGHTS_SCHEMA_V1,
    Stage2FileEvaluation, Stage2FlowEvaluation, Stage2RuntimeVerifier, Stage2WeightsBundleV1,
};
pub use tensor::{
    AuditInputTensor, IoInputTensor, NetInputTensor, QuantizationParams, dequantize_i8_to_f32,
    quantize_f32_to_i8,
};
pub use wire::{MAX_EXPIRY_WINDOW_MS, SUPPORTED_PROTOCOL_MAJOR, VERDICT_WIRE_SIZE, WireError};
#[cfg(target_os = "linux")]
pub use wire_v2::read_linux_proc_starttime;
pub use wire_v2::{
    MAX_NETWORK_TTL_SECONDS, NetworkQuarantineSpec, PlatformKind, SUPPORTED_PROTOCOL_V2_MAJOR,
    VERDICT_V2_WIRE_SIZE, VerdictV2, VerdictV2Action, WireV2Error, decode_sha256_hex,
    is_protected_quarantine_ip, parse_linux_proc_starttime,
};

/// A requested response, evaluated by the privileged broker under ADR 002 and ADR 003.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnforcementAction {
    /// Record an alert without changing host state.
    Alert = 0,
    /// Request a reversible process suspension.
    SuspendAndAlert = 1,
    /// Request an opt-in, high-confidence irreversible termination.
    HardKill = 2,
}

/// Fixed-size verdict contract submitted to the broker under ADR 003 and ADR 006.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verdict {
    /// Protocol version negotiated for this message.
    pub protocol_version: ArtifactVersion,
    /// Random 128-bit request identifier used for replay detection.
    pub request_id: [u8; 16],
    /// Detector wall-clock issuance time in Unix milliseconds.
    pub issued_at_unix_ms: u64,
    /// Exclusive Unix-millisecond deadline after which the broker rejects this verdict.
    pub expires_at_unix_ms: u64,
    /// Stable 128-bit ID of the detector service instance.
    pub detector_instance_id: [u8; 16],
    /// The action requested by the detector; the broker independently authorizes it.
    pub requested_action: EnforcementAction,
    /// Digest identifying the immutable evidence captured for the verdict.
    pub evidence_digest: [u8; 32],
    /// Digest of the verified model bundle that produced this verdict.
    pub model_bundle_sha256: [u8; 32],
    /// Monotonic administrator policy generation observed by the detector.
    pub policy_generation: u64,
    /// Target Windows process identifier; zero is invalid for process actions.
    pub target_process_id: u32,
    /// Target process creation time in 100-nanosecond Windows FILETIME units.
    pub target_process_start_filetime: u64,
    /// Number of independent evidence items contributing to this verdict.
    pub corroborating_evidence_count: u8,
    /// Reserved feature bits; all bits must be zero in protocol version 1.0.
    pub flags: u8,
}

/// Narrow dispatch interface between low-privilege detection and high-privilege enforcement per ADR 003.
pub trait VerdictDispatcher {
    /// Submit a verdict for broker-side validation and policy evaluation.
    fn dispatch(&self, verdict: &Verdict) -> Result<(), DispatchError>;
}

/// Explicit dispatcher outcomes whose safe states are defined in ADR 003.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DispatchError {
    /// No authenticated broker connection could be established before the deadline.
    BrokerUnreachable,
    /// The detector and broker do not share a compatible major protocol version.
    VersionMismatch,
    /// The broker has already accepted or rejected this request identifier.
    ReplayDetected,
    /// The message failed framing, size, field, or reserved-bit validation.
    MalformedMessage,
    /// The local pipe peer failed service-SID or token validation.
    AuthenticationFailed,
    /// The broker received the verdict after its explicit expiry timestamp.
    Expired,
    /// Broker policy or verified-model state disallowed the requested action.
    ActionDenied,
}
