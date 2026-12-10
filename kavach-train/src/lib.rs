//! Pure-Rust Stage-2 training, static INT8 quantization, and ADR-001/ADR-013 evaluation pipeline.

pub mod capture;
pub mod dataset;
pub mod eval;
pub mod features;
pub mod model;
pub mod phase3_lab;
pub mod trainer;

/// Identifies a versioned dataset manifest accepted by the future training pipeline under ADR 001.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DatasetManifestReference {
    /// Stable dataset identifier assigned by the data steward.
    pub dataset_id: String,
    /// SHA-256 digest of the canonical dataset manifest bytes.
    pub manifest_sha256: [u8; 32],
}
