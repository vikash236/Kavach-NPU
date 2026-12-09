//! Model bundle manifest verification and degraded observer handling per ADR 004, ADR 006, and model-manifest-v1.md.

use crate::ArtifactVersion;
use crate::stage2::Stage2WeightsBundleV1;
use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::Path;

/// Degraded observer reasons when model verification fails (ADR 004).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DegradedReason {
    /// Bundle directory or expected files could not be found.
    BundleMissing(String),
    /// Schema validation failed on manifest.json.
    ManifestSchemaInvalid(String),
    /// Detached signature verification failed against the pinned key.
    ManifestSignatureInvalid(String),
    /// SHA-256 of the ONNX model did not match the manifest digest.
    OnnxHashMismatch { expected: String, actual: String },
    /// Runtime or detector version is incompatible with the bundle.
    RuntimeIncompatible(String),
    /// Rollback generation is lower than the active policy minimum.
    RollbackRejected { minimum: u64, actual: u64 },
    /// Signing key has been marked revoked in the active keyring.
    KeyRevoked(String),
    /// SHA-256 of the Stage-2 INT8 weight artifact did not match the signed manifest digest.
    Stage2WeightsHashMismatch { expected: String, actual: String },
    /// Stage-2 INT8 weight artifact failed schema, shape, threshold, or path checks.
    Stage2WeightsInvalid(String),
}

impl std::fmt::Display for DegradedReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::BundleMissing(msg) => write!(f, "bundle_missing: {msg}"),
            Self::ManifestSchemaInvalid(msg) => write!(f, "manifest_schema_invalid: {msg}"),
            Self::ManifestSignatureInvalid(msg) => write!(f, "manifest_signature_invalid: {msg}"),
            Self::OnnxHashMismatch { expected, actual } => {
                write!(
                    f,
                    "onnx_hash_mismatch: expected {expected}, actual {actual}"
                )
            }
            Self::RuntimeIncompatible(msg) => write!(f, "runtime_incompatible: {msg}"),
            Self::RollbackRejected { minimum, actual } => {
                write!(
                    f,
                    "rollback_rejected: bundle generation {actual} < minimum {minimum}"
                )
            }
            Self::KeyRevoked(key_id) => write!(f, "key_revoked: {key_id}"),
            Self::Stage2WeightsHashMismatch { expected, actual } => write!(
                f,
                "stage2_weights_hash_mismatch: expected {expected}, actual {actual}"
            ),
            Self::Stage2WeightsInvalid(msg) => write!(f, "stage2_weights_invalid: {msg}"),
        }
    }
}

impl std::error::Error for DegradedReason {}

/// Metadata for optional Pure-Rust Stage-2 INT8 weight bundle verified under ADR 014.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Stage2WeightsRef {
    pub file: String,
    pub sha256: String,
    pub schema_version: String,
}

/// Model bundle manifest conforming to `model-manifest-v1.md`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelManifest {
    pub artifact_version: ArtifactVersion,
    pub bundle_version: String,
    pub rollback_generation: u64,
    pub created_at: String,
    pub key_id: String,
    pub onnx: OnnxMetadata,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stage2_weights: Option<Stage2WeightsRef>,
    pub tensors: Vec<TensorContract>,
    pub compatibility: CompatibilityMatrix,
    pub evaluation_report_sha256: String,
    pub sbom_sha256: String,
}

/// Metadata for the packed ONNX model file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OnnxMetadata {
    pub file: String,
    pub sha256: String,
    pub opset: u32,
    pub quantization: String,
}

/// Input or output tensor contract.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TensorContract {
    pub name: String,
    pub direction: String, // "input" or "output"
    pub dtype: String,
    pub shape: Vec<u64>,
}

/// Version compatibility requirements.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompatibilityMatrix {
    pub detector: SemverRange,
    pub onnx_runtime: SemverRange,
}

/// Inclusive-min / exclusive-max version range.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SemverRange {
    pub min_inclusive: String,
    pub max_exclusive: String,
}

/// Decodes standard or URL-safe base64 strings without padding.
pub fn decode_base64(input: &str) -> Result<Vec<u8>, String> {
    let clean = input.trim().replace('=', "");
    let mut bits = 0u32;
    let mut bit_count = 0;
    let mut out = Vec::with_capacity(clean.len() * 3 / 4);

    for c in clean.chars() {
        let val = match c {
            'A'..='Z' => c as u32 - 'A' as u32,
            'a'..='z' => c as u32 - 'a' as u32 + 26,
            '0'..='9' => c as u32 - '0' as u32 + 52,
            '+' | '-' => 62,
            '/' | '_' => 63,
            '\r' | '\n' | ' ' => continue,
            other => return Err(format!("invalid base64 character '{other}'")),
        };
        bits = (bits << 6) | val;
        bit_count += 6;
        if bit_count >= 8 {
            bit_count -= 8;
            out.push(((bits >> bit_count) & 0xff) as u8);
        }
    }

    Ok(out)
}

/// Encodes bytes to standard base64 string.
pub fn encode_base64(bytes: &[u8]) -> String {
    const B64: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut s = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0] as usize;
        let b1 = if chunk.len() > 1 {
            chunk[1] as usize
        } else {
            0
        };
        let b2 = if chunk.len() > 2 {
            chunk[2] as usize
        } else {
            0
        };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        s.push(B64[(triple >> 18) & 0x3f] as char);
        s.push(B64[(triple >> 12) & 0x3f] as char);
        if chunk.len() > 1 {
            s.push(B64[(triple >> 6) & 0x3f] as char);
        } else {
            s.push('=');
        }
        if chunk.len() > 2 {
            s.push(B64[triple & 0x3f] as char);
        } else {
            s.push('=');
        }
    }
    s
}

/// Verifies manifest schema, Ed25519 signature over manifest SHA-256, ONNX file hash, and rollback generation.
pub fn verify_manifest_and_onnx(
    manifest_json_bytes: &[u8],
    sig_str: &str,
    onnx_bytes: &[u8],
    verifying_key: &VerifyingKey,
    min_rollback_generation: u64,
) -> Result<ModelManifest, DegradedReason> {
    // 1. Parse manifest JSON
    let manifest: ModelManifest = serde_json::from_slice(manifest_json_bytes)
        .map_err(|e| DegradedReason::ManifestSchemaInvalid(e.to_string()))?;

    // 2. Artifact version check
    if manifest.artifact_version.major != 1 {
        return Err(DegradedReason::ManifestSchemaInvalid(format!(
            "unsupported major version {}",
            manifest.artifact_version.major
        )));
    }

    // 3. Rollback generation check
    if manifest.rollback_generation < min_rollback_generation {
        return Err(DegradedReason::RollbackRejected {
            minimum: min_rollback_generation,
            actual: manifest.rollback_generation,
        });
    }

    // 4. Verify signature over SHA-256 digest of canonical manifest bytes
    let manifest_digest = Sha256::digest(manifest_json_bytes);
    let sig_bytes = decode_base64(sig_str)
        .map_err(|e| DegradedReason::ManifestSignatureInvalid(format!("base64 decode: {e}")))?;

    if sig_bytes.len() != 64 {
        return Err(DegradedReason::ManifestSignatureInvalid(format!(
            "expected 64 signature bytes, got {}",
            sig_bytes.len()
        )));
    }

    let mut sig_arr = [0u8; 64];
    sig_arr.copy_from_slice(&sig_bytes);
    let signature = Signature::from_bytes(&sig_arr);

    verifying_key
        .verify_strict(&manifest_digest, &signature)
        .map_err(|e| DegradedReason::ManifestSignatureInvalid(e.to_string()))?;

    // 5. Verify ONNX file hash
    let onnx_digest = Sha256::digest(onnx_bytes);
    let onnx_actual_hex = hex::encode(onnx_digest);
    let expected_hex = manifest.onnx.sha256.to_ascii_lowercase();

    if onnx_actual_hex != expected_hex {
        return Err(DegradedReason::OnnxHashMismatch {
            expected: expected_hex,
            actual: onnx_actual_hex,
        });
    }

    Ok(manifest)
}

fn validate_safe_relative_filename(name: &str) -> Result<(), DegradedReason> {
    if name.is_empty()
        || name.contains('/')
        || name.contains('\\')
        || name.contains("..")
        || name.contains('\0')
    {
        return Err(DegradedReason::ManifestSchemaInvalid(format!(
            "unsafe bundle filename reference '{name}'"
        )));
    }
    Ok(())
}

/// Verifies Stage-2 INT8 weights bytes against a signed manifest reference.
pub fn verify_stage2_weights_bytes(
    manifest: &ModelManifest,
    weights_ref: &Stage2WeightsRef,
    weights_bytes: &[u8],
) -> Result<Stage2WeightsBundleV1, DegradedReason> {
    let actual_hex = hex::encode(Sha256::digest(weights_bytes));
    let expected_hex = weights_ref.sha256.to_ascii_lowercase();
    if actual_hex != expected_hex {
        return Err(DegradedReason::Stage2WeightsHashMismatch {
            expected: expected_hex,
            actual: actual_hex,
        });
    }

    let bundle: Stage2WeightsBundleV1 = serde_json::from_slice(weights_bytes)
        .map_err(|e| DegradedReason::Stage2WeightsInvalid(format!("parse json: {e}")))?;
    if bundle.schema_version != weights_ref.schema_version {
        return Err(DegradedReason::Stage2WeightsInvalid(format!(
            "schema_version '{}' != manifest '{}'",
            bundle.schema_version, weights_ref.schema_version
        )));
    }
    bundle
        .validate()
        .map_err(DegradedReason::Stage2WeightsInvalid)?;
    if !bundle
        .evaluation_report_sha256
        .eq_ignore_ascii_case(&manifest.evaluation_report_sha256)
    {
        return Err(DegradedReason::Stage2WeightsInvalid(
            "evaluation_report_sha256 mismatch with signed manifest".into(),
        ));
    }
    Ok(bundle)
}

/// Verifies a complete on-disk bundle directory containing `manifest.json`, `manifest.sig`, ONNX, and optional Stage-2 INT8 weights.
pub fn verify_bundle_dir_with_stage2(
    bundle_dir: &Path,
    verifying_key: &VerifyingKey,
    min_rollback_generation: u64,
) -> Result<(ModelManifest, Option<Stage2WeightsBundleV1>), DegradedReason> {
    let manifest_path = bundle_dir.join("manifest.json");
    let sig_path = bundle_dir.join("manifest.sig");

    let manifest_bytes = std::fs::read(&manifest_path)
        .map_err(|e| DegradedReason::BundleMissing(format!("{}: {e}", manifest_path.display())))?;

    let sig_str = std::fs::read_to_string(&sig_path)
        .map_err(|e| DegradedReason::BundleMissing(format!("{}: {e}", sig_path.display())))?;

    let manifest_meta: serde_json::Value = serde_json::from_slice(&manifest_bytes)
        .map_err(|e| DegradedReason::ManifestSchemaInvalid(e.to_string()))?;

    let onnx_file_name = manifest_meta
        .pointer("/onnx/file")
        .and_then(|v| v.as_str())
        .ok_or_else(|| DegradedReason::ManifestSchemaInvalid("missing /onnx/file field".into()))?;
    validate_safe_relative_filename(onnx_file_name)?;

    let onnx_path = bundle_dir.join(onnx_file_name);
    let onnx_bytes = std::fs::read(&onnx_path)
        .map_err(|e| DegradedReason::BundleMissing(format!("{}: {e}", onnx_path.display())))?;

    let manifest = verify_manifest_and_onnx(
        &manifest_bytes,
        &sig_str,
        &onnx_bytes,
        verifying_key,
        min_rollback_generation,
    )?;

    let stage2_bundle = if let Some(ref wref) = manifest.stage2_weights {
        validate_safe_relative_filename(&wref.file)?;
        let weights_path = bundle_dir.join(&wref.file);
        let weights_bytes = std::fs::read(&weights_path).map_err(|e| {
            DegradedReason::BundleMissing(format!("{}: {e}", weights_path.display()))
        })?;
        Some(verify_stage2_weights_bytes(
            &manifest,
            wref,
            &weights_bytes,
        )?)
    } else {
        None
    };

    Ok((manifest, stage2_bundle))
}

/// Verifies a complete on-disk bundle directory containing `manifest.json`, `manifest.sig`, and the ONNX file.
pub fn verify_bundle_dir(
    bundle_dir: &Path,
    verifying_key: &VerifyingKey,
    min_rollback_generation: u64,
) -> Result<ModelManifest, DegradedReason> {
    let (manifest, _) =
        verify_bundle_dir_with_stage2(bundle_dir, verifying_key, min_rollback_generation)?;
    Ok(manifest)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    fn make_test_keypair() -> (SigningKey, VerifyingKey) {
        let mut seed = [0u8; 32];
        seed[0] = 0x55;
        let signing = SigningKey::from_bytes(&seed);
        let verifying = signing.verifying_key();
        (signing, verifying)
    }

    fn sample_manifest_json(onnx_sha256: &str, rollback: u64) -> String {
        format!(
            r#"{{
  "artifact_version": {{"major": 1, "minor": 0}},
  "bundle_version": "1.0.0",
  "rollback_generation": {rollback},
  "created_at": "2026-09-09T00:00:00Z",
  "key_id": "model-2026-a",
  "onnx": {{
    "file": "kavach_multitask_int8.onnx",
    "sha256": "{onnx_sha256}",
    "opset": 21,
    "quantization": "int8_qdq"
  }},
  "tensors": [
    {{"name": "io_input", "direction": "input", "dtype": "int8", "shape": [1, 10, 4]}},
    {{"name": "io_score", "direction": "output", "dtype": "float32", "shape": [1, 1]}}
  ],
  "compatibility": {{
    "detector": {{"min_inclusive": "0.1.0", "max_exclusive": "0.2.0"}},
    "onnx_runtime": {{"min_inclusive": "1.20.0", "max_exclusive": "1.22.0"}}
  }},
  "evaluation_report_sha256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
  "sbom_sha256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
}}"#
        )
    }

    #[test]
    fn test_valid_manifest_and_onnx_verification() {
        let (signing, verifying) = make_test_keypair();
        let onnx_dummy = b"fake-onnx-model-weights";
        let onnx_hash = hex::encode(Sha256::digest(onnx_dummy));

        let manifest_str = sample_manifest_json(&onnx_hash, 42);
        let manifest_digest = Sha256::digest(manifest_str.as_bytes());
        let sig = signing.sign(&manifest_digest);

        // Encode signature as base64
        let sig_b64 = encode_base64(&sig.to_bytes());

        let verified = verify_manifest_and_onnx(
            manifest_str.as_bytes(),
            &sig_b64,
            onnx_dummy,
            &verifying,
            40, // minimum rollback generation 40 <= 42
        )
        .expect("manifest and onnx must verify");

        assert_eq!(verified.rollback_generation, 42);
        assert_eq!(verified.onnx.file, "kavach_multitask_int8.onnx");
    }

    #[test]
    fn test_onnx_hash_tamper_rejected() {
        let (signing, verifying) = make_test_keypair();
        let onnx_dummy = b"fake-onnx-model-weights";
        let onnx_hash = hex::encode(Sha256::digest(onnx_dummy));

        let manifest_str = sample_manifest_json(&onnx_hash, 42);
        let manifest_digest = Sha256::digest(manifest_str.as_bytes());
        let sig = signing.sign(&manifest_digest);
        let sig_bytes = sig.to_bytes();
        let mut sig_b64 = String::new();
        const B64: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        for chunk in sig_bytes.chunks(3) {
            let b0 = chunk[0] as usize;
            let b1 = if chunk.len() > 1 {
                chunk[1] as usize
            } else {
                0
            };
            let b2 = if chunk.len() > 2 {
                chunk[2] as usize
            } else {
                0
            };
            let triple = (b0 << 16) | (b1 << 8) | b2;
            sig_b64.push(B64[(triple >> 18) & 0x3f] as char);
            sig_b64.push(B64[(triple >> 12) & 0x3f] as char);
            if chunk.len() > 1 {
                sig_b64.push(B64[(triple >> 6) & 0x3f] as char);
            }
            if chunk.len() > 2 {
                sig_b64.push(B64[triple & 0x3f] as char);
            }
        }

        // Tamper with onnx content
        let tampered_onnx = b"tampered-onnx-model-weights";

        let err = verify_manifest_and_onnx(
            manifest_str.as_bytes(),
            &sig_b64,
            tampered_onnx,
            &verifying,
            40,
        )
        .unwrap_err();

        assert!(matches!(err, DegradedReason::OnnxHashMismatch { .. }));
    }

    #[test]
    fn test_rollback_rejected() {
        let (_signing, verifying) = make_test_keypair();
        let manifest_str = sample_manifest_json(
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            30,
        );

        let err = verify_manifest_and_onnx(
            manifest_str.as_bytes(),
            "dummy_sig",
            b"data",
            &verifying,
            42, // minimum required is 42, but bundle only has 30
        )
        .unwrap_err();

        assert_eq!(
            err,
            DegradedReason::RollbackRejected {
                minimum: 42,
                actual: 30
            }
        );
    }

    #[test]
    fn test_empty_manifest_json_rejected() {
        let (_signing, verifying) = make_test_keypair();
        let err = verify_manifest_and_onnx(b"", "dummy_sig", b"", &verifying, 0).unwrap_err();
        assert!(matches!(err, DegradedReason::ManifestSchemaInvalid(_)));
    }

    #[test]
    fn test_malformed_json_rejected() {
        let (_signing, verifying) = make_test_keypair();
        let err = verify_manifest_and_onnx(b"{not valid json", "dummy_sig", b"", &verifying, 0)
            .unwrap_err();
        assert!(matches!(err, DegradedReason::ManifestSchemaInvalid(_)));
    }

    #[test]
    fn test_unsupported_major_version_rejected() {
        let (signing, verifying) = make_test_keypair();
        let onnx_dummy = b"fake-onnx-model-weights";
        let onnx_hash = hex::encode(Sha256::digest(onnx_dummy));
        let manifest_str = sample_manifest_json(&onnx_hash, 50).replace(
            r#""artifact_version": {"major": 1, "minor": 0}"#,
            r#""artifact_version": {"major": 2, "minor": 0}"#,
        );
        let manifest_digest = Sha256::digest(manifest_str.as_bytes());
        let sig = signing.sign(&manifest_digest);
        let sig_b64 = encode_base64(&sig.to_bytes());

        let err = verify_manifest_and_onnx(
            manifest_str.as_bytes(),
            &sig_b64,
            onnx_dummy,
            &verifying,
            10,
        )
        .unwrap_err();

        match err {
            DegradedReason::ManifestSchemaInvalid(msg) => {
                assert!(msg.contains("unsupported major version 2"));
            }
            other => panic!("expected ManifestSchemaInvalid, got {other:?}"),
        }
    }

    #[test]
    fn test_wrong_signing_key_rejected() {
        let (signing_a, _verifying_a) = make_test_keypair();
        let mut seed_b = [0u8; 32];
        seed_b[0] = 0x99;
        let signing_b = SigningKey::from_bytes(&seed_b);
        let verifying_b = signing_b.verifying_key();

        let onnx_dummy = b"fake-onnx-model-weights";
        let onnx_hash = hex::encode(Sha256::digest(onnx_dummy));
        let manifest_str = sample_manifest_json(&onnx_hash, 42);
        let manifest_digest = Sha256::digest(manifest_str.as_bytes());
        let sig = signing_a.sign(&manifest_digest);
        let sig_b64 = encode_base64(&sig.to_bytes());

        let err = verify_manifest_and_onnx(
            manifest_str.as_bytes(),
            &sig_b64,
            onnx_dummy,
            &verifying_b,
            40,
        )
        .unwrap_err();

        assert!(matches!(err, DegradedReason::ManifestSignatureInvalid(_)));
    }

    #[test]
    fn test_truncated_signature_rejected() {
        let (_signing, verifying) = make_test_keypair();
        let onnx_dummy = b"fake-onnx-model-weights";
        let onnx_hash = hex::encode(Sha256::digest(onnx_dummy));
        let manifest_str = sample_manifest_json(&onnx_hash, 42);

        let short_sig = encode_base64(&[0xaa; 32]);
        let err = verify_manifest_and_onnx(
            manifest_str.as_bytes(),
            &short_sig,
            onnx_dummy,
            &verifying,
            40,
        )
        .unwrap_err();

        match err {
            DegradedReason::ManifestSignatureInvalid(msg) => {
                assert!(msg.contains("expected 64 signature bytes, got 32"));
            }
            other => panic!("expected ManifestSignatureInvalid, got {other:?}"),
        }
    }

    #[test]
    fn test_base64_decode_invalid_chars() {
        let err = decode_base64("!!!invalid!!!").unwrap_err();
        assert!(err.contains("invalid base64 character '!'"));
    }

    #[test]
    fn test_base64_roundtrip_with_padding() {
        let test_cases: [&[u8]; 6] = [b"a", b"ab", b"abc", b"abcd", &[0x42; 32], &[0x7f; 64]];

        for &original in &test_cases {
            let encoded = encode_base64(original);
            let decoded = decode_base64(&encoded).expect("must decode valid base64");
            assert_eq!(decoded.as_slice(), original);
        }
    }

    #[test]
    fn test_stage2_weights_signed_verification_and_tamper_rejection() {
        use crate::stage2::{
            CalibratedStage2Head, HEAD2A_FEATURE_DIM, HEAD2B_FEATURE_DIM, QuantizedLinear,
            QuantizedMlp, STAGE2_WEIGHTS_SCHEMA_V1, Stage2WeightsBundleV1,
        };

        let (signing, verifying) = make_test_keypair();
        let temp_dir = std::env::temp_dir().join(format!(
            "kavach_manifest_stage2_test_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&temp_dir);
        std::fs::create_dir_all(&temp_dir).expect("mkdir temp");

        let onnx_dummy = b"fake-onnx";
        std::fs::write(temp_dir.join("model.onnx"), onnx_dummy).expect("write onnx");
        let onnx_hash = hex::encode(Sha256::digest(onnx_dummy));
        let eval_sha = "1".repeat(64);

        let dummy_lin = |in_d: usize, out_d: usize| QuantizedLinear {
            in_dim: in_d,
            out_dim: out_d,
            weights: vec![1; in_d * out_d],
            bias_i32: vec![0; out_d],
            input_scale: 1.0 / 127.0,
            weight_scale: 0.01,
            output_scale: 1.0 / 127.0,
        };
        let bundle = Stage2WeightsBundleV1 {
            schema_version: STAGE2_WEIGHTS_SCHEMA_V1.to_string(),
            head2a: CalibratedStage2Head {
                model: QuantizedMlp {
                    dims: vec![HEAD2A_FEATURE_DIM, 2, 1],
                    layers: vec![dummy_lin(HEAD2A_FEATURE_DIM, 2), dummy_lin(2, 1)],
                },
                threshold: 0.25,
            },
            head2b: CalibratedStage2Head {
                model: QuantizedMlp {
                    dims: vec![HEAD2B_FEATURE_DIM, 2, 1],
                    layers: vec![dummy_lin(HEAD2B_FEATURE_DIM, 2), dummy_lin(2, 1)],
                },
                threshold: 0.25,
            },
            dataset_manifest_sha256: "2".repeat(64),
            evaluation_report_sha256: eval_sha.clone(),
        };
        let weights_bytes = serde_json::to_vec(&bundle).expect("serialize stage2");
        std::fs::write(temp_dir.join("stage2.json"), &weights_bytes).expect("write stage2");
        let weights_hash = hex::encode(Sha256::digest(&weights_bytes));

        let manifest = ModelManifest {
            artifact_version: ArtifactVersion { major: 1, minor: 0 },
            bundle_version: "0.3.0-test".into(),
            rollback_generation: 2,
            created_at: "2026-12-09T00:00:00Z".into(),
            key_id: "model-2026-a".into(),
            onnx: OnnxMetadata {
                file: "model.onnx".into(),
                sha256: onnx_hash,
                opset: 21,
                quantization: "int8_qdq".into(),
            },
            stage2_weights: Some(Stage2WeightsRef {
                file: "stage2.json".into(),
                sha256: weights_hash,
                schema_version: STAGE2_WEIGHTS_SCHEMA_V1.into(),
            }),
            tensors: vec![],
            compatibility: CompatibilityMatrix {
                detector: SemverRange {
                    min_inclusive: "0.1.0".into(),
                    max_exclusive: "0.9.0".into(),
                },
                onnx_runtime: SemverRange {
                    min_inclusive: "1.20.0".into(),
                    max_exclusive: "2.0.0".into(),
                },
            },
            evaluation_report_sha256: eval_sha,
            sbom_sha256: "3".repeat(64),
        };
        let manifest_bytes = serde_json::to_vec_pretty(&manifest).expect("serialize manifest");
        std::fs::write(temp_dir.join("manifest.json"), &manifest_bytes).expect("write manifest");
        let sig = signing.sign(&Sha256::digest(&manifest_bytes));
        std::fs::write(
            temp_dir.join("manifest.sig"),
            encode_base64(&sig.to_bytes()),
        )
        .expect("write sig");

        let (verified_m, verified_s2) =
            verify_bundle_dir_with_stage2(&temp_dir, &verifying, 1).expect("valid signed stage2");
        assert_eq!(verified_m.bundle_version, "0.3.0-test");
        assert!(verified_s2.is_some());

        // Tampering stage2.json must fail closed with Stage2WeightsHashMismatch.
        std::fs::write(temp_dir.join("stage2.json"), b"{\"tampered\":true}")
            .expect("tamper stage2");
        let err = verify_bundle_dir_with_stage2(&temp_dir, &verifying, 1).unwrap_err();
        assert!(matches!(
            err,
            DegradedReason::Stage2WeightsHashMismatch { .. }
        ));

        let _ = std::fs::remove_dir_all(&temp_dir);
    }
}
