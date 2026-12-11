use crate::ArtifactVersion;
use crate::manifest::{decode_base64, encode_base64};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Maximum number of allowlist entries permitted.
pub const MAX_ALLOWLIST_ENTRIES: usize = 4096;

/// Maximum paths in an entry's path scope.
pub const MAX_PATH_SCOPE_ENTRIES: usize = 32;

/// Maximum length of a path string in bytes.
pub const MAX_PATH_LENGTH_BYTES: usize = 1024;

/// Errors that can occur during allowlist verification or evaluation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AllowlistError {
    /// Schema or JSON parsing error.
    ParseError(String),
    /// Major artifact version is not supported.
    UnsupportedMajorVersion(u16),
    /// Signature verification failed.
    SignatureVerificationFailed(String),
    /// Digest of canonical payload did not match signed_payload_sha256.
    DigestMismatch { expected: String, actual: String },
    /// Allowlist exceeded entry bounds.
    EntryCountExceeded(usize),
    /// Path scope exceeded allowable bounds.
    PathScopeExceeded { entry_id: String, count: usize },
    /// Entry path length exceeded allowable maximum.
    PathLengthExceeded { entry_id: String, len: usize },
    /// Disallowed action included in allowed_actions (only suspend_and_alert is permitted in v1).
    DisallowedAction { entry_id: String, action: String },
    /// Allowlist artifact or entry has expired.
    ArtifactExpired { expires_at: String },
    /// Allowlist policy_generation is lower than the active policy minimum.
    RollbackRejected { minimum: u64, actual: u64 },
}

impl std::fmt::Display for AllowlistError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ParseError(msg) => write!(f, "allowlist parse error: {msg}"),
            Self::UnsupportedMajorVersion(v) => {
                write!(f, "unsupported allowlist major version: {v}")
            }
            Self::SignatureVerificationFailed(msg) => {
                write!(f, "allowlist signature verification failed: {msg}")
            }
            Self::DigestMismatch { expected, actual } => {
                write!(
                    f,
                    "signed payload digest mismatch: expected {expected}, actual {actual}"
                )
            }
            Self::EntryCountExceeded(c) => {
                write!(f, "entry count {c} exceeds maximum {MAX_ALLOWLIST_ENTRIES}")
            }
            Self::PathScopeExceeded { entry_id, count } => {
                write!(
                    f,
                    "entry '{entry_id}' path count {count} exceeds maximum {MAX_PATH_SCOPE_ENTRIES}"
                )
            }
            Self::PathLengthExceeded { entry_id, len } => {
                write!(
                    f,
                    "entry '{entry_id}' path length {len} exceeds maximum {MAX_PATH_LENGTH_BYTES}"
                )
            }
            Self::DisallowedAction { entry_id, action } => {
                write!(
                    f,
                    "entry '{entry_id}' contains disallowed action '{action}' (only 'suspend_and_alert' permitted)"
                )
            }
            Self::ArtifactExpired { expires_at } => {
                write!(f, "allowlist expired at {expires_at}")
            }
            Self::RollbackRejected { minimum, actual } => {
                write!(
                    f,
                    "allowlist policy_generation {actual} < required minimum {minimum}"
                )
            }
        }
    }
}

impl std::error::Error for AllowlistError {}

/// Formats a UNIX timestamp (seconds) as canonical UTC RFC 3339 `YYYY-MM-DDTHH:MM:SSZ`.
fn format_unix_secs_utc(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let hour = rem / 3_600;
    let minute = (rem % 3_600) / 60;
    let second = rem % 60;

    // Howard Hinnant's civil-from-days algorithm (valid for full UTC date range).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(month <= 2);

    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

/// Returns the current system time formatted as canonical UTC RFC 3339 `YYYY-MM-DDTHH:MM:SSZ`.
pub fn current_utc_rfc3339() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    format_unix_secs_utc(secs)
}

/// Returns the UTC RFC 3339 timestamp `days` days in the future from the current system time.
pub fn utc_rfc3339_after_days(days: u64) -> String {
    let future = SystemTime::now()
        .checked_add(Duration::from_secs(days.saturating_mul(86_400)))
        .unwrap_or(SystemTime::now());
    let secs = future
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    format_unix_secs_utc(secs)
}

fn is_valid_rfc3339_utc(ts: &str) -> bool {
    let b = ts.as_bytes();
    if b.len() != 20 {
        return false;
    }
    let digit_positions = [0, 1, 2, 3, 5, 6, 8, 9, 11, 12, 14, 15, 17, 18];
    if !digit_positions.iter().all(|&i| b[i].is_ascii_digit()) {
        return false;
    }
    if b[4] != b'-' || b[7] != b'-' || b[10] != b'T' || b[13] != b':' || b[16] != b':' || b[19] != b'Z'
    {
        return false;
    }
    let month: u32 = ts[5..7].parse().unwrap_or(0);
    let day: u32 = ts[8..10].parse().unwrap_or(0);
    let hour: u32 = ts[11..13].parse().unwrap_or(99);
    let minute: u32 = ts[14..16].parse().unwrap_or(99);
    let second: u32 = ts[17..19].parse().unwrap_or(99);
    (1..=12).contains(&month) && (1..=31).contains(&day) && hour <= 23 && minute <= 59 && second <= 59
}

fn is_valid_artifact_id(id: &str) -> bool {
    let bytes = id.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 64
        && (bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit())
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-'))
}

fn is_valid_sha256_lower(digest: &str) -> bool {
    digest.len() == 64
        && digest
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Authenticode signature identity for an allowlisted binary.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthenticodeIdentity {
    pub publisher_subject: String,
    pub thumbprint_sha256: String,
}

/// Linux executable identity used alongside (not instead of) Windows Authenticode.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ElfIdentity {
    pub sha256: String,
    pub canonical_path: String,
    pub package: Option<String>,
    pub cgroup_scope: Option<String>,
}

/// Computes lowercase hex SHA-256 of a local executable or file for Linux allowlist verification.
pub fn sha256_file_hex(path: &std::path::Path) -> Result<String, std::io::Error> {
    use sha2::{Digest, Sha256};
    use std::io::Read;

    let mut file = std::fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 8192];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

/// Observer roots approved for future Linux sensors.
pub const LINUX_WATCH_ROOTS: [&str; 3] = ["/home", "/etc", "/opt"];

/// Returns true for virtual, source-control, cache, or build paths excluded from observation.
pub fn is_linux_watch_excluded(path: &std::path::Path) -> bool {
    let text = path.to_string_lossy();
    text == "/proc"
        || text.starts_with("/proc/")
        || text == "/sys"
        || text.starts_with("/sys/")
        || path.components().any(|component| {
            matches!(
                component.as_os_str().to_str(),
                Some("target") | Some(".git") | Some(".cache")
            )
        })
}

/// Returns whether a path belongs to an approved root and is not excluded.
pub fn is_linux_watch_path(path: &std::path::Path) -> bool {
    !path
        .components()
        .any(|component| matches!(component, std::path::Component::ParentDir))
        && !is_linux_watch_excluded(path)
        && LINUX_WATCH_ROOTS.iter().any(|root| path.starts_with(root))
}

/// A single allowlist rule entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AllowlistEntry {
    pub entry_id: String,
    pub image_sha256: String,
    pub authenticode: Option<AuthenticodeIdentity>,
    pub product_name: String,
    pub allowed_actions: Vec<String>,
    pub path_scope: Vec<String>,
    pub expires_at: String,
}

impl AllowlistEntry {
    /// Evaluates whether this entry matches a live binary target.
    pub fn matches(
        &self,
        target_image_sha256: &str,
        target_authenticode: Option<&AuthenticodeIdentity>,
        target_path: Option<&str>,
    ) -> bool {
        // 1. Image hash must match exactly (case-insensitive)
        if !self.image_sha256.eq_ignore_ascii_case(target_image_sha256) {
            return false;
        }

        // 2. If authenticode is specified in allowlist, live target must have matching signer
        if let Some(ref required_auth) = self.authenticode {
            match target_authenticode {
                Some(actual_auth) => {
                    if required_auth.publisher_subject != actual_auth.publisher_subject
                        || !required_auth
                            .thumbprint_sha256
                            .eq_ignore_ascii_case(&actual_auth.thumbprint_sha256)
                    {
                        return false;
                    }
                }
                None => return false,
            }
        }

        // 3. If path scope is specified, target path must match one of the allowed scopes
        if !self.path_scope.is_empty() {
            match target_path {
                Some(path) => {
                    let matched = self
                        .path_scope
                        .iter()
                        .any(|scope| scope.eq_ignore_ascii_case(path));
                    if !matched {
                        return false;
                    }
                }
                None => return false,
            }
        }

        true
    }
}

#[derive(Serialize)]
struct CanonicalArtifactVersion {
    major: u16,
    minor: u16,
}

#[derive(Serialize)]
struct CanonicalAuthenticode<'a> {
    publisher_subject: &'a str,
    thumbprint_sha256: &'a str,
}

#[derive(Serialize)]
struct CanonicalAllowlistEntry<'a> {
    allowed_actions: &'a [String],
    authenticode: Option<CanonicalAuthenticode<'a>>,
    entry_id: &'a str,
    expires_at: &'a str,
    image_sha256: &'a str,
    path_scope: &'a [String],
    product_name: &'a str,
}

#[derive(Serialize)]
struct CanonicalAllowlistPayload<'a> {
    allowlist_id: &'a str,
    artifact_version: CanonicalArtifactVersion,
    entries: Vec<CanonicalAllowlistEntry<'a>>,
    expires_at: &'a str,
    issued_at: &'a str,
    key_id: &'a str,
    policy_generation: u64,
}

/// Signed local allowlist manifest conforming to `allowlist-v1.md`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AllowlistManifest {
    pub artifact_version: ArtifactVersion,
    pub allowlist_id: String,
    pub issued_at: String,
    pub expires_at: String,
    pub policy_generation: u64,
    pub signed_payload_sha256: String,
    pub key_id: String,
    pub entries: Vec<AllowlistEntry>,
    pub signature: String,
}

impl AllowlistManifest {
    /// Computes the RFC 8785 sorted-key canonical payload SHA-256 digest (excluding `signed_payload_sha256` and `signature`).
    pub fn canonical_payload_sha256(&self) -> Result<[u8; 32], AllowlistError> {
        let canonical = CanonicalAllowlistPayload {
            allowlist_id: &self.allowlist_id,
            artifact_version: CanonicalArtifactVersion {
                major: self.artifact_version.major,
                minor: self.artifact_version.minor,
            },
            entries: self
                .entries
                .iter()
                .map(|entry| CanonicalAllowlistEntry {
                    allowed_actions: &entry.allowed_actions,
                    authenticode: entry.authenticode.as_ref().map(|auth| CanonicalAuthenticode {
                        publisher_subject: &auth.publisher_subject,
                        thumbprint_sha256: &auth.thumbprint_sha256,
                    }),
                    entry_id: &entry.entry_id,
                    expires_at: &entry.expires_at,
                    image_sha256: &entry.image_sha256,
                    path_scope: &entry.path_scope,
                    product_name: &entry.product_name,
                })
                .collect(),
            expires_at: &self.expires_at,
            issued_at: &self.issued_at,
            key_id: &self.key_id,
            policy_generation: self.policy_generation,
        };
        let bytes = serde_json::to_vec(&canonical)
            .map_err(|e| AllowlistError::ParseError(format!("canonical serialize: {e}")))?;
        let digest = Sha256::digest(&bytes);
        let mut out = [0u8; 32];
        out.copy_from_slice(&digest);
        Ok(out)
    }

    /// Computes canonical digest and sets `signed_payload_sha256` + Ed25519 `signature`.
    pub fn sign_in_place(&mut self, signing_key: &SigningKey) -> Result<(), AllowlistError> {
        let digest = self.canonical_payload_sha256()?;
        self.signed_payload_sha256 = hex::encode(digest);
        let sig = signing_key.sign(&digest);
        self.signature = encode_base64(&sig.to_bytes());
        Ok(())
    }

    /// Parses, validates bounds/schema, verifies canonical payload digest and Ed25519 signature.
    pub fn parse_and_verify(
        json_bytes: &[u8],
        verifying_key: &VerifyingKey,
    ) -> Result<Self, AllowlistError> {
        let manifest: AllowlistManifest = serde_json::from_slice(json_bytes)
            .map_err(|e| AllowlistError::ParseError(e.to_string()))?;

        if manifest.artifact_version.major != 1 {
            return Err(AllowlistError::UnsupportedMajorVersion(
                manifest.artifact_version.major,
            ));
        }
        if !is_valid_artifact_id(&manifest.allowlist_id) {
            return Err(AllowlistError::ParseError(format!(
                "invalid allowlist_id '{}'",
                manifest.allowlist_id
            )));
        }
        if !is_valid_rfc3339_utc(&manifest.issued_at) || !is_valid_rfc3339_utc(&manifest.expires_at) {
            return Err(AllowlistError::ParseError(
                "issued_at and expires_at must be UTC RFC 3339 timestamps (YYYY-MM-DDTHH:MM:SSZ)"
                    .into(),
            ));
        }
        if manifest.expires_at < manifest.issued_at {
            return Err(AllowlistError::ParseError(
                "manifest expires_at precedes issued_at".into(),
            ));
        }

        if manifest.entries.len() > MAX_ALLOWLIST_ENTRIES {
            return Err(AllowlistError::EntryCountExceeded(manifest.entries.len()));
        }

        let mut seen_ids = HashSet::with_capacity(manifest.entries.len());
        let mut seen_tuples = HashSet::with_capacity(manifest.entries.len());

        for entry in &manifest.entries {
            if !is_valid_artifact_id(&entry.entry_id) {
                return Err(AllowlistError::ParseError(format!(
                    "invalid entry_id '{}'",
                    entry.entry_id
                )));
            }
            if !seen_ids.insert(entry.entry_id.as_str()) {
                return Err(AllowlistError::ParseError(format!(
                    "duplicate entry_id '{}'",
                    entry.entry_id
                )));
            }
            if !is_valid_sha256_lower(&entry.image_sha256) {
                return Err(AllowlistError::ParseError(format!(
                    "entry '{}' image_sha256 must be 64 lowercase hex characters",
                    entry.entry_id
                )));
            }
            if let Some(ref auth) = entry.authenticode
                && (auth.publisher_subject.trim().is_empty()
                    || !is_valid_sha256_lower(&auth.thumbprint_sha256))
            {
                return Err(AllowlistError::ParseError(format!(
                    "entry '{}' has invalid authenticode identity",
                    entry.entry_id
                )));
            }
            if entry.product_name.trim().is_empty() {
                return Err(AllowlistError::ParseError(format!(
                    "entry '{}' product_name must not be empty",
                    entry.entry_id
                )));
            }
            if !is_valid_rfc3339_utc(&entry.expires_at) {
                return Err(AllowlistError::ParseError(format!(
                    "entry '{}' expires_at must be UTC RFC 3339 (YYYY-MM-DDTHH:MM:SSZ)",
                    entry.entry_id
                )));
            }
            if entry.path_scope.len() > MAX_PATH_SCOPE_ENTRIES {
                return Err(AllowlistError::PathScopeExceeded {
                    entry_id: entry.entry_id.clone(),
                    count: entry.path_scope.len(),
                });
            }

            for p in &entry.path_scope {
                if p.len() > MAX_PATH_LENGTH_BYTES {
                    return Err(AllowlistError::PathLengthExceeded {
                        entry_id: entry.entry_id.clone(),
                        len: p.len(),
                    });
                }
            }

            if entry.allowed_actions.is_empty() {
                return Err(AllowlistError::ParseError(format!(
                    "entry '{}' allowed_actions must not be empty",
                    entry.entry_id
                )));
            }
            for action in &entry.allowed_actions {
                if action != "suspend_and_alert" {
                    return Err(AllowlistError::DisallowedAction {
                        entry_id: entry.entry_id.clone(),
                        action: action.clone(),
                    });
                }
            }

            let tuple_key = (
                entry.image_sha256.as_str(),
                entry.authenticode.as_ref(),
                entry.path_scope.as_slice(),
            );
            if !seen_tuples.insert(tuple_key) {
                return Err(AllowlistError::ParseError(format!(
                    "duplicate image/signer/path_scope tuple on entry '{}'",
                    entry.entry_id
                )));
            }
        }

        if !is_valid_sha256_lower(&manifest.signed_payload_sha256) {
            return Err(AllowlistError::ParseError(
                "signed_payload_sha256 must be 64 lowercase hex characters".into(),
            ));
        }

        let actual_digest = manifest.canonical_payload_sha256()?;
        let actual_hex = hex::encode(actual_digest);
        if actual_hex != manifest.signed_payload_sha256 {
            return Err(AllowlistError::DigestMismatch {
                expected: manifest.signed_payload_sha256,
                actual: actual_hex,
            });
        }

        let sig_bytes = decode_base64(&manifest.signature).map_err(|e| {
            AllowlistError::SignatureVerificationFailed(format!("base64 decode: {e}"))
        })?;

        if sig_bytes.len() != 64 {
            return Err(AllowlistError::SignatureVerificationFailed(format!(
                "expected 64 signature bytes, got {}",
                sig_bytes.len()
            )));
        }

        let mut sig_arr = [0u8; 64];
        sig_arr.copy_from_slice(&sig_bytes);
        let signature = Signature::from_bytes(&sig_arr);

        verifying_key
            .verify_strict(&actual_digest, &signature)
            .map_err(|e| AllowlistError::SignatureVerificationFailed(e.to_string()))?;

        Ok(manifest)
    }

    /// Verifies signature, canonical digest, minimum policy generation, expected key ID, and expiry against `now_utc`.
    pub fn parse_and_verify_with_policy(
        json_bytes: &[u8],
        verifying_key: &VerifyingKey,
        min_policy_generation: u64,
        expected_key_id: Option<&str>,
        now_utc: &str,
    ) -> Result<Self, AllowlistError> {
        let manifest = Self::parse_and_verify(json_bytes, verifying_key)?;
        if manifest.policy_generation < min_policy_generation {
            return Err(AllowlistError::RollbackRejected {
                minimum: min_policy_generation,
                actual: manifest.policy_generation,
            });
        }
        if let Some(expected_kid) = expected_key_id
            && manifest.key_id != expected_kid
        {
            return Err(AllowlistError::SignatureVerificationFailed(format!(
                "unexpected key_id '{}', expected '{expected_kid}'",
                manifest.key_id
            )));
        }
        if !is_valid_rfc3339_utc(now_utc) {
            return Err(AllowlistError::ParseError(format!(
                "invalid evaluation timestamp '{now_utc}'"
            )));
        }
        if manifest.expires_at.as_str() < now_utc {
            return Err(AllowlistError::ArtifactExpired {
                expires_at: manifest.expires_at,
            });
        }
        for entry in &manifest.entries {
            if entry.expires_at.as_str() < now_utc {
                return Err(AllowlistError::ArtifactExpired {
                    expires_at: entry.expires_at.clone(),
                });
            }
        }
        Ok(manifest)
    }

    /// Checks if a suspicious target matches any valid allowlist entry.
    pub fn is_exempt(
        &self,
        target_image_sha256: &str,
        target_authenticode: Option<&AuthenticodeIdentity>,
        target_path: Option<&str>,
    ) -> bool {
        self.entries
            .iter()
            .any(|entry| entry.matches(target_image_sha256, target_authenticode, target_path))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;
    use sha2::{Digest, Sha256};

    fn make_keypair() -> (SigningKey, VerifyingKey) {
        let mut seed = [0u8; 32];
        seed[1] = 0x99;
        let signing = SigningKey::from_bytes(&seed);
        let verifying = signing.verifying_key();
        (signing, verifying)
    }

    fn sample_allowlist_manifest(signing: &SigningKey) -> AllowlistManifest {
        let mut manifest = AllowlistManifest {
            artifact_version: ArtifactVersion { major: 1, minor: 0 },
            allowlist_id: "local-high-entropy-2026q3".into(),
            issued_at: "2026-09-09T00:00:00Z".into(),
            expires_at: "2026-12-31T23:59:59Z".into(),
            policy_generation: 7,
            signed_payload_sha256: String::new(),
            key_id: "allowlist-2026-a".into(),
            entries: vec![AllowlistEntry {
                entry_id: "7zip-24.09-x64".into(),
                image_sha256:
                    "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789".into(),
                authenticode: Some(AuthenticodeIdentity {
                    publisher_subject: "CN=Igor Pavlov".into(),
                    thumbprint_sha256:
                        "1122334455667788990011223344556677889900112233445566778899001122".into(),
                }),
                product_name: "7-Zip".into(),
                allowed_actions: vec!["suspend_and_alert".into()],
                path_scope: vec!["C:\\Program Files\\7-Zip\\7z.exe".into()],
                expires_at: "2026-12-31T23:59:59Z".into(),
            }],
            signature: String::new(),
        };
        manifest
            .sign_in_place(signing)
            .expect("sign sample allowlist");
        manifest
    }

    #[test]
    fn test_valid_allowlist_verification_and_matching() {
        let (signing, verifying) = make_keypair();
        let json = serde_json::to_vec(&sample_allowlist_manifest(&signing)).expect("serialize");
        let manifest = AllowlistManifest::parse_and_verify(&json, &verifying)
            .expect("valid allowlist");

        assert_eq!(manifest.entries.len(), 1);

        // Matching test
        let auth = AuthenticodeIdentity {
            publisher_subject: "CN=Igor Pavlov".into(),
            thumbprint_sha256: "1122334455667788990011223344556677889900112233445566778899001122"
                .into(),
        };

        // Exact match
        assert!(manifest.is_exempt(
            "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789",
            Some(&auth),
            Some("C:\\Program Files\\7-Zip\\7z.exe")
        ));

        // Wrong path
        assert!(!manifest.is_exempt(
            "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789",
            Some(&auth),
            Some("C:\\Temp\\7z.exe")
        ));

        // Wrong signer
        let bad_auth = AuthenticodeIdentity {
            publisher_subject: "CN=Attacker".into(),
            thumbprint_sha256: "1122334455667788990011223344556677889900112233445566778899001122"
                .into(),
        };
        assert!(!manifest.is_exempt(
            "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789",
            Some(&bad_auth),
            Some("C:\\Program Files\\7-Zip\\7z.exe")
        ));
    }

    #[test]
    fn test_disallowed_hard_kill_action_rejected() {
        let (_signing, verifying) = make_keypair();
        let json = r#"{
  "artifact_version": {"major": 1, "minor": 0},
  "allowlist_id": "test",
  "issued_at": "2026-09-09T00:00:00Z",
  "expires_at": "2026-12-31T23:59:59Z",
  "policy_generation": 7,
  "signed_payload_sha256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
  "key_id": "allowlist-2026-a",
  "entries": [
    {
      "entry_id": "bad-action",
      "image_sha256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
      "authenticode": null,
      "product_name": "Test",
      "allowed_actions": ["hard_kill"],
      "path_scope": [],
      "expires_at": "2026-12-31T23:59:59Z"
    }
  ],
  "signature": "dummy"
}"#;

        let err = AllowlistManifest::parse_and_verify(json.as_bytes(), &verifying).unwrap_err();
        assert!(matches!(err, AllowlistError::DisallowedAction { .. }));
    }

    #[test]
    fn test_linux_watch_roots_and_exclusions() {
        assert!(is_linux_watch_path(std::path::Path::new(
            "/home/user/document"
        )));
        assert!(is_linux_watch_path(std::path::Path::new(
            "/etc/ssh/sshd_config"
        )));
        assert!(!is_linux_watch_path(std::path::Path::new(
            "/home/user/project/target/debug/app"
        )));
        assert!(!is_linux_watch_path(std::path::Path::new(
            "/proc/self/status"
        )));
        assert!(!is_linux_watch_path(std::path::Path::new(
            "/var/log/messages"
        )));
        assert!(!is_linux_watch_path(std::path::Path::new(
            "/home/user/../proc/self/status"
        )));
        assert!(!is_linux_watch_path(std::path::Path::new(
            "/home/user/target/../secret"
        )));
    }

    #[test]
    fn test_elf_identity_json_roundtrip() {
        let identity = ElfIdentity {
            sha256: "aa".repeat(32),
            canonical_path: "/usr/bin/tool".into(),
            package: Some("tool:amd64".into()),
            cgroup_scope: Some("user.slice".into()),
        };
        let json = serde_json::to_string(&identity).expect("serialize");
        assert_eq!(
            serde_json::from_str::<ElfIdentity>(&json).expect("deserialize"),
            identity
        );
    }

    #[test]
    fn test_sha256_file_hex_digest() {
        let tmp = std::env::temp_dir().join(format!("kavach-sha-{}", std::process::id()));
        std::fs::write(&tmp, b"kavach-elf-test").expect("write tmp");
        let digest = sha256_file_hex(&tmp).expect("hash tmp");
        let expected = hex::encode(Sha256::digest(b"kavach-elf-test"));
        assert_eq!(digest, expected);
        let _ = std::fs::remove_file(&tmp);
    }

    #[test]
    fn test_tampered_entry_rejected_with_digest_mismatch() {
        let (signing, verifying) = make_keypair();
        let mut tampered = sample_allowlist_manifest(&signing);
        tampered.entries[0].product_name = "Trojanized".into();
        let json = serde_json::to_vec(&tampered).expect("serialize tampered");
        let err = AllowlistManifest::parse_and_verify(&json, &verifying).unwrap_err();
        assert!(matches!(err, AllowlistError::DigestMismatch { .. }));
    }

    #[test]
    fn test_policy_verification_rejects_expired_and_rollback() {
        let (signing, verifying) = make_keypair();
        let json = serde_json::to_vec(&sample_allowlist_manifest(&signing)).expect("serialize");

        AllowlistManifest::parse_and_verify_with_policy(
            &json,
            &verifying,
            7,
            Some("allowlist-2026-a"),
            "2026-12-11T00:00:00Z",
        )
        .expect("fresh allowlist passes");

        let expired_err = AllowlistManifest::parse_and_verify_with_policy(
            &json,
            &verifying,
            7,
            Some("allowlist-2026-a"),
            "2027-01-01T00:00:00Z",
        )
        .unwrap_err();
        assert!(matches!(expired_err, AllowlistError::ArtifactExpired { .. }));

        let rollback_err = AllowlistManifest::parse_and_verify_with_policy(
            &json,
            &verifying,
            8,
            Some("allowlist-2026-a"),
            "2026-12-11T00:00:00Z",
        )
        .unwrap_err();
        assert!(matches!(
            rollback_err,
            AllowlistError::RollbackRejected {
                minimum: 8,
                actual: 7
            }
        ));
    }

    #[test]
    fn test_duplicate_entry_id_and_unknown_field_rejected() {
        let (signing, verifying) = make_keypair();
        let mut dup = sample_allowlist_manifest(&signing);
        let second = dup.entries[0].clone();
        dup.entries.push(second);
        dup.sign_in_place(&signing).expect("sign dup");
        let dup_json = serde_json::to_vec(&dup).expect("serialize dup");
        let err = AllowlistManifest::parse_and_verify(&dup_json, &verifying).unwrap_err();
        assert!(matches!(err, AllowlistError::ParseError(ref m) if m.contains("duplicate entry_id")));

        let mut val = serde_json::to_value(sample_allowlist_manifest(&signing)).expect("to_value");
        val.as_object_mut()
            .unwrap()
            .insert("unexpected_extra".into(), serde_json::json!(true));
        let extra_json = serde_json::to_vec(&val).expect("serialize extra");
        let err_unknown = AllowlistManifest::parse_and_verify(&extra_json, &verifying).unwrap_err();
        assert!(matches!(err_unknown, AllowlistError::ParseError(_)));
    }
}
