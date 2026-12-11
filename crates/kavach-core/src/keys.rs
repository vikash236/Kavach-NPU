//! Public verification-key bindings per ADR 004 and ADR 009.

use ed25519_dalek::VerifyingKey;

/// Rotated Ed25519 key identifier (`reference-model-2026-c`).
pub const PINNED_REFERENCE_KEY_ID: &str = "reference-model-2026-c";

/// Rotated Ed25519 public key (`reference-model-2026-c`) for the reference model bundle.
///
/// Replaces `reference-model-2026-b` per audited rotation procedure (ADR 004 / ADR 009).
/// Private signing material is deliberately never compiled into or committed to this crate.
pub const PINNED_REFERENCE_PUBLIC_KEY: [u8; 32] = [
    95, 17, 33, 219, 39, 213, 214, 184, 146, 0, 37, 239, 116, 190, 133, 107, 56, 154, 4, 249, 243,
    34, 135, 228, 30, 181, 231, 61, 9, 205, 1, 249,
];

/// Returns the pinned reference-bundle verification key.
pub fn pinned_reference_verifying_key() -> VerifyingKey {
    VerifyingKey::from_bytes(&PINNED_REFERENCE_PUBLIC_KEY)
        .expect("the compiled-in reference public key must be valid")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_pinned_reference_key_is_valid() {
        let vk = pinned_reference_verifying_key();
        let bytes = vk.to_bytes();
        assert_eq!(bytes, PINNED_REFERENCE_PUBLIC_KEY);
    }
}
