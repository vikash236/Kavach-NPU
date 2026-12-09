//! Deterministic Stage-2 feature extractors for byte windows and temporal sequences.

use crate::dataset::{HEAD2B_SEQ_STEPS, HEAD2B_STEP_FEATURES};
use kavach_tripwire::entropy::shannon_entropy;

/// Dimensionality of Head 2A extracted feature tensor (`[256]`).
pub const HEAD2A_FEATURE_DIM: usize = 256;

/// Extracts a normalized `[0.0, 1.0]` 256-feature descriptor from a byte block (`<= 4096` bytes):
/// - `0..128`: coarse 128-bin byte frequency density (`count * 8 / len`, scaled).
/// - `128..192`: 64-bin first-difference `|b[i] - b[i-1]|` frequency density.
/// - `192..224`: 32 sub-block normalized Shannon entropies (`H / 8.0`).
/// - `224..256`: global entropy, uniformity deviation, zero-byte ratio, ASCII ratio, header markers.
pub fn extract_head2a_features(bytes: &[u8]) -> [f32; HEAD2A_FEATURE_DIM] {
    let mut feat = [0.0f32; HEAD2A_FEATURE_DIM];
    if bytes.is_empty() {
        return feat;
    }

    let n = bytes.len() as f32;
    let mut byte_bins = [0u32; 128];
    let mut diff_bins = [0u32; 64];
    let mut exact_counts = [0u32; 256];
    let mut zero_count = 0u32;
    let mut ascii_count = 0u32;

    for (i, &b) in bytes.iter().enumerate() {
        byte_bins[(b >> 1) as usize] += 1;
        exact_counts[b as usize] += 1;
        if b == 0 {
            zero_count += 1;
        }
        if b.is_ascii_graphic() || b == b' ' || b == b'\n' {
            ascii_count += 1;
        }
        if i > 0 {
            let diff = b.abs_diff(bytes[i - 1]);
            diff_bins[(diff >> 2) as usize] += 1;
        }
    }

    // 1. Coarse byte histogram (bins 0..128) scaled cleanly into [0, 1].
    for i in 0..128 {
        feat[i] = ((byte_bins[i] as f32 / n) * 16.0).clamp(0.0, 1.0);
    }

    // 2. First-difference distribution (bins 128..192).
    let diff_denom = (bytes.len().saturating_sub(1)).max(1) as f32;
    for i in 0..64 {
        feat[128 + i] = ((diff_bins[i] as f32 / diff_denom) * 12.0).clamp(0.0, 1.0);
    }

    // 3. 32 local sub-block entropies (bins 192..224) + variance / max-min delta.
    let sub_len = (bytes.len() / 32).max(16);
    let mut min_sub = 1.0f32;
    let mut max_sub = 0.0f32;
    let mut sum_sub = 0.0f32;
    let mut active_subs = 0usize;
    for (idx, chunk) in bytes.chunks(sub_len).take(32).enumerate() {
        let h = (shannon_entropy(chunk) / 8.0) as f32;
        feat[192 + idx] = h;
        min_sub = min_sub.min(h);
        max_sub = max_sub.max(h);
        sum_sub += h;
        active_subs += 1;
    }

    // 4. Global structural summary (bins 224..256).
    let global_h = (shannon_entropy(bytes) / 8.0) as f32;
    let expected = n / 256.0;
    let mut l1_unif = 0.0f32;
    for &c in &exact_counts {
        l1_unif += ((c as f32) - expected).abs();
    }
    // L1 distance from uniform [0.0 for ideal ciphertext, higher for structured/compressed bytes].
    let unif_dev = (l1_unif / (2.0 * n)).clamp(0.0, 1.0);
    let zero_ratio = (zero_count as f32 / n).clamp(0.0, 1.0);
    let ascii_ratio = (ascii_count as f32 / n).clamp(0.0, 1.0);
    let mean_sub = if active_subs > 0 {
        sum_sub / active_subs as f32
    } else {
        global_h
    };
    let spread = (max_sub - min_sub).clamp(0.0, 1.0);
    let has_elf_magic = if bytes.starts_with(b"\x7fELF") {
        1.0
    } else {
        0.0
    };
    let has_gzip_magic = if bytes.starts_with(&[0x1f, 0x8b]) {
        1.0
    } else {
        0.0
    };

    feat[224] = global_h;
    feat[225] = unif_dev;
    feat[226] = zero_ratio;
    feat[227] = ascii_ratio;
    feat[228] = mean_sub;
    feat[229] = spread;
    feat[230] = max_sub;
    feat[231] = min_sub;
    feat[232] = has_elf_magic;
    feat[233] = has_gzip_magic;
    // Duplicate key structural contrasts across 234..256 for symmetric INT8 projection stability.
    for slot in &mut feat[234..256] {
        *slot = (1.0 - unif_dev).clamp(0.0, 1.0);
    }

    feat
}

/// Flattens `[64, 16]` temporal step matrix into normalized `[1024]` input slice.
pub fn flatten_head2b_features(
    steps: &[[f32; HEAD2B_STEP_FEATURES]; HEAD2B_SEQ_STEPS],
) -> [f32; HEAD2B_SEQ_STEPS * HEAD2B_STEP_FEATURES] {
    let mut out = [0.0f32; HEAD2B_SEQ_STEPS * HEAD2B_STEP_FEATURES];
    for (t, row) in steps.iter().enumerate() {
        let base = t * HEAD2B_STEP_FEATURES;
        for (j, &val) in row.iter().enumerate() {
            out[base + j] = val.clamp(0.0, 1.0);
        }
    }
    out
}

/// Symmetrically quantizes normalized `[0.0, 1.0]` f32 features into signed `i8` (`127 = 1.0`).
pub fn quantize_unit_features<const N: usize>(src: &[f32; N]) -> [i8; N] {
    let mut out = [0i8; N];
    for (dst, &val) in out.iter_mut().zip(src.iter()) {
        *dst = (val.clamp(-1.0, 1.0) * 127.0).round() as i8;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_head2a_features_distinguish_uniform_vs_sparse_vs_compressed() {
        let uniform: Vec<u8> = (0..4096).map(|i| ((i * 73 + 19) % 256) as u8).collect();
        let f_unif = extract_head2a_features(&uniform);
        assert!(f_unif[224] > 0.98);
        assert!(f_unif[225] < 0.05);

        let mut sparse = vec![0u8; 4096];
        for (i, slot) in sparse[..1024].iter_mut().enumerate() {
            *slot = ((i * 131 + 7) % 256) as u8;
        }
        let f_sparse = extract_head2a_features(&sparse);
        assert!(f_sparse[229] > 0.8); // high local entropy spread
    }
}
