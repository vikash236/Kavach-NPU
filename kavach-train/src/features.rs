//! Deterministic Stage-2 feature extractors re-exported from `kavach_core::stage2` (zero duplication).

pub use kavach_core::stage2::{
    HEAD2A_FEATURE_DIM, extract_head2a_features, flatten_head2b_features, quantize_unit_features,
};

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
