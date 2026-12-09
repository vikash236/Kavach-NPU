//! Pure-Rust FP32 and symmetric INT8 quantized multi-layer neural models (zero `unsafe`).

use serde::{Deserialize, Serialize};

/// Scalar sigmoid activation clamped cleanly into `[0.0, 1.0]`.
pub fn sigmoid(x: f32) -> f32 {
    let clamped = x.clamp(-20.0, 20.0);
    1.0 / (1.0 + (-clamped).exp())
}

/// Floating-point linear layer used during Stage-2 CPU training and baseline parity checks.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct F32Linear {
    pub in_dim: usize,
    pub out_dim: usize,
    pub weights: Vec<f32>,
    pub bias: Vec<f32>,
}

impl F32Linear {
    /// Initializes deterministic Xavier/He weights using an explicit LCG seed.
    pub fn init_deterministic(in_dim: usize, out_dim: usize, seed: u64) -> Self {
        let scale = (2.0 / (in_dim.max(1) as f32)).sqrt();
        let mut x = seed ^ 0xA24B_AED4_963E_E407;
        let mut weights = Vec::with_capacity(in_dim * out_dim);
        for _ in 0..(in_dim * out_dim) {
            x = x
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            let unit = (((x >> 32) as u32) as f32) / (u32::MAX as f32) * 2.0 - 1.0;
            weights.push(unit * scale);
        }
        Self {
            in_dim,
            out_dim,
            weights,
            bias: vec![0.0; out_dim],
        }
    }

    pub fn mac_count(&self) -> usize {
        self.in_dim * self.out_dim
    }

    pub fn forward(&self, input: &[f32], apply_relu: bool) -> Vec<f32> {
        let mut out = vec![0.0f32; self.out_dim];
        for (o, (row, &b)) in self
            .weights
            .chunks_exact(self.in_dim)
            .zip(self.bias.iter())
            .enumerate()
        {
            let mut acc = b;
            for (&w, &x) in row.iter().zip(input.iter()) {
                acc += w * x;
            }
            out[o] = if apply_relu { acc.max(0.0) } else { acc };
        }
        out
    }
}

/// Symmetric INT8 quantized linear layer (`i8` weights, `i8` activations, `i32` accumulators).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct QuantizedLinear {
    pub in_dim: usize,
    pub out_dim: usize,
    pub weights: Vec<i8>,
    pub bias_i32: Vec<i32>,
    pub input_scale: f32,
    pub weight_scale: f32,
    pub output_scale: f32,
}

impl QuantizedLinear {
    pub fn mac_count(&self) -> usize {
        self.in_dim * self.out_dim
    }

    /// Evaluates one input vector using `i32` multiply-accumulate and optional ReLU requantization.
    pub fn forward_i8(&self, input: &[i8], apply_relu: bool) -> Vec<i8> {
        let mut out = vec![0i8; self.out_dim];
        let dequant = (self.input_scale * self.weight_scale) / self.output_scale.max(1e-8);
        for (o, (row, &b)) in self
            .weights
            .chunks_exact(self.in_dim)
            .zip(self.bias_i32.iter())
            .enumerate()
        {
            let mut acc: i32 = b;
            for (&w, &x) in row.iter().zip(input.iter()) {
                acc += (w as i32) * (x as i32);
            }
            let mut scaled = (acc as f32) * dequant;
            if apply_relu {
                scaled = scaled.max(0.0);
            }
            out[o] = scaled.round().clamp(-127.0, 127.0) as i8;
        }
        out
    }

    /// Evaluates one scalar logit directly in f32 from the final `i32` accumulator.
    pub fn forward_final_logit(&self, input: &[i8]) -> f32 {
        let mut acc: i32 = self.bias_i32.first().copied().unwrap_or(0);
        for (&w, &x) in self.weights.iter().zip(input.iter()) {
            acc += (w as i32) * (x as i32);
        }
        (acc as f32) * (self.input_scale * self.weight_scale)
    }
}

/// Pure-Rust FP32 multi-layer perceptron used for calibration prior to INT8 PTQ export.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct F32Mlp {
    pub dims: Vec<usize>,
    pub layers: Vec<F32Linear>,
}

impl F32Mlp {
    pub fn new_deterministic(dims: &[usize], seed: u64) -> Result<Self, String> {
        if dims.len() < 2 || *dims.last().unwrap_or(&0) != 1 {
            return Err("MLP dims must have at least 2 entries ending with output dim 1".into());
        }
        let mut layers = Vec::with_capacity(dims.len() - 1);
        for (idx, pair) in dims.windows(2).enumerate() {
            layers.push(F32Linear::init_deterministic(
                pair[0],
                pair[1],
                seed.wrapping_add((idx as u64 + 1) * 0x9E37_79B9),
            ));
        }
        Ok(Self {
            dims: dims.to_vec(),
            layers,
        })
    }

    pub fn total_macs(&self) -> usize {
        self.layers.iter().map(F32Linear::mac_count).sum()
    }

    pub fn predict_prob(&self, input: &[f32]) -> f32 {
        let mut act = input.to_vec();
        let last = self.layers.len() - 1;
        for (idx, layer) in self.layers.iter().enumerate() {
            act = layer.forward(&act, idx < last);
        }
        sigmoid(act[0])
    }

    /// Quantizes all layers using static symmetric per-layer weight + activation ranges measured on calibration inputs.
    pub fn quantize_static_int8(&self, calib_inputs: &[Vec<f32>]) -> QuantizedMlp {
        let mut act_scales = vec![1.0f32 / 127.0; self.layers.len()];
        let mut current: Vec<Vec<f32>> = calib_inputs.to_vec();

        for (idx, layer) in self.layers.iter().enumerate() {
            let max_abs = current
                .iter()
                .flat_map(|v| v.iter())
                .fold(0.0f32, |m, &x| m.max(x.abs()));
            act_scales[idx] = (max_abs.max(1e-4)) / 127.0;

            if idx + 1 < self.layers.len() {
                current = current
                    .into_iter()
                    .map(|v| layer.forward(&v, true))
                    .collect();
            }
        }

        let mut q_layers = Vec::with_capacity(self.layers.len());
        for (idx, layer) in self.layers.iter().enumerate() {
            let in_scale = act_scales[idx];
            let max_w = layer
                .weights
                .iter()
                .fold(0.0f32, |m, &w| m.max(w.abs()))
                .max(1e-6);
            let weight_scale = max_w / 127.0;

            let q_weights: Vec<i8> = layer
                .weights
                .iter()
                .map(|&w| (w / weight_scale).round().clamp(-127.0, 127.0) as i8)
                .collect();

            let prod_scale = (in_scale * weight_scale).max(1e-12);
            let bias_i32: Vec<i32> = layer
                .bias
                .iter()
                .map(|&b| {
                    (b / prod_scale)
                        .round()
                        .clamp(-1_000_000_000.0, 1_000_000_000.0) as i32
                })
                .collect();

            let output_scale = if idx + 1 < act_scales.len() {
                act_scales[idx + 1]
            } else {
                1.0 / 127.0
            };

            q_layers.push(QuantizedLinear {
                in_dim: layer.in_dim,
                out_dim: layer.out_dim,
                weights: q_weights,
                bias_i32,
                input_scale: in_scale,
                weight_scale,
                output_scale,
            });
        }

        QuantizedMlp {
            dims: self.dims.clone(),
            layers: q_layers,
        }
    }
}

/// Static symmetric INT8 quantized Stage-2 classifier executable on CPU with zero `unsafe`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct QuantizedMlp {
    pub dims: Vec<usize>,
    pub layers: Vec<QuantizedLinear>,
}

impl QuantizedMlp {
    pub fn total_macs(&self) -> usize {
        self.layers.iter().map(QuantizedLinear::mac_count).sum()
    }

    pub fn input_dim(&self) -> usize {
        self.dims.first().copied().unwrap_or(0)
    }

    pub fn input_scale(&self) -> f32 {
        self.layers
            .first()
            .map(|l| l.input_scale)
            .unwrap_or(1.0 / 127.0)
    }

    pub fn quantize_input(&self, input: &[f32]) -> Vec<i8> {
        let scale = self.input_scale().max(1e-8);
        input
            .iter()
            .map(|&x| (x / scale).round().clamp(-127.0, 127.0) as i8)
            .collect()
    }

    pub fn predict_i8(&self, input_q: &[i8]) -> f32 {
        let mut act = input_q.to_vec();
        let last = self.layers.len() - 1;
        for (idx, layer) in self.layers.iter().enumerate() {
            if idx < last {
                act = layer.forward_i8(&act, true);
            } else {
                return sigmoid(layer.forward_final_logit(&act));
            }
        }
        0.5
    }

    pub fn predict_prob(&self, input: &[f32]) -> f32 {
        let q = self.quantize_input(input);
        self.predict_i8(&q)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_quantized_mlp_parity_and_mac_accounting() {
        let mlp = F32Mlp::new_deterministic(&[16, 32, 1], 42).expect("build mlp");
        assert_eq!(mlp.total_macs(), 16 * 32 + 32);

        let calib: Vec<Vec<f32>> = (0..12)
            .map(|k| (0..16).map(|j| ((k + j) as f32) / 32.0).collect())
            .collect();
        let q = mlp.quantize_static_int8(&calib);
        assert_eq!(q.total_macs(), mlp.total_macs());

        for sample in &calib {
            let p_f32 = mlp.predict_prob(sample);
            let p_i8 = q.predict_prob(sample);
            assert!(
                (p_f32 - p_i8).abs() < 0.03,
                "fp32={p_f32} vs int8={p_i8} exceeded tolerance"
            );
        }
    }
}
