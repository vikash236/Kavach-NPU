//! Deterministic Pure-Rust backpropagation trainer and threshold calibrator for Stage-2 MLPs.

use crate::model::{F32Mlp, QuantizedMlp, sigmoid};

/// Hyperparameters for CPU calibration of a Stage-2 verifier model.
#[derive(Debug, Clone, Copy)]
pub struct TrainConfig {
    pub epochs: usize,
    pub learning_rate: f32,
    pub weight_decay: f32,
}

impl Default for TrainConfig {
    fn default() -> Self {
        Self {
            epochs: 90,
            learning_rate: 0.035,
            weight_decay: 1e-4,
        }
    }
}

/// Trains a ReLU MLP using deterministic SGD over `(features, label)` pairs and exports static INT8 weights.
pub fn train_and_quantize(
    dims: &[usize],
    seed: u64,
    train_x: &[Vec<f32>],
    train_y: &[f32],
    cfg: TrainConfig,
) -> Result<(F32Mlp, QuantizedMlp), String> {
    if train_x.is_empty() || train_x.len() != train_y.len() {
        return Err("training batch must be non-empty with equal x/y lengths".into());
    }
    let mut mlp = F32Mlp::new_deterministic(dims, seed)?;
    let n = train_x.len() as f32;
    let num_layers = mlp.layers.len();

    for epoch in 0..cfg.epochs {
        let lr = cfg.learning_rate * (1.0 - 0.5 * (epoch as f32 / cfg.epochs.max(1) as f32));
        let mut grad_w: Vec<Vec<f32>> = mlp
            .layers
            .iter()
            .map(|l| vec![0.0f32; l.weights.len()])
            .collect();
        let mut grad_b: Vec<Vec<f32>> = mlp
            .layers
            .iter()
            .map(|l| vec![0.0f32; l.bias.len()])
            .collect();

        for (x, &y) in train_x.iter().zip(train_y.iter()) {
            // Forward pass keeping activations per layer for backprop.
            let mut acts = Vec::with_capacity(num_layers + 1);
            acts.push(x.clone());
            for (idx, layer) in mlp.layers.iter().enumerate() {
                let is_hidden = idx + 1 < num_layers;
                acts.push(layer.forward(&acts[idx], is_hidden));
            }

            let prob = sigmoid(acts[num_layers][0]);
            let mut delta = vec![prob - y];

            for idx in (0..num_layers).rev() {
                let layer = &mlp.layers[idx];
                let prev_act = &acts[idx];

                for (o, &d_o) in delta.iter().enumerate() {
                    grad_b[idx][o] += d_o;
                    let w_base = o * layer.in_dim;
                    for (i, &a_i) in prev_act.iter().enumerate() {
                        grad_w[idx][w_base + i] += d_o * a_i;
                    }
                }

                if idx > 0 {
                    let mut next_delta = vec![0.0f32; layer.in_dim];
                    for (o, &d_o) in delta.iter().enumerate() {
                        let w_base = o * layer.in_dim;
                        for (i, nd) in next_delta.iter_mut().enumerate().take(layer.in_dim) {
                            *nd += layer.weights[w_base + i] * d_o;
                        }
                    }
                    // ReLU derivative gate cleanly using stored hidden post-activations.
                    for (i, &a_val) in prev_act.iter().enumerate() {
                        if a_val <= 0.0 {
                            next_delta[i] = 0.0;
                        }
                    }
                    delta = next_delta;
                }
            }
        }

        for (idx, layer) in mlp.layers.iter_mut().enumerate() {
            for (w, &gw) in layer.weights.iter_mut().zip(grad_w[idx].iter()) {
                let reg = cfg.weight_decay * (*w);
                *w -= lr * ((gw / n) + reg);
            }
            for (b, &gb) in layer.bias.iter_mut().zip(grad_b[idx].iter()) {
                *b -= lr * (gb / n);
            }
        }
    }

    let quant = mlp.quantize_static_int8(train_x);
    Ok((mlp, quant))
}

/// Chooses the calibration threshold on `DataSplit::Validation` maximizing attack separation
/// while penalizing benign false positives, centering across any tied plateau instead of
/// hugging the `0.20` grid floor.
pub fn calibrate_threshold(scores: &[(f32, bool)]) -> f32 {
    let mut best_score = f32::NEG_INFINITY;
    let mut tied_steps: Vec<u32> = Vec::new();

    for step in 20..=85 {
        let t = (step as f32) / 100.0;
        let mut tp = 0.0f32;
        let mut fp = 0.0f32;
        let mut fn_ = 0.0f32;
        for &(prob, is_mal) in scores {
            let pred = prob >= t;
            match (pred, is_mal) {
                (true, true) => tp += 1.0,
                (true, false) => fp += 1.0,
                (false, true) => fn_ += 1.0,
                (false, false) => {}
            }
        }
        // Favor strict low FPR alongside high attack recall.
        let utility = tp - 3.0 * fp - 1.5 * fn_;
        if utility > best_score + 1e-5 {
            best_score = utility;
            tied_steps.clear();
            tied_steps.push(step);
        } else if (utility - best_score).abs() <= 1e-5 {
            tied_steps.push(step);
        }
    }

    if let (Some(&first), Some(&last)) = (tied_steps.first(), tied_steps.last()) {
        let mid_percent = ((first + last) as f32) * 0.5;
        return (mid_percent.round() / 100.0).clamp(0.20, 0.85);
    }
    0.50
}

#[cfg(test)]
mod tests {
    use super::calibrate_threshold;

    #[test]
    fn test_calibrate_threshold_centers_separable_plateau() {
        let scores = vec![(0.05, false), (0.12, false), (0.88, true), (0.95, true)];
        let thresh = calibrate_threshold(&scores);
        assert!(
            (0.45..=0.60).contains(&thresh),
            "expected centered threshold on separable split, got {thresh}"
        );
    }
}
