//! ADR 001 & ADR 013 dataset contracts, host-split validation, and local benign/synthetic corpus loaders.

use crate::capture::CapturedHostTelemetryV1;
use crate::features::{HEAD2A_FEATURE_DIM, extract_head2a_features};
use crate::phase3_lab::Phase3LabCorpusV1;
use kavach_tripwire::entropy::shannon_entropy;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::Read;
use std::path::Path;

/// Block size in bytes consumed by Head 2A (matches Tripwire 4 KiB pages).
pub const HEAD2A_BLOCK_BYTES: usize = 4096;

/// Sequence steps × features consumed by Head 2B.
pub const HEAD2B_SEQ_STEPS: usize = 64;
pub const HEAD2B_STEP_FEATURES: usize = 16;

/// Explicit data provenance distinguishing host benign artifacts, isolated lab captures, and synthetic simulations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SampleProvenance {
    /// Non-secret local host workload bytes (ELF binaries, archives, source code, object artifacts).
    HostBenignWorkload,
    /// Real fanotify / eBPF tcp_probe telemetry captured from isolated lab containers (Phase 3A+).
    IsolatedLabCapture,
    /// Deterministic controlled simulation of high-entropy encryption, sparse striping, or C2 rhythms.
    ControlledSyntheticAttack,
    /// Controlled synthetic benign workload fallback when host filesystem samples are unavailable.
    ControlledSyntheticBenign,
}

/// Chronological / host-separated dataset partition.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DataSplit {
    Train,
    Validation,
    Test,
}

/// Single labeled 4 KiB payload sample for Head 2A calibration and evaluation.
#[derive(Debug, Clone)]
pub struct ByteSample {
    pub sample_id: String,
    pub source_group: String,
    pub split: DataSplit,
    pub provenance: SampleProvenance,
    pub is_malicious: bool,
    pub is_benign_high_entropy: bool,
    pub bytes: Vec<u8>,
    pub raw_shannon_entropy: f64,
    pub precomputed_features: Option<[f32; HEAD2A_FEATURE_DIM]>,
}

impl ByteSample {
    pub fn from_bytes(
        sample_id: String,
        source_group: String,
        split: DataSplit,
        provenance: SampleProvenance,
        is_malicious: bool,
        is_benign_high_entropy: bool,
        bytes: Vec<u8>,
    ) -> Self {
        let raw_shannon_entropy = shannon_entropy(&bytes);
        Self {
            sample_id,
            source_group,
            split,
            provenance,
            is_malicious,
            is_benign_high_entropy,
            bytes,
            raw_shannon_entropy,
            precomputed_features: None,
        }
    }

    pub fn head2a_features(&self) -> [f32; HEAD2A_FEATURE_DIM] {
        self.precomputed_features
            .unwrap_or_else(|| extract_head2a_features(&self.bytes))
    }
}

/// Single labeled `[64, 16]` behavioral window sample for Head 2B calibration and evaluation.
#[derive(Debug, Clone)]
pub struct TemporalSample {
    pub sample_id: String,
    pub source_group: String,
    pub split: DataSplit,
    pub provenance: SampleProvenance,
    pub is_malicious: bool,
    pub steps: [[f32; HEAD2B_STEP_FEATURES]; HEAD2B_SEQ_STEPS],
}

/// Canonical ADR-001 dataset manifest emitted alongside training runs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DatasetManifestV1 {
    pub schema_version: String,
    pub dataset_id: String,
    pub feature_schemas: Vec<String>,
    pub train_count: usize,
    pub validation_count: usize,
    pub test_count: usize,
    pub host_benign_count: usize,
    pub lab_benign_count: usize,
    pub lab_attack_count: usize,
    pub synthetic_benign_count: usize,
    pub synthetic_attack_count: usize,
    pub benign_source_groups: Vec<String>,
    pub attack_source_groups: Vec<String>,
    pub contains_synthetic_attacks: bool,
    pub manifest_sha256: String,
}

fn load_json_dataset_if_present<T: serde::de::DeserializeOwned>(filename: &str) -> Option<T> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("datasets")
        .join(filename);
    let raw = std::fs::read_to_string(path).ok()?;
    serde_json::from_str::<T>(&raw).ok()
}

fn load_captured_telemetry_if_present() -> Option<CapturedHostTelemetryV1> {
    load_json_dataset_if_present("host-telemetry-v1.json")
}

pub(crate) fn load_phase3_lab_corpus_if_present() -> Option<Phase3LabCorpusV1> {
    load_json_dataset_if_present("phase3-lab-traces-v1.json")
}

/// Validates that no `source_group` appears in more than one split (prevents train/test leakage).
pub fn validate_no_source_leakage<'a>(
    items: impl Iterator<Item = (&'a str, DataSplit)>,
) -> Result<(), String> {
    let mut seen: HashMap<&'a str, DataSplit> = HashMap::new();
    for (group, split) in items {
        if let Some(&prev) = seen.get(group)
            && prev != split
        {
            return Err(format!(
                "source_group '{group}' leaks across splits ({prev:?} vs {split:?})"
            ));
        }
        seen.insert(group, split);
    }
    Ok(())
}

fn read_sample_windows(path: &Path, max_windows: usize) -> Vec<Vec<u8>> {
    let Ok(mut f) = File::open(path) else {
        return Vec::new();
    };
    let mut windows = Vec::new();
    for _ in 0..max_windows {
        let mut buf = vec![0u8; HEAD2A_BLOCK_BYTES];
        let mut read_total = 0;
        while read_total < HEAD2A_BLOCK_BYTES {
            match f.read(&mut buf[read_total..]) {
                Ok(0) => break,
                Ok(n) => read_total += n,
                Err(_) => return windows,
            }
        }
        if read_total < 512 {
            break;
        }
        buf.truncate(HEAD2A_BLOCK_BYTES);
        windows.push(buf);
    }
    windows
}

fn split_order(idx: usize) -> DataSplit {
    match idx % 3 {
        0 => DataSplit::Train,
        1 => DataSplit::Validation,
        _ => DataSplit::Test,
    }
}

fn deterministic_prng_bytes(seed: u64, len: usize) -> Vec<u8> {
    let mut x = seed ^ 0x9E37_79B9_7F4A_7C15;
    let mut out = Vec::with_capacity(len);
    for _ in 0..len {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        out.push((x >> 24) as u8);
    }
    out
}

fn make_sparse_ransom_block(seed: u64, fill_low: u8) -> Vec<u8> {
    // Alternates high-entropy encrypted stripes (2 KiB) with structured plaintext/zero regions (2 KiB),
    // modeling intermittent ransomware such as LockBit/BlackCat.
    let mut out = vec![fill_low; HEAD2A_BLOCK_BYTES];
    let enc = deterministic_prng_bytes(seed, 2048);
    out[..1024].copy_from_slice(&enc[..1024]);
    out[2048..3072].copy_from_slice(&enc[1024..2048]);
    out
}

fn make_pseudo_compressed_archive(seed: u64) -> Vec<u8> {
    // Structured archive header + skewed byte distribution (zlib/gzip header + Huffman-like bias)
    // that reaches ~7.5-7.9 entropy cleanly while remaining distinguishable from uniform keystream.
    let mut x = seed ^ 0xA5A5_5A5A_1234_5678;
    let mut out = Vec::with_capacity(HEAD2A_BLOCK_BYTES);
    out.extend_from_slice(&[0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00]);
    while out.len() < HEAD2A_BLOCK_BYTES {
        x = x.wrapping_mul(6364136223846793005).wrapping_add(1);
        let b = ((x >> 32) as u8) & 0x7F;
        let mapped = if (x & 3) == 0 {
            b.wrapping_add(0x80)
        } else {
            b
        };
        out.push(mapped);
        if (x & 0x1F) == 0 && out.len() + 2 <= HEAD2A_BLOCK_BYTES {
            out.push(0x00);
        }
    }
    out
}

/// Builds a host-split Head 2A dataset mixing local benign artifacts (including high-entropy compressed/ELF)
/// with controlled synthetic ransomware encryption and sparse-striping samples.
pub fn build_head2a_dataset() -> Result<(Vec<ByteSample>, DatasetManifestV1), String> {
    let mut samples = Vec::new();

    // 1. Host Benign Artifacts (partitioned strictly by artifact path = distinct source_group)
    let host_sources: [(&str, &str, bool, DataSplit); 9] = [
        ("host:bash-elf", "/usr/bin/bash", true, DataSplit::Train),
        ("host:git-elf", "/usr/bin/git", true, DataSplit::Validation),
        ("host:cargo-elf", "/usr/bin/ls", true, DataSplit::Test),
        (
            "host:libc-so",
            "/usr/lib/x86_64-linux-gnu/libc.so.6",
            true,
            DataSplit::Train,
        ),
        (
            "host:libzstd-so",
            "/usr/lib/x86_64-linux-gnu/libzstd.so.1",
            true,
            DataSplit::Test,
        ),
        (
            "host:docs-man1",
            "/usr/share/man/man1/ls.1.gz",
            true,
            DataSplit::Train,
        ),
        (
            "host:docs-man2",
            "/usr/share/man/man1/grep.1.gz",
            true,
            DataSplit::Validation,
        ),
        (
            "host:docs-man3",
            "/usr/share/man/man1/tar.1.gz",
            true,
            DataSplit::Test,
        ),
        ("host:cargo-toml", "Cargo.toml", false, DataSplit::Test),
    ];

    for (idx, (group, path_str, high_ent, split)) in host_sources.iter().enumerate() {
        let windows = read_sample_windows(Path::new(path_str), 8);
        if windows.is_empty() {
            // Deterministic benign fallback only if a host binary is absent in container/CI.
            for k in 0..4 {
                let bytes = if *high_ent {
                    make_pseudo_compressed_archive(((idx as u64) << 16) + k as u64 + 1)
                } else {
                    b"fn kavach_benign_text_payload() { let x = 42; }\n"
                        .iter()
                        .copied()
                        .cycle()
                        .take(HEAD2A_BLOCK_BYTES)
                        .collect()
                };
                samples.push(ByteSample::from_bytes(
                    format!("{group}-fallback-{k}"),
                    (*group).to_string(),
                    *split,
                    SampleProvenance::ControlledSyntheticBenign,
                    false,
                    *high_ent,
                    bytes,
                ));
            }
        } else {
            for (k, bytes) in windows.into_iter().enumerate() {
                samples.push(ByteSample::from_bytes(
                    format!("{group}-{k}"),
                    (*group).to_string(),
                    *split,
                    SampleProvenance::HostBenignWorkload,
                    false,
                    *high_ent,
                    bytes,
                ));
            }
        }
    }

    // Ingest captured host Linux telemetry descriptors if `datasets/host-telemetry-v1.json` exists.
    if let Some(captured) = load_captured_telemetry_if_present() {
        for s in captured.head2a_samples {
            if s.features.len() == HEAD2A_FEATURE_DIM {
                let mut arr = [0.0f32; HEAD2A_FEATURE_DIM];
                arr.copy_from_slice(&s.features);
                samples.push(ByteSample {
                    sample_id: s.sample_id,
                    source_group: s.source_group,
                    split: s.split,
                    provenance: SampleProvenance::HostBenignWorkload,
                    is_malicious: false,
                    is_benign_high_entropy: s.is_benign_high_entropy,
                    bytes: Vec::new(),
                    raw_shannon_entropy: s.raw_shannon_entropy,
                    precomputed_features: Some(arr),
                });
            }
        }
    }

    // Ingest Phase 3A isolated real fanotify captures (`datasets/phase3-lab-traces-v1.json`)
    // covering full/sparse/slow encryption and real gzip archives keyed by session_id.
    if let Some(phase3) = load_phase3_lab_corpus_if_present() {
        for s in phase3.head2a_samples {
            if s.features.len() == HEAD2A_FEATURE_DIM {
                let mut arr = [0.0f32; HEAD2A_FEATURE_DIM];
                arr.copy_from_slice(&s.features);
                samples.push(ByteSample {
                    sample_id: s.sample_id,
                    source_group: s.session_id,
                    split: s.split,
                    provenance: SampleProvenance::IsolatedLabCapture,
                    is_malicious: s.is_malicious,
                    is_benign_high_entropy: s.is_benign_high_entropy,
                    bytes: Vec::new(),
                    raw_shannon_entropy: s.raw_shannon_entropy,
                    precomputed_features: Some(arr),
                });
            }
        }
    }

    // Add structured pseudo-compressed benign archive groups across all 3 splits to ensure strong
    // benign high-entropy representation even when /usr/share/man/*.gz differs across distros.
    for grp_idx in 0..6 {
        let split = split_order(grp_idx);
        let group = format!("synth:benign-archive-{grp_idx}");
        for k in 0..6 {
            samples.push(ByteSample::from_bytes(
                format!("{group}-{k}"),
                group.clone(),
                split,
                SampleProvenance::ControlledSyntheticBenign,
                false,
                true,
                make_pseudo_compressed_archive(0xBEEF_0000 + (grp_idx as u64) * 100 + k as u64),
            ));
        }
    }

    // 2. Controlled Synthetic Attack Samples (strictly separate source_groups per split)
    for grp_idx in 0..9 {
        let split = split_order(grp_idx);
        let group = format!("synth:ransom-uniform-{grp_idx}");
        for k in 0..6 {
            samples.push(ByteSample::from_bytes(
                format!("{group}-{k}"),
                group.clone(),
                split,
                SampleProvenance::ControlledSyntheticAttack,
                true,
                false,
                deterministic_prng_bytes(
                    0xCAFE_0000 + (grp_idx as u64) * 100 + k as u64,
                    HEAD2A_BLOCK_BYTES,
                ),
            ));
        }
    }
    for grp_idx in 0..6 {
        let split = split_order(grp_idx);
        let group = format!("synth:ransom-sparse-{grp_idx}");
        for k in 0..6 {
            let fill = if k % 2 == 0 { 0x00 } else { b'A' };
            samples.push(ByteSample::from_bytes(
                format!("{group}-{k}"),
                group.clone(),
                split,
                SampleProvenance::ControlledSyntheticAttack,
                true,
                false,
                make_sparse_ransom_block(0xDEAD_0000 + (grp_idx as u64) * 100 + k as u64, fill),
            ));
        }
    }

    validate_no_source_leakage(samples.iter().map(|s| (s.source_group.as_str(), s.split)))?;

    let manifest = summarize_head2a_manifest(&samples)?;
    Ok((samples, manifest))
}

/// Builds a host-split Head 2B temporal `[64, 16]` dataset distinguishing steady/burst benign telemetry
/// from periodic low-jitter C2 beaconing + anomalous staging/auth sequences.
pub fn build_head2b_dataset() -> Result<Vec<TemporalSample>, String> {
    let mut samples = Vec::new();
    for grp_idx in 0..9 {
        let split = split_order(grp_idx);
        let group_b = format!("synth:benign-flow-{grp_idx}");
        let group_a = format!("synth:c2-beacon-{grp_idx}");
        for k in 0..8 {
            let seed = (grp_idx as u64) * 97 + k as u64 + 1;
            let mut benign_steps = [[0.0f32; HEAD2B_STEP_FEATURES]; HEAD2B_SEQ_STEPS];
            let mut attack_steps = [[0.0f32; HEAD2B_STEP_FEATURES]; HEAD2B_SEQ_STEPS];
            for t in 0..HEAD2B_SEQ_STEPS {
                let jitter = (((seed.wrapping_mul(31) + t as u64 * 17) % 100) as f32) / 100.0;
                // Benign interactive traffic: higher delta jitter, balanced inbound, zero staging flags.
                benign_steps[t][0] = 0.05 + jitter * 0.90;
                benign_steps[t][1] = 0.35 + jitter * 0.50;
                benign_steps[t][2] = 0.55; // inbound packets present
                benign_steps[t][3] = 0.45;
                benign_steps[t][4] = (t % 7 == 0) as u8 as f32 * 0.1;

                // C2 Beacon + Staging: very regular delta (~0.02 jitter), outbound-dominant small frames.
                attack_steps[t][0] = 0.30 + (jitter - 0.5) * 0.03;
                attack_steps[t][1] = 0.02 + jitter * 0.02;
                attack_steps[t][2] = 0.15;
                attack_steps[t][3] = 0.85;
                attack_steps[t][4] = if t >= 56 { 0.9 } else { 0.2 };
                attack_steps[t][5] = 0.8;
            }
            samples.push(TemporalSample {
                sample_id: format!("{group_b}-{k}"),
                source_group: group_b.clone(),
                split,
                provenance: SampleProvenance::ControlledSyntheticBenign,
                is_malicious: false,
                steps: benign_steps,
            });
            samples.push(TemporalSample {
                sample_id: format!("{group_a}-{k}"),
                source_group: group_a.clone(),
                split,
                provenance: SampleProvenance::ControlledSyntheticAttack,
                is_malicious: true,
                steps: attack_steps,
            });

            // Benign slow-periodic port-443 polling / LSP telemetry (`language_server`, IDE RPC)
            // matching runtime `Stage2FlowHistory` features (`row[2]=0.15, row[3]=0.85, row[5]=0.8`).
            let group_lsp = format!("benign:port443-lsp-poll-{grp_idx}");
            let mut lsp_steps = [[0.0f32; HEAD2B_STEP_FEATURES]; HEAD2B_SEQ_STEPS];
            let mut recent_dt_lsp = [0.40f32; 4];
            for (t, row) in lsp_steps.iter_mut().enumerate() {
                let phase = ((seed.wrapping_mul(41) + t as u64 * 29) % 100) as f32 / 100.0;
                let dt_s = 0.25 + phase * 1.45;
                recent_dt_lsp[t % 4] = dt_s;
                let mean = recent_dt_lsp.iter().sum::<f32>() / 4.0;
                let var = recent_dt_lsp
                    .iter()
                    .map(|x| (x - mean) * (x - mean))
                    .sum::<f32>()
                    / 4.0;
                let cv = (var.sqrt() / mean.max(1e-4)).clamp(0.14, 0.44);
                row[0] = (dt_s / 2.0).clamp(0.0, 1.0);
                row[1] = cv;
                row[2] = 0.15;
                row[3] = 0.85;
                row[4] = 0.05 + (((t * 19 + k * 7) % 45) as f32) / 100.0;
                row[5] = 0.8;
            }
            samples.push(TemporalSample {
                sample_id: format!("{group_lsp}-{k}"),
                source_group: group_lsp,
                split,
                provenance: SampleProvenance::ControlledSyntheticBenign,
                is_malicious: false,
                steps: lsp_steps,
            });

            // Benign steady HTTP/2 keepalive / background TLS ping flows on port 443.
            let group_ka = format!("benign:port443-http2-keepalive-{grp_idx}");
            let mut ka_steps = [[0.0f32; HEAD2B_STEP_FEATURES]; HEAD2B_SEQ_STEPS];
            let mut recent_dt_ka = [1.20f32; 4];
            for (t, row) in ka_steps.iter_mut().enumerate() {
                let wobble = ((seed.wrapping_mul(17) + t as u64 * 23) % 100) as f32 / 100.0;
                let dt_s = 0.80 + wobble * 1.10;
                recent_dt_ka[t % 4] = dt_s;
                let mean = recent_dt_ka.iter().sum::<f32>() / 4.0;
                let var = recent_dt_ka
                    .iter()
                    .map(|x| (x - mean) * (x - mean))
                    .sum::<f32>()
                    / 4.0;
                let cv = (var.sqrt() / mean.max(1e-4)).clamp(0.10, 0.36);
                row[0] = (dt_s / 2.0).clamp(0.0, 1.0);
                row[1] = cv;
                row[2] = 0.15;
                row[3] = 0.85;
                row[4] = 0.03 + (((t * 11 + k * 3) % 12) as f32) / 100.0;
                row[5] = 0.8;
            }
            samples.push(TemporalSample {
                sample_id: format!("{group_ka}-{k}"),
                source_group: group_ka,
                split,
                provenance: SampleProvenance::ControlledSyntheticBenign,
                is_malicious: false,
                steps: ka_steps,
            });
        }
    }
    // Ingest captured host Linux temporal windows (journald + TCP loopback bursts) if present.
    if let Some(captured) = load_captured_telemetry_if_present() {
        for s in captured.head2b_samples {
            if s.steps.len() == HEAD2B_SEQ_STEPS {
                let mut steps = [[0.0f32; HEAD2B_STEP_FEATURES]; HEAD2B_SEQ_STEPS];
                steps.copy_from_slice(&s.steps);
                samples.push(TemporalSample {
                    sample_id: s.sample_id,
                    source_group: s.source_group,
                    split: s.split,
                    provenance: SampleProvenance::HostBenignWorkload,
                    is_malicious: false,
                    steps,
                });
            }
        }
    }
    // Ingest Phase 3A isolated `raw_tp/tcp_probe` captures (`datasets/phase3-lab-traces-v1.json`)
    // covering real C1/C2/C3 sockets and B-NET HTTP/2 keepalive, LSP poll, and TLS bursts.
    if let Some(phase3) = load_phase3_lab_corpus_if_present() {
        for s in phase3.head2b_samples {
            if s.steps.len() == HEAD2B_SEQ_STEPS {
                let mut steps = [[0.0f32; HEAD2B_STEP_FEATURES]; HEAD2B_SEQ_STEPS];
                steps.copy_from_slice(&s.steps);
                samples.push(TemporalSample {
                    sample_id: s.sample_id,
                    source_group: s.session_id,
                    split: s.split,
                    provenance: SampleProvenance::IsolatedLabCapture,
                    is_malicious: s.is_malicious,
                    steps,
                });
            }
        }
    }
    validate_no_source_leakage(samples.iter().map(|s| (s.source_group.as_str(), s.split)))?;
    Ok(samples)
}

fn summarize_head2a_manifest(samples: &[ByteSample]) -> Result<DatasetManifestV1, String> {
    let mut train_count = 0usize;
    let mut validation_count = 0usize;
    let mut test_count = 0usize;
    let mut host_benign_count = 0usize;
    let mut lab_benign_count = 0usize;
    let mut lab_attack_count = 0usize;
    let mut synthetic_benign_count = 0usize;
    let mut synthetic_attack_count = 0usize;
    let mut benign_groups = HashSet::new();
    let mut attack_groups = HashSet::new();

    for s in samples {
        match s.split {
            DataSplit::Train => train_count += 1,
            DataSplit::Validation => validation_count += 1,
            DataSplit::Test => test_count += 1,
        }
        match s.provenance {
            SampleProvenance::HostBenignWorkload => host_benign_count += 1,
            SampleProvenance::IsolatedLabCapture => {
                if s.is_malicious {
                    lab_attack_count += 1;
                } else {
                    lab_benign_count += 1;
                }
            }
            SampleProvenance::ControlledSyntheticBenign => synthetic_benign_count += 1,
            SampleProvenance::ControlledSyntheticAttack => synthetic_attack_count += 1,
        }
        if s.is_malicious {
            attack_groups.insert(s.source_group.clone());
        } else {
            benign_groups.insert(s.source_group.clone());
        }
    }

    let mut benign_vec: Vec<String> = benign_groups.into_iter().collect();
    benign_vec.sort();
    let mut attack_vec: Vec<String> = attack_groups.into_iter().collect();
    attack_vec.sort();

    let mut manifest = DatasetManifestV1 {
        schema_version: "kavach-dataset-v1".to_string(),
        dataset_id: "stage2-host-split-2026q4".to_string(),
        feature_schemas: vec![
            "head2a-byte-256-v1".to_string(),
            "head2b-seq-64x16-v1".to_string(),
        ],
        train_count,
        validation_count,
        test_count,
        host_benign_count,
        lab_benign_count,
        lab_attack_count,
        synthetic_benign_count,
        synthetic_attack_count,
        benign_source_groups: benign_vec,
        attack_source_groups: attack_vec,
        contains_synthetic_attacks: true,
        manifest_sha256: String::new(),
    };

    let raw = serde_json::to_vec(&manifest)
        .map_err(|e| format!("failed serializing dataset manifest: {e}"))?;
    manifest.manifest_sha256 = hex::encode(Sha256::digest(raw));
    Ok(manifest)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_leakage_validator_rejects_cross_split_group() {
        let ok = validate_no_source_leakage(
            [("g1", DataSplit::Train), ("g2", DataSplit::Test)].into_iter(),
        );
        assert!(ok.is_ok());

        let bad = validate_no_source_leakage(
            [("g1", DataSplit::Train), ("g1", DataSplit::Test)].into_iter(),
        );
        assert!(bad.is_err());
    }

    #[test]
    fn test_datasets_build_without_source_leakage() {
        let (h2a, manifest) = build_head2a_dataset().expect("build head2a dataset");
        assert!(manifest.train_count > 0);
        assert!(manifest.validation_count > 0);
        assert!(manifest.test_count > 0);
        assert_eq!(manifest.manifest_sha256.len(), 64);
        assert!(
            h2a.iter()
                .any(|s| s.is_benign_high_entropy && !s.is_malicious)
        );
        assert!(h2a.iter().any(|s| s.is_malicious));

        let h2b = build_head2b_dataset().expect("build head2b dataset");
        assert!(!h2b.is_empty());

        if let Some(phase3) = load_phase3_lab_corpus_if_present() {
            let expected_2a_lab_benign = phase3
                .head2a_samples
                .iter()
                .filter(|s| !s.is_malicious)
                .count();
            let expected_2a_lab_attack = phase3
                .head2a_samples
                .iter()
                .filter(|s| s.is_malicious)
                .count();
            assert_eq!(manifest.lab_benign_count, expected_2a_lab_benign);
            assert_eq!(manifest.lab_attack_count, expected_2a_lab_attack);
            assert!(
                h2a.iter()
                    .filter(|s| s.provenance == SampleProvenance::ControlledSyntheticAttack)
                    .all(|s| !s.source_group.starts_with("phase3-")),
                "Phase 3A captures must not be tagged ControlledSyntheticAttack"
            );

            let h2b_lab_benign = h2b
                .iter()
                .filter(|s| s.provenance == SampleProvenance::IsolatedLabCapture && !s.is_malicious)
                .count();
            let h2b_lab_attack = h2b
                .iter()
                .filter(|s| s.provenance == SampleProvenance::IsolatedLabCapture && s.is_malicious)
                .count();
            assert_eq!(h2b_lab_benign + h2b_lab_attack, phase3.head2b_samples.len());
            assert!(
                h2b.iter()
                    .filter(|s| s.provenance == SampleProvenance::HostBenignWorkload)
                    .all(|s| !s.source_group.starts_with("phase3-")),
                "Phase 3A captures must not be tagged HostBenignWorkload"
            );
        }
    }
}
