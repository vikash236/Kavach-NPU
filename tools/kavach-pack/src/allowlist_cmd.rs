use crate::{load_signing_key, load_verifying_key, parse_arg};
use kavach_core::allowlist::sha256_file_hex;
use kavach_core::{
    AllowlistEntry, AllowlistManifest, ArtifactVersion, PINNED_REFERENCE_KEY_ID,
    current_utc_rfc3339, utc_rfc3339_after_days,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct AllowlistSpecFile {
    pub allowlist_id: String,
    #[serde(default)]
    pub policy_generation: Option<u64>,
    #[serde(default)]
    pub valid_days: Option<u64>,
    #[serde(default)]
    pub key_id: Option<String>,
    pub entries: Vec<AllowlistSpecEntry>,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct AllowlistSpecEntry {
    pub entry_id: String,
    pub product_name: String,
    pub binary_path: String,
    #[serde(default)]
    pub extra_paths: Vec<String>,
}

fn has_flag(args: &[String], flag: &str) -> bool {
    args.iter().any(|a| a == flag)
}

pub(crate) fn build_manifest_from_spec(
    spec: &AllowlistSpecFile,
    key_id_override: Option<&str>,
    generation_override: Option<u64>,
    days_override: Option<u64>,
    now_override: Option<&str>,
) -> Result<(AllowlistManifest, Vec<String>), String> {
    let issued_at = now_override
        .map(ToOwned::to_owned)
        .unwrap_or_else(current_utc_rfc3339);
    let valid_days = days_override.or(spec.valid_days).unwrap_or(90);
    if valid_days == 0 {
        return Err("valid_days must be >= 1".to_string());
    }
    let expires_at = utc_rfc3339_after_days(valid_days);
    let policy_generation = generation_override
        .or(spec.policy_generation)
        .unwrap_or(7);
    let key_id = key_id_override
        .or(spec.key_id.as_deref())
        .unwrap_or(PINNED_REFERENCE_KEY_ID)
        .to_string();

    let mut warnings = Vec::new();
    let mut entries = Vec::with_capacity(spec.entries.len());

    for item in &spec.entries {
        let raw_path = Path::new(&item.binary_path);
        let canonical = fs::canonicalize(raw_path).map_err(|e| {
            format!(
                "entry '{}' failed to resolve '{}': {e}",
                item.entry_id, item.binary_path
            )
        })?;
        let canonical_str = canonical.to_string_lossy().into_owned();
        if canonical != raw_path {
            warnings.push(format!(
                "entry '{}': symlink '{}' -> '{}'",
                item.entry_id, item.binary_path, canonical_str
            ));
        }

        let image_sha256 = sha256_file_hex(&canonical).map_err(|e| {
            format!(
                "entry '{}' failed hashing '{}': {e}",
                item.entry_id, canonical_str
            )
        })?;

        let mut scope_set = BTreeSet::new();
        scope_set.insert(canonical_str);
        for extra in &item.extra_paths {
            let extra_canonical = fs::canonicalize(extra).map_err(|e| {
                format!(
                    "entry '{}' failed to resolve extra path '{}': {e}",
                    item.entry_id, extra
                )
            })?;
            let extra_sha = sha256_file_hex(&extra_canonical).map_err(|e| {
                format!(
                    "entry '{}' failed hashing extra path '{}': {e}",
                    item.entry_id,
                    extra_canonical.display()
                )
            })?;
            if extra_sha != image_sha256 {
                return Err(format!(
                    "entry '{}' extra path '{}' hash {} differs from primary binary hash {}",
                    item.entry_id,
                    extra_canonical.display(),
                    &extra_sha[..16],
                    &image_sha256[..16]
                ));
            }
            scope_set.insert(extra_canonical.to_string_lossy().into_owned());
        }

        entries.push(AllowlistEntry {
            entry_id: item.entry_id.clone(),
            image_sha256,
            authenticode: None,
            product_name: item.product_name.clone(),
            allowed_actions: vec!["suspend_and_alert".to_string()],
            path_scope: scope_set.into_iter().collect(),
            expires_at: expires_at.clone(),
        });
    }

    let mut manifest = AllowlistManifest {
        artifact_version: ArtifactVersion { major: 1, minor: 0 },
        allowlist_id: spec.allowlist_id.clone(),
        issued_at,
        expires_at,
        policy_generation,
        signed_payload_sha256: String::new(),
        key_id,
        entries,
        signature: String::new(),
    };
    let digest = manifest
        .canonical_payload_sha256()
        .map_err(|e| e.to_string())?;
    manifest.signed_payload_sha256 = hex::encode(digest);

    Ok((manifest, warnings))
}

pub(crate) fn check_host_binary_drift(manifest: &AllowlistManifest) -> Vec<String> {
    let mut drift = Vec::new();
    for entry in &manifest.entries {
        if entry.path_scope.is_empty() {
            drift.push(format!("{}: no path_scope to probe", entry.entry_id));
            continue;
        }
        for path in &entry.path_scope {
            match sha256_file_hex(Path::new(path)) {
                Ok(actual) => {
                    if !actual.eq_ignore_ascii_case(&entry.image_sha256) {
                        drift.push(format!(
                            "DRIFT {} ({}): pinned={} actual={}",
                            entry.entry_id,
                            path,
                            &entry.image_sha256[..16],
                            &actual[..16]
                        ));
                    }
                }
                Err(e) => {
                    drift.push(format!("MISSING {} ({}): {e}", entry.entry_id, path));
                }
            }
        }
    }
    drift
}

pub(crate) fn cmd_allowlist_build(args: &[String]) -> Result<(), String> {
    let spec_file =
        parse_arg(args, "--spec").ok_or_else(|| "missing required --spec flag".to_string())?;
    let output_file =
        parse_arg(args, "--output").unwrap_or_else(|| "policy/allowlist.json".to_string());
    let key_file = parse_arg(args, "--key");
    let key_id = parse_arg(args, "--key-id");
    let generation = parse_arg(args, "--generation")
        .map(|s| {
            s.parse::<u64>()
                .map_err(|e| format!("invalid --generation '{s}': {e}"))
        })
        .transpose()?;
    let days = parse_arg(args, "--days")
        .map(|s| {
            s.parse::<u64>()
                .map_err(|e| format!("invalid --days '{s}': {e}"))
        })
        .transpose()?;

    let spec_bytes =
        fs::read(&spec_file).map_err(|e| format!("read spec {spec_file}: {e}"))?;
    let spec: AllowlistSpecFile =
        serde_json::from_slice(&spec_bytes).map_err(|e| format!("parse spec {spec_file}: {e}"))?;

    let (mut manifest, warnings) =
        build_manifest_from_spec(&spec, key_id.as_deref(), generation, days, None)?;
    for w in &warnings {
        eprintln!("Note: {w}");
    }

    if let Some(ref kf) = key_file {
        let signing_key = load_signing_key(kf)?;
        manifest
            .sign_in_place(&signing_key)
            .map_err(|e| e.to_string())?;
        let verifying_key = signing_key.verifying_key();
        let encoded = serde_json::to_vec_pretty(&manifest)
            .map_err(|e| format!("serialize allowlist: {e}"))?;
        AllowlistManifest::parse_and_verify_with_policy(
            &encoded,
            &verifying_key,
            manifest.policy_generation,
            Some(&manifest.key_id),
            &current_utc_rfc3339(),
        )
        .map_err(|e| format!("self-verification failed: {e}"))?;

        if let Some(parent) = Path::new(&output_file).parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)
                .map_err(|e| format!("mkdir {}: {e}", parent.display()))?;
        }
        fs::write(&output_file, &encoded)
            .map_err(|e| format!("write {output_file}: {e}"))?;
        println!(
            "Built and signed allowlist -> {} ({} entries, gen={}, key_id={})",
            output_file,
            manifest.entries.len(),
            manifest.policy_generation,
            manifest.key_id
        );
    } else {
        let encoded = serde_json::to_vec_pretty(&manifest)
            .map_err(|e| format!("serialize allowlist: {e}"))?;
        if let Some(parent) = Path::new(&output_file).parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)
                .map_err(|e| format!("mkdir {}: {e}", parent.display()))?;
        }
        fs::write(&output_file, &encoded)
            .map_err(|e| format!("write {output_file}: {e}"))?;
        println!(
            "Built UNSIGNED allowlist draft -> {} ({} entries, gen={}). Run `kavach-pack allowlist-sign --key <KEY> --allowlist {}` to sign.",
            output_file,
            manifest.entries.len(),
            manifest.policy_generation,
            output_file
        );
    }
    Ok(())
}

pub(crate) fn cmd_allowlist_sign(args: &[String]) -> Result<(), String> {
    let key_file =
        parse_arg(args, "--key").ok_or_else(|| "missing required --key flag".to_string())?;
    let allowlist_file =
        parse_arg(args, "--allowlist").unwrap_or_else(|| "policy/allowlist.json".to_string());
    let key_id_override = parse_arg(args, "--key-id");
    let generation_override = parse_arg(args, "--generation")
        .map(|s| {
            s.parse::<u64>()
                .map_err(|e| format!("invalid --generation '{s}': {e}"))
        })
        .transpose()?;

    let raw = fs::read(&allowlist_file)
        .map_err(|e| format!("read allowlist {allowlist_file}: {e}"))?;
    let mut manifest: AllowlistManifest = serde_json::from_slice(&raw)
        .map_err(|e| format!("parse allowlist {allowlist_file}: {e}"))?;
    if let Some(kid) = key_id_override {
        manifest.key_id = kid;
    }
    if let Some(gen_val) = generation_override {
        manifest.policy_generation = gen_val;
    }

    let signing_key = load_signing_key(&key_file)?;
    manifest
        .sign_in_place(&signing_key)
        .map_err(|e| e.to_string())?;
    let encoded = serde_json::to_vec_pretty(&manifest)
        .map_err(|e| format!("serialize allowlist: {e}"))?;

    AllowlistManifest::parse_and_verify_with_policy(
        &encoded,
        &signing_key.verifying_key(),
        manifest.policy_generation,
        Some(&manifest.key_id),
        &current_utc_rfc3339(),
    )
    .map_err(|e| format!("self-verification failed: {e}"))?;

    fs::write(&allowlist_file, &encoded)
        .map_err(|e| format!("write {allowlist_file}: {e}"))?;
    println!(
        "Signed allowlist -> {} ({} entries, gen={}, key_id={}, sha256={})",
        allowlist_file,
        manifest.entries.len(),
        manifest.policy_generation,
        manifest.key_id,
        &manifest.signed_payload_sha256[..16]
    );
    Ok(())
}

pub(crate) fn cmd_allowlist_verify(args: &[String]) -> Result<(), String> {
    let allowlist_file =
        parse_arg(args, "--allowlist").unwrap_or_else(|| "policy/allowlist.json".to_string());
    let pubkey_file = parse_arg(args, "--pubkey");
    let min_generation = parse_arg(args, "--min-generation")
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(7);
    let check_host = has_flag(args, "--check-host");
    let expected_key_id = if pubkey_file.is_some() {
        parse_arg(args, "--key-id")
    } else {
        Some(parse_arg(args, "--key-id").unwrap_or_else(|| PINNED_REFERENCE_KEY_ID.to_string()))
    };

    let bytes = fs::read(&allowlist_file)
        .map_err(|e| format!("read allowlist {}: {e}", PathBuf::from(&allowlist_file).display()))?;
    let verifying_key = load_verifying_key(pubkey_file.as_deref())?;
    let now_utc = current_utc_rfc3339();
    let manifest = AllowlistManifest::parse_and_verify_with_policy(
        &bytes,
        &verifying_key,
        min_generation,
        expected_key_id.as_deref(),
        &now_utc,
    )
    .map_err(|e| format!("allowlist verification failed: {e}"))?;

    println!("[OK] Allowlist verified successfully:");
    println!("  Allowlist ID:  {}", manifest.allowlist_id);
    println!("  Policy Gen:    {}", manifest.policy_generation);
    println!("  Key ID:        {}", manifest.key_id);
    println!("  Expires At:    {}", manifest.expires_at);
    println!("  Entries:       {}", manifest.entries.len());

    if check_host {
        let drift = check_host_binary_drift(&manifest);
        if drift.is_empty() {
            println!("  Host Drift:    NONE (all pinned paths match disk hashes)");
        } else {
            for item in &drift {
                eprintln!("  [WARN] {item}");
            }
            return Err(format!(
                "host binary drift detected across {} path(s)",
                drift.len()
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;

    #[test]
    fn test_allowlist_build_sign_verify_and_drift_detection() {
        let tmp = std::env::temp_dir().join(format!("kavach_pack_allow_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).expect("mkdir tmp");

        let bin_path = tmp.join("tool-bin");
        fs::write(&bin_path, b"elf-tool-v1").expect("write bin");

        let spec = AllowlistSpecFile {
            allowlist_id: "unit-test-allowlist".into(),
            policy_generation: Some(7),
            valid_days: Some(30),
            key_id: Some("reference-model-2026-c".into()),
            entries: vec![AllowlistSpecEntry {
                entry_id: "tool-bin-v1".into(),
                product_name: "Tool Binary".into(),
                binary_path: bin_path.to_string_lossy().into_owned(),
                extra_paths: vec![],
            }],
        };

        let (mut manifest, _) =
            build_manifest_from_spec(&spec, None, None, None, None).expect("build allowlist");
        let signing = SigningKey::from_bytes(&[0x42u8; 32]);
        manifest.sign_in_place(&signing).expect("sign allowlist");
        let json = serde_json::to_vec_pretty(&manifest).expect("serialize");

        let verified = AllowlistManifest::parse_and_verify_with_policy(
            &json,
            &signing.verifying_key(),
            7,
            Some(PINNED_REFERENCE_KEY_ID),
            &current_utc_rfc3339(),
        )
        .expect("verify allowlist");
        assert!(check_host_binary_drift(&verified).is_empty());

        // Simulate upstream toolchain/package update changing the binary hash on disk.
        fs::write(&bin_path, b"elf-tool-v2").expect("update bin");
        let drift = check_host_binary_drift(&verified);
        assert_eq!(drift.len(), 1);
        assert!(drift[0].contains("DRIFT tool-bin-v1"));

        let _ = fs::remove_dir_all(&tmp);
    }
}
