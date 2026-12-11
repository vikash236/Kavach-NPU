//! Privileged Linux enforcement broker binary (`kavach-broker`) per ADR 012.

#[cfg(target_os = "linux")]
fn now_unix_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

#[cfg(target_os = "linux")]
fn resolve_suspend_ttl_seconds(args: &[String], config_default: u32) -> Result<u32, String> {
    let Some(raw_ttl) = args
        .windows(2)
        .find(|w| w[0] == "--suspend-ttl-secs")
        .map(|w| &w[1])
    else {
        return Ok(config_default);
    };
    let parsed = raw_ttl
        .parse::<u32>()
        .map_err(|e| format!("invalid --suspend-ttl-secs '{raw_ttl}': {e}"))?;
    if !(10..=86_400).contains(&parsed) {
        return Err(format!(
            "--suspend-ttl-secs ({parsed}) must be between 10 and 86400 seconds"
        ));
    }
    Ok(parsed)
}

#[cfg(target_os = "linux")]
fn resolve_allowed_uid(args: &[String]) -> Result<u32, String> {
    if let Some(raw_uid) = args
        .windows(2)
        .find(|w| w[0] == "--allow-uid")
        .map(|w| &w[1])
    {
        return raw_uid
            .parse::<u32>()
            .map_err(|e| format!("invalid --allow-uid '{raw_uid}': {e}"));
    }
    if let Some(username) = args
        .windows(2)
        .find(|w| w[0] == "--allow-user")
        .map(|w| &w[1])
    {
        return nix::unistd::User::from_name(username)
            .map_err(|e| format!("failed to look up --allow-user '{username}': {e}"))?
            .map(|u| u.uid.as_raw())
            .ok_or_else(|| format!("--allow-user '{username}' does not exist"));
    }
    if nix::unistd::Uid::current().is_root() {
        return nix::unistd::User::from_name("kavach")
            .map_err(|e| format!("failed to look up default 'kavach' user: {e}"))?
            .map(|u| u.uid.as_raw())
            .ok_or_else(|| {
                "running as root without --allow-uid/--allow-user and user 'kavach' does not exist"
                    .to_string()
            });
    }
    Ok(nix::unistd::Uid::current().as_raw())
}

#[cfg(target_os = "linux")]
fn load_verified_allowlist(
    path: &std::path::Path,
    required_generation: u64,
    explicit_path: bool,
) -> Result<Option<kavach_core::AllowlistManifest>, String> {
    if !path.exists() {
        if explicit_path {
            return Err(format!("allowlist not found at {}", path.display()));
        }
        return Ok(None);
    }
    let bytes = std::fs::read(path)
        .map_err(|e| format!("failed reading allowlist {}: {e}", path.display()))?;
    let verifying_key = kavach_core::pinned_reference_verifying_key();
    let now_utc = kavach_core::current_utc_rfc3339();
    let manifest = kavach_core::AllowlistManifest::parse_and_verify_with_policy(
        &bytes,
        &verifying_key,
        required_generation,
        Some(kavach_core::PINNED_REFERENCE_KEY_ID),
        &now_utc,
    )
    .map_err(|e| format!("allowlist verification failed ({}): {e}", path.display()))?;
    Ok(Some(manifest))
}

#[cfg(all(target_os = "linux", feature = "active-containment"))]
fn thaw_pid(pid: u32, expected_ticks: Option<u64>) -> Result<(), String> {
    use kavach_broker::sys_containment::{containment_exec::VerifiedPidFd, read_proc_starttime};
    let ticks = match expected_ticks {
        Some(t) => t,
        None => read_proc_starttime(pid)?,
    };
    let pfd = VerifiedPidFd::open_verified(pid, ticks)?;
    pfd.send_signal(libc::SIGCONT)
}

#[cfg(all(target_os = "linux", not(feature = "active-containment")))]
fn thaw_pid(_pid: u32, _expected_ticks: Option<u64>) -> Result<(), String> {
    Err("active-containment feature is not compiled into kavach-broker".to_string())
}

#[cfg(target_os = "linux")]
fn run_broker() {
    use kavach_broker::nftables::{
        apply_nft_script, render_init_table_script, render_teardown_table_script,
    };
    use kavach_broker::policy::LinuxBrokerPolicy;
    use kavach_broker::server::{DEFAULT_BROKER_SOCKET_PATH, LinuxBrokerServer};
    use kavach_core::config::KavachConfig;
    use kavach_core::npu::{NpuSession, NpuState};
    use std::path::PathBuf;
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };

    let args: Vec<String> = std::env::args().collect();
    if args.get(1).map(String::as_str) == Some("status") {
        println!(
            "kavach-broker active-containment={}",
            cfg!(feature = "active-containment")
        );
        return;
    }

    if args.get(1).map(String::as_str) == Some("thaw") {
        let Some(pid) = args
            .windows(2)
            .find(|w| w[0] == "--pid")
            .and_then(|w| w[1].parse::<u32>().ok())
        else {
            eprintln!("Usage: kavach-broker thaw --pid <PID> [--start-ticks <TICKS>]");
            std::process::exit(2);
        };
        let ticks = args
            .windows(2)
            .find(|w| w[0] == "--start-ticks")
            .and_then(|w| w[1].parse::<u64>().ok());
        match thaw_pid(pid, ticks) {
            Ok(()) => {
                println!("{{\"level\":\"info\",\"event\":\"broker_thawed\",\"pid\":{pid}}}");
                return;
            }
            Err(e) => {
                eprintln!(
                    "{{\"level\":\"error\",\"event\":\"broker_thaw_failed\",\"pid\":{pid},\"error\":\"{}\"}}",
                    e.replace('"', "'")
                );
                std::process::exit(1);
            }
        }
    }

    let socket_path = args
        .windows(2)
        .find(|w| w[0] == "--socket")
        .map(|w| PathBuf::from(&w[1]))
        .unwrap_or_else(|| PathBuf::from(DEFAULT_BROKER_SOCKET_PATH));

    let allowed_uid = match resolve_allowed_uid(&args) {
        Ok(uid) => uid,
        Err(e) => {
            eprintln!(
                "{{\"level\":\"error\",\"event\":\"broker_uid_resolve_failed\",\"error\":\"{}\"}}",
                e.replace('"', "'")
            );
            std::process::exit(1);
        }
    };

    let execute_mutations = cfg!(feature = "active-containment");

    let config = if let Some(cfg_path) = args
        .windows(2)
        .find(|w| w[0] == "--config")
        .map(|w| PathBuf::from(&w[1]))
    {
        let (cfg, err) = KavachConfig::load_or_safe_defaults(&cfg_path);
        if let Some(e) = err {
            eprintln!(
                "{{\"level\":\"error\",\"event\":\"config_load_failed\",\"path\":\"{}\",\"error\":\"{}\"}}",
                cfg_path.display(),
                e.to_string().replace('"', "'")
            );
            std::process::exit(1);
        }
        cfg
    } else {
        KavachConfig::safe_defaults()
    };
    let suspend_ttl_seconds =
        match resolve_suspend_ttl_seconds(&args, config.containment.suspend_action_ttl_seconds) {
            Ok(ttl) => ttl,
            Err(e) => {
                eprintln!(
                    "{{\"level\":\"error\",\"event\":\"broker_invalid_ttl\",\"error\":\"{}\"}}",
                    e.replace('"', "'")
                );
                std::process::exit(2);
            }
        };
    let explicit_allowlist = args
        .windows(2)
        .find(|w| w[0] == "--allowlist")
        .map(|w| PathBuf::from(&w[1]));
    let allowlist_path = explicit_allowlist
        .as_ref()
        .cloned()
        .unwrap_or_else(|| config.allowlist.manifest_path.clone());
    let loaded_allowlist = match load_verified_allowlist(
        &allowlist_path,
        config.allowlist.required_policy_generation,
        explicit_allowlist.is_some(),
    ) {
        Ok(m) => m,
        Err(e) => {
            eprintln!(
                "{{\"level\":\"error\",\"event\":\"allowlist_verify_failed\",\"error\":\"{}\"}}",
                e.replace('"', "'")
            );
            std::process::exit(1);
        }
    };

    let npu_session = NpuSession::from_config(&config, &kavach_core::PINNED_REFERENCE_PUBLIC_KEY);
    let (model_sha, is_degraded) = match npu_session.state() {
        NpuState::Active { manifest } => {
            match kavach_core::decode_sha256_hex(&manifest.onnx.sha256) {
                Ok(sha) => (sha, false),
                Err(_) => ([0u8; 32], true),
            }
        }
        NpuState::DegradedObserver { .. } => ([0u8; 32], true),
    };

    let mut policy = LinuxBrokerPolicy::new(
        config.allowlist.required_policy_generation,
        config.containment.hard_kill_enabled,
        config.containment.minimum_corroborating_evidence,
        model_sha,
        is_degraded,
        suspend_ttl_seconds,
    );
    policy.set_allowlist(loaded_allowlist);

    if execute_mutations && let Err(e) = apply_nft_script(&render_init_table_script()) {
        eprintln!(
            "{{\"level\":\"error\",\"event\":\"nft_init_failed\",\"error\":\"{}\"}}",
            e.replace('"', "'")
        );
        std::process::exit(1);
    }

    let server = match LinuxBrokerServer::bind_or_adopt(&socket_path, allowed_uid) {
        Ok(s) => s,
        Err(e) => {
            eprintln!(
                "{{\"level\":\"error\",\"event\":\"broker_bind_failed\",\"error\":\"{}\"}}",
                e
            );
            std::process::exit(1);
        }
    };
    let _ = server.set_nonblocking(true);

    let stop = Arc::new(AtomicBool::new(false));
    let _ = signal_hook::flag::register(signal_hook::consts::SIGINT, stop.clone());
    let _ = signal_hook::flag::register(signal_hook::consts::SIGTERM, stop.clone());

    println!(
        "{{\"level\":\"info\",\"event\":\"broker_started\",\"active_containment\":{},\"model_degraded\":{},\"suspend_ttl_secs\":{}}}",
        execute_mutations, is_degraded, suspend_ttl_seconds
    );

    while !stop.load(Ordering::Relaxed) {
        let now = now_unix_ms();
        for expired in policy.take_expired_suspensions(now) {
            if execute_mutations {
                let _ = thaw_pid(expired.pid, Some(expired.start_ticks));
            }
        }
        match server.accept_and_handle_once(&mut policy, now, execute_mutations) {
            Ok((peer, decision)) => {
                println!(
                    "{{\"level\":\"info\",\"event\":\"broker_verdict_enforced\",\"peer_uid\":{},\"decision\":\"{:?}\"}}",
                    peer.uid, decision
                );
            }
            Err(kavach_core::DispatchError::BrokerUnreachable) => {}
            Err(err) => {
                eprintln!(
                    "{{\"level\":\"warn\",\"event\":\"broker_verdict_rejected\",\"reason\":\"{:?}\"}}",
                    err
                );
            }
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }

    if execute_mutations {
        let _ = apply_nft_script(&render_teardown_table_script());
    }
    println!("{{\"level\":\"info\",\"event\":\"broker_stopped\"}}");
}

fn main() {
    #[cfg(target_os = "linux")]
    run_broker();

    #[cfg(not(target_os = "linux"))]
    {
        eprintln!("kavach-broker is only supported on Linux.");
        std::process::exit(1);
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::{resolve_allowed_uid, resolve_suspend_ttl_seconds};

    #[test]
    fn test_resolve_allowed_uid_explicit_and_errors() {
        let args = vec![
            "kavach-broker".to_string(),
            "--allow-uid".to_string(),
            "1042".to_string(),
        ];
        assert_eq!(resolve_allowed_uid(&args).unwrap(), 1042);

        let root_args = vec![
            "kavach-broker".to_string(),
            "--allow-user".to_string(),
            "root".to_string(),
        ];
        assert_eq!(resolve_allowed_uid(&root_args).unwrap(), 0);

        let bad_user = vec![
            "kavach-broker".to_string(),
            "--allow-user".to_string(),
            "definitely_missing_kavach_user_xyz".to_string(),
        ];
        assert!(resolve_allowed_uid(&bad_user).is_err());
    }

    #[test]
    fn test_resolve_suspend_ttl_override_bounds() {
        let base = vec!["kavach-broker".to_string()];
        assert_eq!(resolve_suspend_ttl_seconds(&base, 3600).unwrap(), 3600);

        let drill = vec![
            "kavach-broker".to_string(),
            "--suspend-ttl-secs".to_string(),
            "30".to_string(),
        ];
        assert_eq!(resolve_suspend_ttl_seconds(&drill, 3600).unwrap(), 30);

        let too_low = vec![
            "kavach-broker".to_string(),
            "--suspend-ttl-secs".to_string(),
            "5".to_string(),
        ];
        assert!(resolve_suspend_ttl_seconds(&too_low, 3600).is_err());
    }
}
