//! Privileged Linux enforcement broker binary (`kavach-broker`) per ADR 012.

#[cfg(target_os = "linux")]
fn now_unix_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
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
fn run_broker() {
    use kavach_broker::nftables::{
        apply_nft_script, render_init_table_script, render_teardown_table_script,
    };
    use kavach_broker::policy::LinuxBrokerPolicy;
    use kavach_broker::server::{DEFAULT_BROKER_SOCKET_PATH, LinuxBrokerServer};
    use kavach_broker::sys_containment::containment_exec::VerifiedPidFd;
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

    let config = KavachConfig::safe_defaults();
    let npu_session = NpuSession::from_config(&config, &kavach_core::PINNED_REFERENCE_PUBLIC_KEY);
    let (model_sha, is_degraded) = match npu_session.state() {
        NpuState::Active { manifest } => {
            let mut sha = [0u8; 32];
            if let Ok(bytes) = decode_hex_32(&manifest.onnx.sha256) {
                sha = bytes;
            }
            (sha, false)
        }
        NpuState::DegradedObserver { .. } => ([0u8; 32], true),
    };

    let mut policy = LinuxBrokerPolicy::new(
        config.allowlist.required_policy_generation,
        config.containment.hard_kill_enabled,
        config.containment.minimum_corroborating_evidence,
        model_sha,
        is_degraded,
        config.containment.suspend_action_ttl_seconds,
    );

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
        "{{\"level\":\"info\",\"event\":\"broker_started\",\"active_containment\":{},\"model_degraded\":{}}}",
        execute_mutations, is_degraded
    );

    while !stop.load(Ordering::Relaxed) {
        let now = now_unix_ms();
        for expired in policy.take_expired_suspensions(now) {
            if execute_mutations
                && let Ok(pfd) = VerifiedPidFd::open_verified(expired.pid, expired.start_ticks)
            {
                let _ = pfd.send_signal(libc::SIGCONT);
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

#[cfg(target_os = "linux")]
fn decode_hex_32(hex_str: &str) -> Result<[u8; 32], ()> {
    let bytes = hex_str.as_bytes();
    if bytes.len() != 64 {
        return Err(());
    }
    let mut out = [0u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        let pair = std::str::from_utf8(&bytes[i * 2..i * 2 + 2]).map_err(|_| ())?;
        *slot = u8::from_str_radix(pair, 16).map_err(|_| ())?;
    }
    Ok(out)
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
    use super::resolve_allowed_uid;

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
}
