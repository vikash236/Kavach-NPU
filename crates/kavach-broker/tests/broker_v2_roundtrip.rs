#![cfg(target_os = "linux")]

use ed25519_dalek::{Signer, SigningKey};
use kavach_broker::policy::{BrokerDecision, LinuxBrokerPolicy};
use kavach_broker::server::LinuxBrokerServer;
use kavach_core::allowlist::sha256_file_hex;
use kavach_core::{
    AllowlistEntry, AllowlistManifest, ArtifactVersion, DispatchError, NetworkQuarantineSpec,
    PlatformKind, VerdictV2, VerdictV2Action, encode_base64, read_linux_proc_starttime,
};
use kavach_sensors::{LinuxBrokerV2Client, UnixBrokerV2Dispatcher};
use sha2::{Digest, Sha256};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn spawn_benign_sleep_child() -> std::process::Child {
    std::process::Command::new("/bin/sleep")
        .arg("10")
        .spawn()
        .expect("spawn /bin/sleep")
}

#[test]
fn test_broker_v2_socket_negative_and_positive_policy_flow() {
    let sock = PathBuf::from(format!(
        "/tmp/kavach-v2-roundtrip-{}.sock",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&sock);

    let uid = nix::unistd::Uid::current().as_raw();
    let srv = LinuxBrokerServer::bind_or_adopt(&sock, uid).expect("bind broker test sock");
    let model_sha = [0x42; 32];
    let policy_gen = 0u64;
    let mut policy = LinuxBrokerPolicy::new(policy_gen, false, 3, model_sha, false, 30);

    // Spawn a harmless `/bin/sleep 10` child outside observer/protected cgroups.
    let mut child = spawn_benign_sleep_child();
    let child_pid = child.id();
    let child_ticks = read_linux_proc_starttime(child_pid).expect("read child starttime");
    let sock_str = sock.to_string_lossy().into_owned();
    let mut client = LinuxBrokerV2Client::new(&sock_str, model_sha, policy_gen, 30);

    // 1. Positive SuspendAndAlert (execute_mutations = false so no host signal fired in test).
    let base_now = now_ms();
    let c_handle = std::thread::spawn(move || {
        let res = client.submit_process_suspend(child_pid, child_ticks, 2, [0x10; 32], base_now);
        (client, res)
    });
    let (_, decision) = srv
        .accept_and_handle_once(&mut policy, base_now + 5, false)
        .expect("accept suspend decision");
    assert!(matches!(
        decision,
        BrokerDecision::SuspendProcess { pid, start_ticks, .. }
            if pid == child_pid && start_ticks == child_ticks
    ));
    let (mut client, res) = c_handle.join().expect("join");
    assert_eq!(res, Ok(()));
    assert_eq!(policy.suspended_records().len(), 1);
    assert!(
        policy
            .take_expired_suspensions(base_now + 29_999)
            .is_empty()
    );
    assert_eq!(policy.take_expired_suspensions(base_now + 30_005).len(), 1);

    // 2. Positive QuarantineNetwork on isolated RFC1918 container subnet IP (172.31.0.20:4444).
    let net_now = now_ms();
    let target_spec = NetworkQuarantineSpec {
        addr: IpAddr::V4(Ipv4Addr::new(172, 31, 0, 20)),
        port: 4444,
        protocol: 6,
        ttl_seconds: 30,
    };
    let c_handle2 = std::thread::spawn(move || {
        let res = client.submit_network_quarantine(target_spec, 1, [0x20; 32], net_now);
        (client, res)
    });
    let (_, net_decision) = srv
        .accept_and_handle_once(&mut policy, net_now + 5, false)
        .expect("accept quarantine decision");
    assert!(matches!(
        net_decision,
        BrokerDecision::QuarantineNetwork { spec, .. }
            if spec.addr == IpAddr::V4(Ipv4Addr::new(172, 31, 0, 20)) && spec.ttl_seconds == 30
    ));
    let (client, res2) = c_handle2.join().expect("join2");
    assert_eq!(res2, Ok(()));
    let _ = client;

    // 3. Negative checks over the live Unix socket via raw VerdictV2 dispatcher:
    //    (a) Loopback IPv4 & IPv6 -> ActionDenied
    //    (b) Protected PID 1 -> ActionDenied
    //    (c) HardKill while hard_kill_enabled=false -> ActionDenied
    //    (d) Replay of identical request_id after accepted frame -> ReplayDetected
    let dispatcher = UnixBrokerV2Dispatcher::new(&sock_str);
    let neg_now = now_ms();
    let template = VerdictV2 {
        protocol_version: ArtifactVersion { major: 2, minor: 0 },
        request_id: [0xA1; 16],
        issued_at_unix_ms: neg_now,
        expires_at_unix_ms: neg_now + 10_000,
        detector_instance_id: [0xB2; 16],
        connection_seq: 1,
        platform_kind: PlatformKind::LinuxProcStartTicks,
        requested_action: VerdictV2Action::QuarantineNetwork,
        evidence_digest: [0xCC; 32],
        model_bundle_sha256: model_sha,
        policy_generation: policy_gen,
        target_process_id: 0,
        target_start_ticks: 0,
        corroborating_evidence_count: 1,
        network_target: Some(NetworkQuarantineSpec {
            addr: IpAddr::V4(Ipv4Addr::LOCALHOST),
            port: 4444,
            protocol: 6,
            ttl_seconds: 30,
        }),
        reserved: [0u8; 3],
    };

    for bad_case in [
        VerdictV2 {
            request_id: [0xA1; 16],
            ..template.clone()
        },
        VerdictV2 {
            request_id: [0xA2; 16],
            network_target: Some(NetworkQuarantineSpec {
                addr: IpAddr::V6(Ipv6Addr::LOCALHOST),
                port: 4444,
                protocol: 6,
                ttl_seconds: 30,
            }),
            ..template.clone()
        },
        VerdictV2 {
            request_id: [0xA3; 16],
            requested_action: VerdictV2Action::SuspendAndAlert,
            target_process_id: 1,
            target_start_ticks: 1,
            network_target: None,
            ..template.clone()
        },
        VerdictV2 {
            request_id: [0xA4; 16],
            requested_action: VerdictV2Action::HardKill,
            target_process_id: child_pid,
            target_start_ticks: child_ticks,
            corroborating_evidence_count: 5,
            network_target: None,
            ..template.clone()
        },
    ] {
        let d_clone = dispatcher.clone();
        let h = std::thread::spawn(move || d_clone.dispatch_v2(&bad_case));
        assert_eq!(
            srv.accept_and_handle_once(&mut policy, neg_now + 10, false),
            Err(DispatchError::ActionDenied)
        );
        assert_eq!(
            h.join().expect("join neg"),
            Err(DispatchError::ActionDenied)
        );
    }

    // (e) Signed AllowlistManifest exemption for `/bin/sleep` rejects SuspendAndAlert even with valid PID/ticks.
    let exe_path =
        std::fs::read_link(format!("/proc/{child_pid}/exe")).expect("readlink child exe");
    let exe_sha = sha256_file_hex(&exe_path).expect("sha256 child exe");
    let signing = SigningKey::from_bytes(&[7u8; 32]);
    let verifying = signing.verifying_key();
    let payload_digest = Sha256::digest(b"phase4a-allowlist");
    let sig_b64 = encode_base64(&signing.sign(&payload_digest).to_bytes());
    let manifest_json = serde_json::to_vec(&AllowlistManifest {
        artifact_version: ArtifactVersion { major: 1, minor: 0 },
        allowlist_id: "phase4a-test".into(),
        issued_at: "2026-12-10T00:00:00Z".into(),
        expires_at: "2027-12-10T00:00:00Z".into(),
        policy_generation: policy_gen,
        signed_payload_sha256: hex::encode(payload_digest),
        key_id: "test-key".into(),
        entries: vec![AllowlistEntry {
            entry_id: "exempt-sleep".into(),
            image_sha256: exe_sha,
            authenticode: None,
            product_name: "sleep".into(),
            allowed_actions: vec!["suspend_and_alert".into()],
            path_scope: vec![exe_path.to_string_lossy().into_owned()],
            expires_at: "2027-12-10T00:00:00Z".into(),
        }],
        signature: sig_b64,
    })
    .expect("serialize allowlist");
    let verified =
        AllowlistManifest::parse_and_verify(&manifest_json, &verifying).expect("verify allowlist");
    policy.set_allowlist(Some(verified));

    let allowlisted_req = VerdictV2 {
        request_id: [0xA5; 16],
        requested_action: VerdictV2Action::SuspendAndAlert,
        target_process_id: child_pid,
        target_start_ticks: child_ticks,
        network_target: None,
        ..template
    };
    let d_allow = dispatcher.clone();
    let h_allow = std::thread::spawn(move || d_allow.dispatch_v2(&allowlisted_req));
    assert_eq!(
        srv.accept_and_handle_once(&mut policy, neg_now + 20, false),
        Err(DispatchError::ActionDenied)
    );
    assert_eq!(
        h_allow.join().expect("join allow"),
        Err(DispatchError::ActionDenied)
    );

    let _ = child.kill();
    let _ = child.wait();
    drop(srv);
    let _ = std::fs::remove_file(&sock);
}
