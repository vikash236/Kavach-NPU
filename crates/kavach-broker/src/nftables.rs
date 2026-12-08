//! Crash-safe `nftables` `table inet kavach` script builder & executor per ADR 012.
//!
//! All set elements carry finite kernel `timeout`s (`flags timeout;`) so broker crash or
//! `SIGKILL` automatically expires quarantines without leaving permanent network blocks.

use crate::policy::is_protected_ip;
use kavach_core::NetworkQuarantineSpec;
use std::net::IpAddr;

/// Dedicated `nftables` inet table exclusively owned by `kavach-broker`.
pub const KAVACH_NFT_TABLE: &str = "kavach";

/// Renders an idempotent `nft` script initializing `table inet kavach` with timeout sets.
pub fn render_init_table_script() -> String {
    format!(
        "add table inet {t}\n\
         add set inet {t} quarantine_v4 {{ type ipv4_addr; flags timeout; }}\n\
         add set inet {t} quarantine_v6 {{ type ipv6_addr; flags timeout; }}\n\
         add chain inet {t} output {{ type filter hook output priority 0; policy accept; }}\n\
         flush chain inet {t} output\n\
         add rule inet {t} output ip daddr @quarantine_v4 drop\n\
         add rule inet {t} output ip6 daddr @quarantine_v6 drop\n",
        t = KAVACH_NFT_TABLE
    )
}

/// Renders an `nft` element insertion script for a validated non-protected IP + TTL.
pub fn render_quarantine_element_script(spec: &NetworkQuarantineSpec) -> Result<String, String> {
    if is_protected_ip(spec.addr) {
        return Err(format!("refusing to quarantine protected IP {}", spec.addr));
    }
    if spec.ttl_seconds == 0 || spec.ttl_seconds > 3600 {
        return Err(format!("invalid quarantine TTL {}s", spec.ttl_seconds));
    }
    let set_name = match spec.addr {
        IpAddr::V4(_) => "quarantine_v4",
        IpAddr::V6(_) => "quarantine_v6",
    };
    Ok(format!(
        "add element inet {} {} {{ {} timeout {}s }}\n",
        KAVACH_NFT_TABLE, set_name, spec.addr, spec.ttl_seconds
    ))
}

/// Renders an `nft` teardown script deleting `table inet kavach`.
pub fn render_teardown_table_script() -> String {
    format!("delete table inet {}\n", KAVACH_NFT_TABLE)
}

/// Applies an `nft` stdin script when `--features active-containment` is compiled in.
#[cfg(all(target_os = "linux", feature = "active-containment"))]
pub fn apply_nft_script(script: &str) -> Result<(), String> {
    use std::io::Write;
    use std::process::{Command, Stdio};

    let mut child = Command::new("/usr/sbin/nft")
        .args(["-f", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("failed to spawn /usr/sbin/nft: {e}"))?;

    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(script.as_bytes())
            .map_err(|e| format!("failed writing nft stdin: {e}"))?;
    }
    let out = child
        .wait_with_output()
        .map_err(|e| format!("failed waiting on nft: {e}"))?;
    if out.status.success() {
        Ok(())
    } else {
        Err(format!(
            "nft exited with {}: {}",
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        ))
    }
}

#[cfg(not(all(target_os = "linux", feature = "active-containment")))]
pub fn apply_nft_script(_script: &str) -> Result<(), String> {
    Err("active-containment feature is not compiled into kavach-broker".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn test_nft_scripts_and_protected_ip_rejection() {
        let init = render_init_table_script();
        assert!(init.contains("add table inet kavach"));
        assert!(init.contains("flags timeout;"));
        assert!(init.contains("@quarantine_v4 drop"));
        assert!(init.contains("@quarantine_v6 drop"));

        let v4 = NetworkQuarantineSpec {
            addr: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9)),
            port: 443,
            protocol: 6,
            ttl_seconds: 120,
        };
        let add = render_quarantine_element_script(&v4).expect("valid v4");
        assert_eq!(
            add,
            "add element inet kavach quarantine_v4 { 198.51.100.9 timeout 120s }\n"
        );

        let loop_v6 = NetworkQuarantineSpec {
            addr: IpAddr::V6(Ipv6Addr::LOCALHOST),
            port: 443,
            protocol: 6,
            ttl_seconds: 120,
        };
        assert!(render_quarantine_element_script(&loop_v6).is_err());

        let zero_ttl = NetworkQuarantineSpec {
            ttl_seconds: 0,
            ..v4
        };
        assert!(render_quarantine_element_script(&zero_ttl).is_err());
        assert_eq!(render_teardown_table_script(), "delete table inet kavach\n");
    }
}
