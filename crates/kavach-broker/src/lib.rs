//! Privileged Linux enforcement broker per ADR 012.
//!
//! Host mutation primitives (`SIGSTOP`, `SIGKILL`, `nftables`) are compiled ONLY when
//! `--features active-containment` is enabled. Default workspace builds expose only
//! policy validation, Protocol v2 framing, and `nft` script rendering.

pub mod nftables;
pub mod policy;

#[cfg(target_os = "linux")]
pub mod server;
#[cfg(target_os = "linux")]
pub mod sys_containment;

pub use nftables::{
    KAVACH_NFT_TABLE, render_init_table_script, render_quarantine_element_script,
    render_teardown_table_script,
};
pub use policy::{BrokerDecision, LinuxBrokerPolicy, SuspendedProcessRecord, is_protected_ip};
