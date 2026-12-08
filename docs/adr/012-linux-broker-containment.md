# ADR 012: Phase 4 Linux Broker Split, Protocol v2 Containment Contract, and Crash-Safe `nftables`

**Status:** Accepted — **Threat Model Approved for Phase 4 Implementation**  
**Date:** December 2026  
**Authors:** Vikash & Kavach-NPU Architecture Review  
**Components Affected:** `kavach-core`, `kavach-firewall`, `kavach-broker` (new isolated crate/binary), `systemd` units  
**Extends:** ADR 002 (Tiered Containment), ADR 003 (Privilege Separation), ADR 004 (Model Integrity), ADR 010 (Linux Port)

---

## 1. Purpose & Non-Negotiable Pre-Condition

Per ADR 010 Section 4, Phase 4 transitions Kavach-NPU from **Observer Mode** to **opt-in active containment** on Linux. Because active containment introduces irreversible/disruptive host mutations (`SIGSTOP`, `cgroup.freeze`, `SIGKILL`, `nftables` packet drops), **no Phase 4 code may be written until this ADR and its threat model are explicitly reviewed and approved.**

---

## 2. Threat Model & Privilege Split (`kavach-observer` vs. `kavach-broker`)

### 2.1 Compile-Time Feature Graph Separation
- **`kavach-observer` (`kavach-npu` default build):** Compiled **without** `active-containment`. Retains zero process-mutation or netlink-firewall code and zero mutation capabilities (`CapabilityBoundingSet=`).
- **`kavach-broker` (separate binary target/crate):** Built explicitly with `--features active-containment`. Runs in its own `systemd` service (`kavach-broker.service`) with:
  - `CapabilityBoundingSet=CAP_KILL CAP_NET_ADMIN` (only if `nftables` + process signaling are enabled)
  - `AmbientCapabilities=CAP_KILL CAP_NET_ADMIN`
  - `NoNewPrivileges=yes`, `ProtectSystem=strict`, `ProtectHome=yes`, `PrivateTmp=yes`, `RestrictAddressFamilies=AF_UNIX AF_NETLINK`
  - **Zero** `CAP_SYS_ADMIN`, **zero** `CAP_BPF`, **zero** `LimitMEMLOCK=infinity`, and no telemetry parsing (`fanotify`, `journalctl`, eBPF ring buffers stay outside the broker).

### 2.2 `systemd` Socket Activation (`LISTEN_FDS`) & Peer Authentication
- `kavach-broker.socket` creates `/run/kavach/broker.sock` (`SocketUser=kavach`, `SocketGroup=kavach`, `SocketMode=0660`, `DirectoryMode=0750`), eliminating path races, directory ownership errors, and stale-socket cleanup in the broker.
- On `accept()`:
  1. Broker calls `getsockopt(SO_PEERCRED)` once, verifying `peer.uid` matches the dedicated `kavach` observer UID (and optionally verifying `/proc/<peer.pid>/exe` matches the installed observer binary).
  2. Connection binds to `(detector_instance_id, monotonic_seq)`; out-of-order or duplicate `request_id` nonces are rejected (`ReplayDetected`) and retained through `expires_at + 60s`.
  3. Broker independently verifies the ADR-004 signed model manifest and ADR-002 signed allowlist on disk—never trusting detector health claims.

---

## 3. Verdict Protocol v2 Contract (Fixing Windows-isms Without Overloading v1)

Protocol v1 (`docs/schemas/verdict-v1.md`, 139 bytes) has two Linux gaps:
1. Byte 129 (`target_process_start_filetime`) is defined as a Windows FILETIME. Silently stuffing Linux `/proc/<pid>/stat` field 22 (`jiffies` since boot) into a Windows FILETIME field risks cross-platform confusion.
2. Protocol v1 carries no network quarantine target (`IpAddr` + `port` + `proto`) for autonomous `nftables` drops.

**Decision:**
- Keep **Protocol v1** strictly frozen for Windows / v1 Observer compatibility (`flags == 0`, Windows FILETIME semantics).
- Define **Protocol v2** (`docs/schemas/verdict-v2.md`, `major = 2`) for Linux `kavach-broker` containment before writing Phase 4 code:
  - Explicit `platform_kind` (`1 = WindowsFiletime`, `2 = LinuxProcStartTicks`) and `clock_id`.
  - `target_process_id` (`u32`) + `target_start_ticks` (`u64`, `/proc/<pid>/stat` field 22).
  - `connection_seq` (`u64`, strictly monotonic per authenticated stream).
  - Optional `network_target` (`af`, `addr[16]`, `port`, `protocol`, `ttl_seconds`) for `QuarantineNetwork` / `SuspendAndQuarantine`.
  - Broker rejects any Linux containment request with `platform_kind != LinuxProcStartTicks` or `target_start_ticks == 0`.

---

## 4. PID-Reuse-Safe Process Containment (`pidfd` + `SIGSTOP` / `cgroup.freeze`)

Before invoking any signal or cgroup freeze on `target_process_id`:
1. **Immutable Protected-Target Deny List (Broker-Enforced):**
   - Reject `pid <= 1`, broker PID, observer/collector PIDs, `systemd-journald`, `dbus-daemon`, and any process in protected cgroup slices (`/init.scope`, `/system.slice/systemd-*`).
   - Reject any binary matching the ADR-004 signed `AllowlistManifest` (`ElfIdentity` SHA-256 + canonical path).
2. **`pidfd` + Post-Open Start-Time Verification:**
   - Open a `pidfd` for `target_process_id` (`pidfd_open(2)`).
   - *After* holding the `pidfd`, read `/proc/<pid>/stat` field 22 (`starttime`) and verify it **exactly equals** `verdict.target_start_ticks` (and check `/proc/<pid>/fdinfo` / status). If mismatched or vanished, abort with `ActionDenied` / `TargetMismatch`.
3. **Reversible Containment First (`SuspendAndAlert`):**
   - Default action (`SuspendAndAlert`) issues `pidfd_send_signal(pidfd, SIGSTOP)` (or freezes the non-root application's leaf cgroup via `cgroup.freeze = 1` when configured and verified safe).
   - Records an expiration deadline (`suspend_action_ttl_seconds`) and supports operator `kavach-broker thaw --pid <PID>` recovery.
4. **Hard-Kill Gate (`HardKill` -> `SIGKILL`):**
   - Denied unless `containment.hard_kill_enabled == true` AND `corroborating_evidence_count >= minimum_corroborating_evidence` (`>= 3`).

---

## 5. Crash-Safe, Idempotent `nftables` Containment (`table inet kavach`)

1. **Dedicated Table Isolation:**
   - `kavach-broker` manages **only** `table inet kavach` (never touches host `ufw`, `firewalld`, `docker`, or default `inet filter` tables).
2. **Timeout-Bounded Sets (Crash-Proof Fail-Open):**
   - Quarantine rules add IPs/ports to `set quarantine_v4` / `set quarantine_v6` configured with **`flags timeout;`** and an explicit finite element timeout (e.g., `timeout 300s`).
   - If `kavach-broker` crashes, is `SIGKILL`ed, or power fails, kernel `nftables` expires every drop entry automatically—preventing permanent network lockout even if `ExecStopPost` never runs.
3. **Protected Network Exclusions:**
   - Broker refuses to quarantine loopback (`127.0.0.0/8`, `::1`), unspecified (`0.0.0.0`, `::`), or link-local (`169.254.0.0/16`, `fe80::/10`) addresses.
4. **Idempotent Teardown:**
   - On `SIGTERM`/`SIGINT`, broker atomically deletes `table inet kavach` (`delete table inet kavach` if present).
   - `kavach-broker.service` adds `ExecStopPost=-/usr/sbin/nft delete table inet kavach` as secondary cleanup.

---

## 6. Adversarial Failure-Mode Matrix

| Threat / Failure | Control | Fail-Safe Result |
| :--- | :--- | :--- |
| **Compromised `kavach-observer` floods broker** | Bounded `LISTEN_FDS` backlog, per-connection rate limit, bounded replay cache (`max_entries`), broker-side model & allowlist checks | Excess/unauthorized requests dropped; broker stays bounded |
| **PID wrap-around race between detection and freeze** | `pidfd_open` + post-open `/proc/<pid>/stat` field-22 equality check | Target mismatch rejected; wrong process never frozen |
| **Confused-deputy targeting `PID 1`, `systemd`, or loopback** | Hardcoded broker deny-list + signed `ElfIdentity` allowlist | `ActionDenied`; critical OS processes & loopback untouched |
| **Broker crash or `SIGKILL` during active IP quarantine** | `nftables` `flags timeout;` on every quarantine set element | Kernel auto-expires block rules after TTL; host network recovers |
| **`unsafe` syscalls (`pidfd_open` / `pidfd_send_signal`)** | Must be isolated in a single audited module inside `kavach-broker` (if `nix` lacks safe wrapper), covered by unit + integration tests | Zero `unsafe` in `kavach-observer`, `kavach-sensors`, or `kavach-core` |

---

## 7. Implementation Checklist (Gated on Approval of This ADR)

1. Author `docs/schemas/verdict-v2.md` and `kavach-core` v2 wire encoder/decoder + malformed-frame fuzz/unit tests.
2. Add `crates/kavach-broker` (compiled only when `--features active-containment` is enabled) with `LISTEN_FDS` + `SO_PEERCRED` + `pidfd` start-time verification + `inet kavach` `nftables` manager.
3. Add `kavach-broker.socket` and `kavach-broker.service` templates to `src/service.rs`.
4. Verify negative tests (replay, wrong UID, expired verdict, PID-mismatch, loopback/PID-1 rejection, crash-TTL expiry) before enabling opt-in containment.
