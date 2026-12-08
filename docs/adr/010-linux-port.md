# ADR 010: Linux-Primary Architecture, Observer Privilege Bounds, and Phased Port Plan

**Status:** Accepted (Updated Post-Phase-1 Architecture Review)  
**Date:** December 2026  
**Authors:** Vikash & Kavach-NPU Architecture Review  
**Components Affected:** `kavach-core`, `kavach-events`, `kavach-sensors`, `kavach-firewall`, `kavach-npu` binary & service lifecycle  
**Supersedes / Extends:** Extends ADR 002, ADR 003, ADR 004, ADR 007, and ADR 008 for Linux Tier-1 operation *(Note: ADR 009 slot unused/reserved)*

---

## 1. Context & Problem Statement

Kavach-NPU was initially prototyped for Windows 11 + WSL2 (ETW, WFP, Windows Event Log, SCM, DirectML/VitisAI). Linux (Ubuntu on AMD Ryzen 7 7840HS with active `amdxdna` + XRT `/dev/accel/accel0`) is now the primary Tier-1 development and runtime platform, with Windows 11 retained at lower priority behind `#[cfg(windows)]` gates.

Porting an EDR to a new OS introduces critical safety, kernel-API, and reporting risks that must be governed strictly:
1. **Privilege Creep & `fanotify` Capability Reality:** `FAN_MARK_MOUNT`, `FAN_MARK_FILESYSTEM`, and `FAN_REPORT_PIDFD` require `CAP_SYS_ADMIN` per `fanotify_init(2)` / `fanotify_mark(2)` (`CAP_BPF`, `CAP_PERFMON`, and `CAP_DAC_READ_SEARCH` are insufficient). Granting `CAP_SYS_ADMIN` to the main detector would violate least privilege, so privileged sensor collection must be isolated into a dedicated minimal collector rather than placed on the detector itself.
2. **Runtime vs. Compile-Time Containment Safety:** Relying solely on a runtime boolean (`observer_mode = true`) leaves lethal enforcement code compiled into early binaries.
3. **Cross-Platform Schema & Wire Provenance:** Mapping Linux events onto Windows `CriticalEventId` or silently overloading Windows `target_process_start_filetime` discards provenance and risks PID-reuse races.
4. **Incomplete Telemetry Blindspots:** `fanotify` does not report `mmap`/`msync`/`munmap` writes or most network filesystems, and queue overflows (`FAN_Q_OVERFLOW`) or journal/audit cursor gaps must raise explicit `coverage_degraded` health events.
5. **Unverified Performance / Hardware Claims:** Every performance figure must be measured end-to-end; tiny models may have no NPU crossover over CPU SIMD.

---

## 2. Architectural Decisions

| Area | Decision | Rationale |
| :--- | :--- | :--- |
| **OS Priority** | Linux is Tier-1 for all new development; Windows 11 remains compilable behind `#[cfg(windows)]` | Matches primary daily OS without regressing existing Win11 v1.0.0 code. |
| **Inference & NPU (Phase 1–4 vs. 5)** | Phase 1–4 uses native Linux hardware probing (`/dev/accel/accel0`, PCI `1022:1502`, `amdxdna`, `/opt/xilinx/xrt`) while executing the verified `< 10 µs` CPU baseline scorer; Phase 5 requires an XRT smoke test and end-to-end crossover benchmark before committing to `.xclbin` offload | Avoids claiming NPU offload before proven, and recognizes host-to-device XRT overhead may exceed CPU SIMD on tiny 40–128B tensors. |
| **Observer-Mode Privilege Bounds & Collector Isolation** | Main detector/daemon runs as `User=kavach`, `Group=kavach`, `SupplementaryGroups=render systemd-journal`, `NoNewPrivileges=yes`, `RuntimeDirectory=kavach` (`0750` — daemon never creates `/run/kavach`), `ProtectSystem=strict`, `ProtectHome=read-only`, `PrivateTmp=yes`, `PrivateDevices=no`. Privileged `fanotify` (`CAP_SYS_ADMIN`) and BPF loading (`CAP_BPF`, `CAP_PERFMON`, `LimitMEMLOCK=infinity`) are isolated in dedicated minimal sensor collectors/loaders, never granted to the detector or journal reader — **never `UID 0`, never `CAP_KILL`, never firewall `CAP_NET_ADMIN` in Phases 1–3** | Enforces true least privilege across `fanotify_init(2)`, eBPF, and `sd-journal` without giving `CAP_SYS_ADMIN` or `MEMLOCK=infinity` to parser/detector logic. |
| **Compile-Time Observer Enforcement** | Gate all host mutation primitives (`SIGSTOP`, `SIGKILL`, `cgroup.freeze`, `nftables` rule injection) behind opt-in Cargo feature `active-containment` (disabled by default in Phase 1–3 binaries; detector and broker feature graphs kept separate in Phase 4) | Compile-time invariant ("cannot execute what is not compiled in"). |
| **Privilege Separation & Wire Contract (Phase 4)** | Phase 4 splits unprivileged `kavach-detector` and privileged `kavach-broker` over `systemd`-activated `AF_UNIX` socket in `/run/kavach` with `SO_PEERCRED` + detector instance ID + per-connection monotonic sequence. Protocol v1 `target_process_start_filetime` remains Windows-only unless an explicit platform/clock flag declares Linux `/proc/<pid>/stat` field-22 ticks (verified via `pidfd` before mutation); protocol v2 is required for generalized cross-platform containment | Prevents PID-reuse races, stale socket TOCTOU, and silent cross-OS wire overloading. |
| **Event Taxonomy (`kavach-events`)** | Preserve `SecurityEventKind` natively in the rolling record alongside optional source provenance (`Journal \| Audit \| Ebpf`, cursor/serial, boot ID, raw event ID) instead of lossy flattening into Windows `CriticalEventId` | Preserves explainability, correlation fidelity, and cursor-gap detection. |
| **Tripwire Scope & Coverage Bounds (`fanotify`)** | Use `FAN_CLASS_NOTIF \| FAN_REPORT_FID \| FAN_REPORT_DIR_FID \| FAN_REPORT_NAME \| FAN_REPORT_PIDFD` with `FAN_MARK_MOUNT` on `/home`, `/etc`, `/opt`. Key identity by `(mount_id, file_handle/inode, generation)` (paths resolved only for logging). Sample asynchronously post-`FAN_CLOSE_WRITE` (never blocking permission events). Exclusions are canonicalized (rejecting `..`) and identity-aware (executable SHA-256/package/cgroup suppression policy, never blanket-ignoring binary names). Explicitly document exclusions (`mmap` writes, network FS, cross-mount rename differences) and raise `coverage_degraded` on `FAN_Q_OVERFLOW` / `FAN_FS_ERROR` / handle resolution failures | Prevents path-race bugs, I/O stalls, and blindspot silence while avoiding false positives on `cargo`/`zstd`/`ollama`. |
| **Beacon & Exec (`aya` eBPF)** | Separate `kavach-ebpf` crate + `xtask` build pipeline (detached from default `cargo test --workspace`). Use stable tracepoints (`sched/sched_process_exec`, `sched/sched_process_exit`, `fork`, `sock/inet_sock_set_state`) + bounded send/packet timing rather than `tcp_cleanup_rbuf` alone. Isolate any unavoidable Aya `unsafe` inside a narrow adapter with its own ADR | Kernel-version resilience (6.x–7.x) and clean testing without root/BPF caps. |
| **Allowlist Identity** | ELF SHA-256 + canonical binary path + optional `dpkg`/package ownership & `cgroup` scope (keeping `AuthenticodeIdentity` optional for Windows) | Cryptographic binary verification native to Linux. |
| **Boundary Sentinel (`kavach-wsl`)** | Defer Linux container/VM boundary tracking; focus on native Linux host defense first | Keeps initial surface area focused and testable. |
| **Alert & Desktop Notification Architecture** | **System daemon -> `systemd-journald` / JSONL (authoritative) + `0600`/group-controlled `AF_UNIX` alert stream -> per-user `systemd --user` notifier (`kavach-notify`)** on its own session D-Bus. System daemon never guesses `DBUS_SESSION_BUS_ADDRESS` or impersonates desktop users | Handles multi-user logins, headless servers, and locked sessions cleanly and securely. |

---

## 3. Component Privilege & Capability Matrix (Linux `systemd` Bounds)

| Component / Phase | Service User / Groups | Minimal Capabilities & Directives | Explicitly Excluded |
| :--- | :--- | :--- | :--- |
| **Phase 1: Observer Loop** | `User=kavach`, `Group=kavach`, `SupplementaryGroups=render systemd-journal` | `RuntimeDirectory=kavach` (`0750`), `NoNewPrivileges=yes`, `ProtectSystem=strict`, `ProtectHome=read-only`, `PrivateTmp=yes`, `PrivateDevices=no`, `CapabilityBoundingSet=` (none) | `CAP_SYS_ADMIN`, `CAP_KILL`, `CAP_NET_ADMIN`, `UID 0` |
| **Phase 2: `kavach-fanotify-collector`** | Dedicated collector unit (or scoped helper) | `CAP_SYS_ADMIN` (required by `fanotify_init(2)`/`fanotify_mark(2)` for `FAN_MARK_MOUNT` + `FAN_REPORT_PIDFD`) | `CAP_KILL`, `CAP_NET_ADMIN`, `CAP_SYS_MODULE`, `LimitMEMLOCK=infinity` |
| **Phase 2: `kavach-ebpf-loader` / Probe** | Dedicated loader/probe component | `CAP_BPF`, `CAP_PERFMON`, `LimitMEMLOCK=infinity` (scoped to BPF maps/programs only) | `CAP_KILL`, `CAP_NET_ADMIN` firewall writes |
| **Phase 2: `kavach-detector` + Journal Reader** | `User=kavach`, `Group=kavach`, `SupplementaryGroups=systemd-journal` (+ optional `CAP_AUDIT_READ` if passive audit netlink enabled) | Zero `CAP_SYS_ADMIN`, zero `CAP_BPF`, zero `CAP_KILL`, zero `CAP_NET_ADMIN` | All host mutation & kernel capture caps |
| **Phase 2: `kavach-notify` (User Session)** | Logged-in user (`systemd --user`) | Subscribes read-only to `AF_UNIX` alert stream; posts to own session D-Bus | All system privileges |
| **Phase 4: `kavach-broker` (`--features active-containment`)** | Root / privileged broker (separate binary/feature graph) | `LISTEN_FDS` socket activation in `/run/kavach`, `CAP_KILL`, `CAP_NET_ADMIN` (dedicated `inet kavach` `nftables` table, idempotent crash-safe cleanup) | Never shares process/feature graph with detector |
| **Phase 5: Physical XDNA 1 Unit** | `SupplementaryGroups=render` | `DeviceAllow=/dev/accel/accel0 rw`, `LimitMEMLOCK=infinity` (only when XDNA 1 hardware dispatch active) | `PrivateDevices=yes` (must be `no` or explicit `DeviceAllow`) |

---

## 4. Phase Ownership & Review Cadence

| Phase | Scope | Assigned Implementer / Gate |
| :--- | :--- | :--- |
| **Phase 1** | Core schemas, Linux NPU probe, `kavach-sensors` scaffold, `active-containment` feature gate, `AF_UNIX` Observer loop | **Completed & independently verified** |
| **Phase 2** | Collector-isolated `fanotify` Tripwire, `kavach-ebpf` (`aya`) + `xtask`, `sd-journal`/audit Events with provenance + `coverage_degraded`, `kavach-notify` user-session alerts | **Antigravity** (implemented incrementally per sensor with bounded queues, unit/soak tests, and raw outputs) |
| **Phase 3** | Split `systemd` unit packaging (`RuntimeDirectory=kavach`, per-component `SystemCallFilter`, capability bounds, `SIGTERM` teardown) | **Antigravity** (`systemd-analyze security` + clean lifecycle verification) |
| **Phase 4** | Full ADR-level review prior to code: `kavach-detector` / `kavach-broker` split (`LISTEN_FDS` + `SO_PEERCRED` + `pidfd` + `/proc/<pid>/stat` field 22 flag / v2 contract) + `inet kavach` `nftables` & `SIGSTOP`/`cgroup.freeze` | **Full ADR & threat-model review with Vikash before any code** |
| **Phase 5** | XRT-only smoke test on `RyzenAI-npu1`, optional `mlir-aie`/IRON `.xclbin` + crossover benchmark vs. CPU baseline | **Dedicated high-scrutiny session** + raw end-to-end crossover measurements |

---

## 5. Binding Benchmark & Verification Discipline

All agents operating on this Linux port are bound by the verification rules in `docs/rules/gemini-daily-rules.md`:
1. **No Unmeasured Numbers:** Every performance figure quoted in code comments, docs, ADRs, commit messages, or status reports (CPU overhead %, RSS MB, inference latency, event throughput) **must ship with the exact measurement command and raw output in the same commit**.
2. **Honest Status Reporting:** Never claim hardware NPU execution while running CPU baseline scoring. `docs/status-report.md` remains the single source of truth for implemented capabilities.
3. **Trust Boundary Protection:** Never modify `keys/` or signing/verification logic incidentally; never introduce `unsafe` blocks without an explicit ADR and review.
