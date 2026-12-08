# Kavach-NPU Linux-Primary Architecture & Implementation Plan

> **Status:** Active Execution Plan (Phase 1 Complete; Phase 2 Ready)  
> **Governing ADR:** [ADR 010: Linux-Primary Architecture, Observer Privilege Bounds, and Phased Port Plan](adr/010-linux-port.md)  
> **Primary OS (Tier-1):** Linux (Ubuntu, `amdxdna` + XRT)  
> **Secondary OS (Low Priority):** Windows 11 (`#[cfg(windows)]` preserved; no breaking regressions)

---

## 1. Finalized Architectural Decisions

| Area | Decision | Rationale |
| :--- | :--- | :--- |
| **OS Priority** | Linux Tier-1 for all new work; Windows 11 maintained via `#[cfg(windows)]` | Linux is primary daily OS; existing Win11 v1.0.0 path remains intact. |
| **Inference & NPU** | Native Linux NPU probe (`/dev/accel/accel0`, PCI `1022:1502`, XRT) with verified `< 10 µs` CPU baseline during Phases 1–4; Phase 5 requires XRT smoke test + end-to-end crossover benchmark before `.xclbin` commitment | Avoids speculative NPU claims and tests whether XRT/DMA overhead ever beats CPU SIMD on tiny tensors. |
| **Collector Isolation & Privilege Bounds** | `User=kavach`, `Group=kavach`, `RuntimeDirectory=kavach` (`0750` — systemd-owned, never daemon-created), `ProtectSystem=strict`, `NoNewPrivileges=yes`. `fanotify` (`CAP_SYS_ADMIN`) and `aya` eBPF (`CAP_BPF`/`CAP_PERFMON`/`LimitMEMLOCK=infinity`) live in dedicated isolated collectors/loaders rather than granting kernel caps to the detector | Reflects Linux `fanotify_init(2)`/`fanotify_mark(2)` reality without inflating detector privileges. |
| **Compile-Time Observer Enforcement** | Host mutation primitives (`SIGSTOP`, `SIGKILL`, `cgroup.freeze`, `nftables`) gated behind opt-in Cargo feature `active-containment` (disabled by default in Phases 1–3; separate detector/broker feature graphs in Phase 4) | Compile-time guarantee: Observer binaries cannot execute containment mutations. |
| **Event Intelligence (`kavach-events`)** | Preserve `SecurityEventKind` natively in the rolling tracker with optional provenance (`Journal \| Audit \| Ebpf`, cursor/serial, boot ID, raw event ID) rather than lossy conversion to Windows `CriticalEventId` | Retains correlation explainability and detects cursor gaps. |
| **Tripwire (`fanotify`)** | `FAN_CLASS_NOTIF \| FAN_REPORT_FID \| FAN_REPORT_DIR_FID \| FAN_REPORT_NAME \| FAN_REPORT_PIDFD` + `FAN_MARK_MOUNT` on `/home`, `/etc`, `/opt`; key by `(mount_id, file_handle/inode, generation)`; async post-`FAN_CLOSE_WRITE` sampling; bounded inode/hash caches; explicit `coverage_degraded` on `FAN_Q_OVERFLOW` / `FAN_FS_ERROR` / unresolvable handles | Avoids path-race bugs, blocking permission stalls, and silent coverage blindspots (`mmap` writes, network FS, cross-mount renames). |
| **Exclusions & Anti-FP Policy** | Reject `..` before canonical component checks; identity-aware workload suppression keyed by executable SHA-256/package/cgroup with expiry/reason — never blanket-ignore binary names (`rustc`, `zstd`, `ollama`) | Prevents malware hiding under trusted directory or binary names. |
| **Beacon & Exec (`aya` eBPF)** | Separate `kavach-ebpf` crate + `xtask` build pipeline (excluded from default `cargo test --workspace`). Stable tracepoints (`sched_process_exec`, `sched_process_exit`, `fork`, `inet_sock_set_state`) + bounded send/packet timing (not `tcp_cleanup_rbuf` alone). Narrow adapter with dedicated ADR for any `unsafe` | Clean testing without root/BPF caps and resilience across Linux 6.x–7.x kernels. |
| **Desktop Alerts** | System daemon -> `systemd-journald`/JSONL (authoritative) + `0600`/group-controlled `AF_UNIX` alert stream -> per-user `systemd --user` notifier (`kavach-notify`) on its own session D-Bus | Works cleanly across multiple logins, locked screens, and headless boots without guessing `DBUS_SESSION_BUS_ADDRESS`. |

---

## 2. Deployment Compatibility Gate & Bounded Queues

Before deploying Phase 2+ sensors on any Linux host, preflight checks must verify and log:
- Kernel version & BTF availability (`/sys/kernel/btf/vmlinux`)
- LSM / kernel lockdown mode (`/sys/kernel/security/lockdown`)
- `cgroup v2` unified hierarchy mount
- `systemd-journald` / `auditd` availability & cursor state
- Monitored mount filesystem types (flagging unsupported remote/network FS)

Every asynchronous sensor stage must enforce **explicit bounded queues and overflow policies**:
- `fanotify` kernel queue -> on `FAN_Q_OVERFLOW` or `FAN_FS_ERROR`, emit `coverage_degraded` alert and reset baseline state cleanly.
- eBPF ring buffer -> bounded per-CPU ring; track and report dropped-event counters on saturation.
- Journal / audit ingest -> persist `(boot_id, cursor/serial)` and raise `coverage_degraded` on cursor gaps.
- Hash / entropy worker pool -> fixed bounded channel + thread count; drop-oldest or sample-shedding with counter increment (never unbounded allocation).
- Alert dispatch (`AF_UNIX` to `kavach-notify`) -> non-blocking bounded ring; `journald`/JSONL remains authoritative if no user notifier is connected.

---

## 3. Engineering & Zero-Bug Quality Gates

Every phase must pass all of the following before moving to the next:
1. **Strict Compiler & Lint Hygiene:**
   - `cargo build --workspace` and `cargo build --workspace --features active-containment`
   - `cargo clippy --workspace --all-targets -- -D warnings`
   - `cargo fmt --check` (leaving `crates/kavach-core/src/keys.rs` untouched)
   - Verify default Phase 1–3 builds compile **without** `active-containment`.
2. **Deterministic Unit + Property/Adversarial Tests:**
   - Edge-case and malformed-input tests for every parser, ring buffer, path/identity filter, `AF_UNIX` wire handler, and overflow/cursor-gap condition (no `.unwrap()` on untrusted input).
   - Adversarial simulations: high-entropy burst in `/home`, `cargo build` workload under identity-aware policy, periodic C2 flow jitter, and PAM/`systemd` persistence sequences.
3. **Fail-Closed & Compile-Time Safety Invariants:**
   - Phase 1–3 binaries contain zero compiled host-mutation paths (`#[cfg(feature = "active-containment")]`).
   - Graceful `SIGTERM`/`SIGINT` teardown flushes logs and closes `fanotify`/`AF_UNIX`/eBPF handles cleanly.
4. **Live Hardware Soak & Binding Benchmark Discipline:**
   - Live Observer soak alongside real `cargo build` / desktop workloads confirming zero panics, zero false positives, and zero dGPU wakeups.
   - **Binding across ALL agents:** Every performance number quoted anywhere (CPU overhead %, RSS MB, inference latency, throughput) **must ship with the exact measurement command and raw tool output in the same commit**.

---

## 4. Phased Execution Plan

### Phase 1 — Completed & Verified
- Linux NPU probe (`/dev/accel/accel0`, PCI `1022:1502`, `amdxdna`, `/opt/xilinx/xrt`) reporting `Native SIMD CPU Baseline`.
- Cross-platform `SecurityEventKind`, `ElfIdentity`, watch-root/exclusion helpers (`..` rejected).
- `active-containment` compile-time gate + `kavach-sensors` `AF_UNIX` Observer socket (`SO_PEERCRED`, 50 ms timeouts, `0o600` runtime-dir path) + Linux Observer loop.

### Phase 2 — Live Linux Telemetry (Antigravity — Next)
1. **Event Provenance Refactor (`kavach-events`):** Retain `SecurityEventKind` natively in `EventSequenceTracker` alongside optional `EventSourceMetadata` (`Journal | Audit | Ebpf`, cursor/serial, boot ID, raw event ID) instead of lossy Windows `CriticalEventId` conversion.
2. **Collector-Isolated `fanotify` Tripwire:** Dedicated `kavach-fanotify-collector` handling `FAN_CLASS_NOTIF | FAN_REPORT_FID | FAN_REPORT_DIR_FID | FAN_REPORT_NAME | FAN_REPORT_PIDFD` + `FAN_MARK_MOUNT` on `/home`, `/etc`, `/opt`, keying by `(mount_id, file_handle/inode, generation)`, async post-`FAN_CLOSE_WRITE` 4 KB sampling with bounded `(dev, inode, mtime, size)` cache, identity-aware workload suppression, and `coverage_degraded` alerts on `FAN_Q_OVERFLOW`/`FAN_FS_ERROR`.
3. **Isolated `aya` eBPF (`kavach-ebpf` + `xtask`):** Separate BPF crate + `xtask` build pipeline (excluded from default `cargo test --workspace`). Attach stable tracepoints (`sched_process_exec`, `sched_process_exit`, `fork`, `inet_sock_set_state`) + bounded send/packet timing into `TcnEngine` & `EventSequenceTracker`. Dedicated ADR before any `unsafe` adapter.
4. **Authoritative Journal / Audit Ingest:** Direct `sd-journal` access (`systemd-journal` group) with `(boot_id, cursor)` persistence and cursor-gap `coverage_degraded` reporting (optional passive `auditd` netlink if `CAP_AUDIT_READ` permitted).
5. **User-Session Desktop Alerts (`kavach-notify`):** Authenticated `AF_UNIX` alert stream read by a lightweight `systemd --user` notifier posting to its own session D-Bus.

### Phase 3 — Split `systemd` Packaging & Hardening (Antigravity)
- Separate unit definitions for collector, eBPF loader, detector (`RuntimeDirectory=kavach`, `RuntimeDirectoryMode=0750`, `User=kavach`, `ProtectSystem=strict`, `ProtectHome=read-only`, `PrivateTmp=yes`, `PrivateDevices=no`, per-component `SystemCallFilter` and `LimitMEMLOCK` scoped strictly to the BPF loader).
- Verify with `systemd-analyze security` and clean start/stop/restart lifecycle tests.

### Phase 4 — ADR-Level Review, Broker Split & Opt-In Active Containment
- **Requires formal ADR/threat-model sign-off before coding.**
- `systemd` socket activation (`LISTEN_FDS` in `/run/kavach`) between unprivileged `kavach-detector` and privileged `kavach-broker`, validating `SO_PEERCRED` + detector instance ID + monotonic sequence.
- Extend `Verdict` contract cleanly: retain `target_process_start_filetime` as Windows-only unless an explicit platform/clock flag declares Linux `/proc/<pid>/stat` field 22 ticks (validated with `pidfd` before mutation), and design protocol v2 for general cross-platform containment.
- Separate detector/broker feature graphs (`active-containment` compiled only into broker).
- `SIGSTOP` / cgroup v2 `cgroup.freeze` and idempotent, crash-safe `inet kavach` `nftables` drop table.

### Phase 5 — Physical XDNA 1 (`aie2`) Dispatch & Crossover Evaluation
1. Reproducible XRT-only smoke test on `[0000:06:00.1] RyzenAI-npu1` (`open`, `.xclbin` load, BO transfer, launch, completion, CPU parity).
2. `mlir-aie`/IRON + minimal XRT shim (only after smoke test succeeds, with explicit FFI/`unsafe` ADR) or pinned Linux Vitis AI EP if proven viable.
3. End-to-end latency & power/CPU benchmark vs. CPU baseline across batch sizes and queue delays; retain CPU baseline if no realistic model reaches crossover.
