# ADR 011: Linux eBPF Telemetry Boundary, Tracepoint Selection, and `aya` Adapter

**Status:** Accepted (Phase 2 Step 5 Gate)  
**Date:** December 2026  
**Author:** Kavach-NPU Engineering  
**Components Affected:** `kavach-ebpf`, `xtask`, `kavach-sensors/src/linux_ebpf.rs`, `src/main.rs`  
**Related:** ADR 010 (Linux-Primary Architecture & Capability Bounds)

---

## 1. Context & Problem Statement

Phase 2 requires kernel-level Linux telemetry for:
1. **Head 2 (`kavach-beacon` / `TcnEngine`):** Inter-packet timing deltas ($\Delta t$), payload lengths, and flow lifecycles without `libpcap` overhead.
2. **Head 3 (`kavach-events` / `EventSubscriber`):** Canonical process execution (`exec`) and fork/exit lineage.

Three host constraints discovered during preflight (`kavach-npu preflight`) govern this design:
- Host LSM lockdown is **`[integrity]`**, which restricts arbitrary kernel-memory inspection and favors stable kernel tracepoints over kprobes.
- Only `stable-x86_64-unknown-linux-gnu`, `clang 21.1.8`, and `bpftool v7.7.0` are installed (no `nightly` toolchain or `bpf-linker`, and no `libbpf-dev` headers).
- Project rules prohibit introducing unreviewed `unsafe` blocks into Rust application code and require default `cargo test --workspace` to run cleanly without root or `CAP_BPF`.

---

## 2. Decision

1. **Stable Kernel Tracepoints Only (CO-RE BTF):**
   - Process lineage: `sched/sched_process_exec`, `sched/sched_process_fork`, `sched/sched_process_exit`.
   - Network flow & timing: `sock/inet_sock_set_state` (connection lifecycle) and `tcp/tcp_probe` (outbound/inbound TCP packet timing and `data_len` without `tcp_cleanup_rbuf` application-read bias).
   - Avoids unstable kprobes (`tcp_sendmsg` / `tcp_cleanup_rbuf`) as primary sources.

2. **Decoupled `kavach-ebpf` + `xtask` Build Pipeline:**
   - Kernel-side CO-RE C probes live in `kavach-ebpf/bpf/kavach_probes.bpf.c` using `vmlinux.h` generated from `/sys/kernel/btf/vmlinux` via `bpftool btf dump`.
   - `xtask` (`cargo xtask build-ebpf`) invokes `clang -target bpf -O2 -g` to produce `kavach-ebpf/target/kavach_probes.bpf.o`.
   - Default `cargo build --workspace` and `cargo test --workspace` never invoke BPF compilation or require `CAP_BPF` / root.

3. **Zero-`unsafe` User-Space `aya` Adapter (`kavach-sensors/src/linux_ebpf.rs`):**
   - Uses `aya` (`aya::Ebpf::load_file`, `TracePoint`, `RingBuf`) exclusively behind a narrow adapter in `kavach-sensors`.
   - Decodes fixed-width 96-byte ring-buffer records via safe slice reads (`from_le_bytes`) — **zero `unsafe` blocks in workspace Rust code**.
   - Routes decoded records into bounded `crossbeam_channel::bounded(2048)` queues feeding `TcnEngine` and `EventSubscriber`, preserving `EventSource::Ebpf` provenance.
   - Tracks ring-buffer drops / queue saturation and emits `CoverageDegradedReason::EbpfRingBufferDropped` when events are dropped or `EPERM` occurs unprivileged.

4. **Privilege Isolation:**
   - Attaching eBPF probes requires `CAP_BPF` + `CAP_PERFMON` + `LimitMEMLOCK=infinity` (Phase 3 isolated unit/loader). Running `kavach-npu` without those capabilities gracefully reports `EbpfInitError::PermissionDenied` (`coverage_degraded`) and continues running journal/observer telemetry.

---

## 3. Alternatives Considered

| Alternative | Pros | Cons | Decision |
| :--- | :--- | :--- | :--- |
| **`aya-ebpf` Rust kernel crate** | Single language | Requires `nightly` Rust + `rust-src` + `bpf-linker`, none installed on target host | Deferred; CO-RE C + `clang` + `aya` user-space works cleanly on `stable` |
| **`kprobe/tcp_sendmsg` + `tcp_cleanup_rbuf`** | Captures send syscalls | Fragile across kernel versions; `tcp_cleanup_rbuf` reflects app reads, not wire arrival | Rejected in favor of `sock/inet_sock_set_state` + `tcp/tcp_probe` |
| **Unbounded `Vec` or raw `transmute` on ring bytes** | Minimal boilerplate | Introduces `unsafe` pointer/transmute and OOM risk | Rejected; fixed 96-byte safe slice decoding + bounded channels |
