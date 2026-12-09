# ADR 011: Linux eBPF Telemetry Boundary, Tracepoint Selection, and `aya` Adapter

**Status:** Accepted (Phase 2 Step 5 Gate; Amended 2026-12-09 for 320-byte Ring Event)  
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
   - Decodes fixed-width 320-byte ring-buffer records (`64`-byte header + `256`-byte `comm_or_path`, amended from initial 96-byte layout) via safe slice reads (`from_ne_bytes`) — **zero `unsafe` blocks in workspace Rust code**.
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
| **Unbounded `Vec` or raw `transmute` on ring bytes** | Minimal boilerplate | Introduces `unsafe` pointer/transmute and OOM risk | Rejected; fixed 320-byte safe slice decoding + bounded channels |

---

## 4. Amendment 1 (2026-12-09): Expanding `comm_or_path` to 256 Bytes (320-Byte Frame)

- **Context:** The initial 96-byte `struct kavach_bpf_event` reserved only 32 bytes for `comm_or_path` (`31` UTF-8 bytes + NUL). Deeply nested execution paths (such as `/home/<user>/.cache/...` or multi-level `/tmp/...` staging paths exceeding 31 bytes) were truncated before matching `is_suspicious_exec_path`.
- **Decision:** Expand `char comm_or_path[32]` to `char comm_or_path[256]` (`EBPF_EVENT_WIRE_SIZE = 320`, 64-byte aligned fixed wire frame) and expand `EVENTS` ring-buffer `max_entries` to `512 * 1024` bytes.
- **Safety Invariant:** Because `reserve_event` allocates `struct kavach_bpf_event` inside kernel ringbuf memory via `bpf_ringbuf_reserve` rather than on the 512-byte BPF stack, expanding the event struct to 320 bytes adds zero BPF stack pressure while eliminating variable-length parser loops on user space (`from_ne_bytes` + `&buf[64..320]` remain 100% safe Rust). Also fall back to `bpf_get_current_comm` if `bpf_probe_read_kernel_str` returns `<= 0`.
