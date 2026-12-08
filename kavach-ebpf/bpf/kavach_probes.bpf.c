// SPDX-License-Identifier: MIT
// Kavach-NPU CO-RE eBPF probes (stable kernel tracepoints only, per ADR 011).

#include "vmlinux.h"

#define SEC(name) __attribute__((section(name), used))
#define __always_inline inline __attribute__((always_inline))

// Minimal BPF map & helper declarations (self-contained, no external libbpf-dev required).
#define BPF_MAP_TYPE_ARRAY 2
#define BPF_MAP_TYPE_RINGBUF 27
#define AF_INET 2
#define AF_INET6 10

#define __uint(name, val) int (*name)[val]
#define __type(name, val) typeof(val) *name

static void *(*bpf_ringbuf_reserve)(void *ringbuf, __u64 size, __u64 flags) = (void *)131;
static void (*bpf_ringbuf_submit)(void *data, __u64 flags) = (void *)132;
static void *(*bpf_map_lookup_elem)(void *map, const void *key) = (void *)1;
static __u64 (*bpf_ktime_get_ns)(void) = (void *)5;
static __u64 (*bpf_get_current_pid_tgid)(void) = (void *)14;
static __u64 (*bpf_get_current_uid_gid)(void) = (void *)15;
static long (*bpf_get_current_comm)(void *buf, __u32 size_of_buf) = (void *)16;
static long (*bpf_probe_read_kernel)(void *dst, __u32 size, const void *unsafe_ptr) = (void *)113;
static long (*bpf_probe_read_kernel_str)(void *dst, __u32 size, const void *unsafe_ptr) = (void *)115;

// Fixed 96-byte wire event matching crates/kavach-sensors/src/linux_ebpf.rs.
struct kavach_bpf_event {
    __u64 timestamp_ns;
    __u32 pid;
    __u32 uid;
    __u16 kind;       // 1=ProcessExec, 2=ProcessExit, 3=TcpProbe, 4=SockState
    __u16 family;
    __u16 sport;
    __u16 dport;
    __u32 payload_bytes;
    __u16 protocol;
    __u8 direction;   // 0=Outbound, 1=Inbound
    __u8 new_state;
    __u8 src_ip[16];
    __u8 dst_ip[16];
    char comm_or_path[32];
};

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 256 * 1024);
} EVENTS SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u64);
} DROPS SEC(".maps");

static __always_inline void increment_drops(void) {
    __u32 key = 0;
    __u64 *cnt = bpf_map_lookup_elem(&DROPS, &key);
    if (cnt) {
        __sync_fetch_and_add(cnt, 1);
    }
}

static __always_inline struct kavach_bpf_event *reserve_event(__u16 kind) {
    struct kavach_bpf_event *ev = bpf_ringbuf_reserve(&EVENTS, sizeof(*ev), 0);
    if (!ev) {
        increment_drops();
        return 0;
    }
    __builtin_memset(ev, 0, sizeof(*ev));
    ev->timestamp_ns = bpf_ktime_get_ns();
    ev->pid = (__u32)(bpf_get_current_pid_tgid() >> 32);
    ev->uid = (__u32)(bpf_get_current_uid_gid() & 0xFFFFFFFF);
    ev->kind = kind;
    return ev;
}

SEC("tracepoint/sched/sched_process_exec")
int handle_sched_process_exec(struct trace_event_raw_sched_process_exec *ctx) {
    struct kavach_bpf_event *ev = reserve_event(1);
    if (!ev) {
        return 0;
    }
    __u32 loc = ctx->__data_loc_filename;
    __u16 offset = (__u16)(loc & 0xFFFF);
    const char *filename = (const char *)ctx + offset;
    bpf_probe_read_kernel_str(ev->comm_or_path, sizeof(ev->comm_or_path), filename);
    bpf_ringbuf_submit(ev, 0);
    return 0;
}

SEC("tracepoint/sched/sched_process_exit")
int handle_sched_process_exit(struct trace_event_raw_sched_process_exit *ctx) {
    struct kavach_bpf_event *ev = reserve_event(2);
    if (!ev) {
        return 0;
    }
    bpf_get_current_comm(ev->comm_or_path, sizeof(ev->comm_or_path));
    bpf_ringbuf_submit(ev, 0);
    return 0;
}

SEC("tracepoint/tcp/tcp_probe")
int handle_tcp_probe(struct trace_event_raw_tcp_probe *ctx) {
    struct kavach_bpf_event *ev = reserve_event(3);
    if (!ev) {
        return 0;
    }
    ev->family = ctx->family;
    ev->sport = ctx->sport;
    ev->dport = ctx->dport;
    ev->payload_bytes = (__u32)ctx->data_len;
    ev->protocol = 6;
    ev->direction = 0;

    if (ctx->family == AF_INET) {
        // sockaddr_in: family(2) + port(2) + sin_addr(4) at offset 4.
        bpf_probe_read_kernel(ev->src_ip, 4, ctx->saddr + 4);
        bpf_probe_read_kernel(ev->dst_ip, 4, ctx->daddr + 4);
    } else if (ctx->family == AF_INET6) {
        // sockaddr_in6: family(2) + port(2) + flowinfo(4) + sin6_addr(16) at offset 8.
        bpf_probe_read_kernel(ev->src_ip, 16, ctx->saddr + 8);
        bpf_probe_read_kernel(ev->dst_ip, 16, ctx->daddr + 8);
    }
    bpf_get_current_comm(ev->comm_or_path, sizeof(ev->comm_or_path));
    bpf_ringbuf_submit(ev, 0);
    return 0;
}

SEC("tracepoint/sock/inet_sock_set_state")
int handle_inet_sock_set_state(struct trace_event_raw_inet_sock_set_state *ctx) {
    struct kavach_bpf_event *ev = reserve_event(4);
    if (!ev) {
        return 0;
    }
    ev->family = ctx->family;
    ev->protocol = ctx->protocol;
    ev->sport = ctx->sport;
    ev->dport = ctx->dport;
    ev->new_state = (__u8)(ctx->newstate & 0xFF);
    if (ctx->family == AF_INET) {
        __builtin_memcpy(ev->src_ip, ctx->saddr, 4);
        __builtin_memcpy(ev->dst_ip, ctx->daddr, 4);
    } else if (ctx->family == AF_INET6) {
        __builtin_memcpy(ev->src_ip, ctx->saddr_v6, 16);
        __builtin_memcpy(ev->dst_ip, ctx->daddr_v6, 16);
    }
    bpf_get_current_comm(ev->comm_or_path, sizeof(ev->comm_or_path));
    bpf_ringbuf_submit(ev, 0);
    return 0;
}

char LICENSE[] SEC("license") = "Dual MIT/GPL";
