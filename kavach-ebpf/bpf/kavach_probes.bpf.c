// SPDX-License-Identifier: MIT
// Kavach-NPU CO-RE eBPF probes (raw_tp BTF attachment; zero tracefs /sys/kernel/tracing dependency).

#include "vmlinux.h"

#define SEC(name) __attribute__((section(name), used))
#define __always_inline inline __attribute__((always_inline))

// Minimal BPF map & helper declarations (self-contained, no external libbpf-dev required).
#define BPF_MAP_TYPE_ARRAY 2
#define BPF_MAP_TYPE_RINGBUF 27
#define AF_INET 2
#define AF_INET6 10
#define PF_KTHREAD 0x00200000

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
static void *(*bpf_get_current_task)(void) = (void *)35;

#define CORE_READ_INTO(dst, src, field) \
    bpf_probe_read_kernel((dst), sizeof(*(dst)), __builtin_preserve_access_index(&(src)->field))

// Fixed 320-byte wire event matching crates/kavach-sensors/src/linux_ebpf.rs.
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
    char comm_or_path[256];
};

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 512 * 1024);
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

static __always_inline int is_kernel_thread_context(void) {
    __u32 pid = (__u32)(bpf_get_current_pid_tgid() >> 32);
    if (pid == 0) {
        return 1;
    }
    const struct task_struct *task = (const struct task_struct *)bpf_get_current_task();
    if (!task) {
        return 1;
    }
    unsigned int flags = 0;
    if (bpf_probe_read_kernel(&flags, sizeof(flags), __builtin_preserve_access_index(&task->flags)) < 0) {
        return 1;
    }
    return (flags & PF_KTHREAD) ? 1 : 0;
}

static __always_inline struct kavach_bpf_event *reserve_event(__u16 kind) {
    if (is_kernel_thread_context()) {
        return 0;
    }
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

static __always_inline void fill_sock_fields(struct kavach_bpf_event *ev, const struct sock *sk) {
    __u16 family = 0;
    __u16 sport = 0;
    __be16 dport_be = 0;

    CORE_READ_INTO(&family, sk, __sk_common.skc_family);
    CORE_READ_INTO(&sport, sk, __sk_common.skc_num);
    CORE_READ_INTO(&dport_be, sk, __sk_common.skc_dport);

    ev->family = family;
    ev->sport = sport;
    ev->dport = (__u16)__builtin_bswap16(dport_be);

    if (family == AF_INET) {
        bpf_probe_read_kernel(ev->src_ip, 4, __builtin_preserve_access_index(&sk->__sk_common.skc_rcv_saddr));
        bpf_probe_read_kernel(ev->dst_ip, 4, __builtin_preserve_access_index(&sk->__sk_common.skc_daddr));
    } else if (family == AF_INET6) {
        bpf_probe_read_kernel(ev->src_ip, 16, __builtin_preserve_access_index(&sk->__sk_common.skc_v6_rcv_saddr));
        bpf_probe_read_kernel(ev->dst_ip, 16, __builtin_preserve_access_index(&sk->__sk_common.skc_v6_daddr));
    }
}

SEC("raw_tp/sched_process_exec")
int handle_sched_process_exec(struct bpf_raw_tracepoint_args *ctx) {
    struct kavach_bpf_event *ev = reserve_event(1);
    if (!ev) {
        return 0;
    }
    const struct linux_binprm *bprm = (const struct linux_binprm *)ctx->args[2];
    const char *filename = 0;
    if (bprm) {
        CORE_READ_INTO(&filename, bprm, filename);
    }
    long n = 0;
    if (filename) {
        n = bpf_probe_read_kernel_str(ev->comm_or_path, sizeof(ev->comm_or_path), filename);
    }
    if (n <= 0) {
        bpf_get_current_comm(ev->comm_or_path, sizeof(ev->comm_or_path));
    }
    bpf_ringbuf_submit(ev, 0);
    return 0;
}

SEC("raw_tp/sched_process_exit")
int handle_sched_process_exit(struct bpf_raw_tracepoint_args *ctx) {
    (void)ctx;
    struct kavach_bpf_event *ev = reserve_event(2);
    if (!ev) {
        return 0;
    }
    bpf_get_current_comm(ev->comm_or_path, sizeof(ev->comm_or_path));
    bpf_ringbuf_submit(ev, 0);
    return 0;
}

SEC("raw_tp/tcp_probe")
int handle_tcp_probe(struct bpf_raw_tracepoint_args *ctx) {
    const struct sock *sk = (const struct sock *)ctx->args[0];
    const struct sk_buff *skb = (const struct sk_buff *)ctx->args[1];
    if (!sk) {
        return 0;
    }
    struct kavach_bpf_event *ev = reserve_event(3);
    if (!ev) {
        return 0;
    }
    fill_sock_fields(ev, sk);
    ev->protocol = 6;
    ev->direction = 0;
    if (skb) {
        unsigned int pkt_len = 0;
        CORE_READ_INTO(&pkt_len, skb, len);
        ev->payload_bytes = (__u32)pkt_len;
    }
    bpf_get_current_comm(ev->comm_or_path, sizeof(ev->comm_or_path));
    bpf_ringbuf_submit(ev, 0);
    return 0;
}

SEC("raw_tp/inet_sock_set_state")
int handle_inet_sock_set_state(struct bpf_raw_tracepoint_args *ctx) {
    const struct sock *sk = (const struct sock *)ctx->args[0];
    if (!sk) {
        return 0;
    }
    struct kavach_bpf_event *ev = reserve_event(4);
    if (!ev) {
        return 0;
    }
    fill_sock_fields(ev, sk);
    __u16 proto = 0;
    CORE_READ_INTO(&proto, sk, sk_protocol);
    ev->protocol = proto;
    ev->new_state = (__u8)(ctx->args[2] & 0xFF);
    bpf_get_current_comm(ev->comm_or_path, sizeof(ev->comm_or_path));
    bpf_ringbuf_submit(ev, 0);
    return 0;
}

char LICENSE[] SEC("license") = "Dual MIT/GPL";
