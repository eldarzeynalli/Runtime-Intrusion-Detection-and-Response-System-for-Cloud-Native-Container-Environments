// SPDX-License-Identifier: GPL-2.0
// network_monitor.bpf.c
//
// eBPF kprobes for network-level monitoring:
//   - tcp_connect: outbound connection attempts
//   - inet_csk_accept: accepted inbound connections
//
// Events are pushed to the same `events` ring buffer used by syscall_monitor
// but with a distinct event_type field so userspace can demultiplex.

#include <vmlinux.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_endian.h>

#define TASK_COMM_LEN 16

// ---------------------------------------------------------------------------
// Network event structure
// ---------------------------------------------------------------------------

struct net_event {
    __u64  timestamp_ns;
    __u32  pid;
    __u32  tgid;
    __u8   event_type;       // 1 = connect, 2 = accept
    __u8   ip_version;       // 4 or 6
    __u8   protocol;         // IPPROTO_TCP / IPPROTO_UDP
    __u8   _pad;
    __u32  saddr_v4;
    __u32  daddr_v4;
    __u16  sport;
    __u16  dport;
    char   comm[TASK_COMM_LEN];
    __u32  container_id_hash;
};

// Reuse the same ring buffer declared in syscall_monitor.bpf.c
// In a real build these would be in a shared header / vmlinux map.
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 24);
} net_events SEC(".maps");

// ---------------------------------------------------------------------------
// kprobe: tcp_v4_connect
// ---------------------------------------------------------------------------

SEC("kprobe/tcp_v4_connect")
int BPF_KPROBE(kprobe_tcp_v4_connect, struct sock *sk) {
    struct net_event *e = bpf_ringbuf_reserve(&net_events, sizeof(*e), 0);
    if (!e)
        return 0;

    __u64 pid_tgid = bpf_get_current_pid_tgid();
    e->timestamp_ns      = bpf_ktime_get_ns();
    e->pid               = (__u32)pid_tgid;
    e->tgid              = (__u32)(pid_tgid >> 32);
    e->event_type        = 1;
    e->ip_version        = 4;
    e->protocol          = IPPROTO_TCP;
    e->container_id_hash = (__u32)bpf_get_current_cgroup_id();
    bpf_get_current_comm(&e->comm, sizeof(e->comm));

    // Read source/dest addresses from the sock struct
    BPF_CORE_READ_INTO(&e->saddr_v4, sk, __sk_common.skc_rcv_saddr);
    BPF_CORE_READ_INTO(&e->daddr_v4, sk, __sk_common.skc_daddr);
    BPF_CORE_READ_INTO(&e->sport,    sk, __sk_common.skc_num);
    BPF_CORE_READ_INTO(&e->dport,    sk, __sk_common.skc_dport);
    e->dport = bpf_ntohs(e->dport);

    bpf_ringbuf_submit(e, 0);
    return 0;
}

// ---------------------------------------------------------------------------
// kretprobe: inet_csk_accept  (inbound accepted connections)
// ---------------------------------------------------------------------------

SEC("kretprobe/inet_csk_accept")
int BPF_KRETPROBE(kretprobe_inet_csk_accept, struct sock *sk) {
    if (!sk)
        return 0;

    struct net_event *e = bpf_ringbuf_reserve(&net_events, sizeof(*e), 0);
    if (!e)
        return 0;

    __u64 pid_tgid = bpf_get_current_pid_tgid();
    e->timestamp_ns      = bpf_ktime_get_ns();
    e->pid               = (__u32)pid_tgid;
    e->tgid              = (__u32)(pid_tgid >> 32);
    e->event_type        = 2;
    e->ip_version        = 4;
    e->protocol          = IPPROTO_TCP;
    e->container_id_hash = (__u32)bpf_get_current_cgroup_id();
    bpf_get_current_comm(&e->comm, sizeof(e->comm));

    BPF_CORE_READ_INTO(&e->saddr_v4, sk, __sk_common.skc_rcv_saddr);
    BPF_CORE_READ_INTO(&e->daddr_v4, sk, __sk_common.skc_daddr);
    BPF_CORE_READ_INTO(&e->sport,    sk, __sk_common.skc_num);
    BPF_CORE_READ_INTO(&e->dport,    sk, __sk_common.skc_dport);
    e->dport = bpf_ntohs(e->dport);

    bpf_ringbuf_submit(e, 0);
    return 0;
}

char _license[] SEC("license") = "GPL";
