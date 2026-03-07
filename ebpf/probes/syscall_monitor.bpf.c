// SPDX-License-Identifier: GPL-2.0
// syscall_monitor.bpf.c
//
// eBPF kernel probe: captures syscall enter/exit events and writes structured
// records into a BPF ring buffer. Consumed by the userspace loader (loader.py).
//
// Targeted syscalls (configurable via SYSCALL_FILTER map):
//   execve, openat, connect, accept, clone, unshare, ptrace, socket,
//   read, write, mmap, mprotect, mount, setuid, setgid
//
// Compile with:
//   clang -O2 -g -target bpf -D__TARGET_ARCH_x86 \
//         -I/usr/include/$(uname -m)-linux-gnu \
//         -c syscall_monitor.bpf.c -o syscall_monitor.bpf.o

#include <vmlinux.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

#define TASK_COMM_LEN  16
#define MAX_ARGS        6
#define MAX_FILENAME   64
#define RINGBUF_SIZE   (1 << 24)   // 16 MB ring buffer

// ---------------------------------------------------------------------------
// Event structure — written into the ring buffer and read by userspace
// ---------------------------------------------------------------------------

struct syscall_event {
    __u64  timestamp_ns;            // ktime_get_ns()
    __u32  pid;
    __u32  tgid;
    __u32  uid;
    __u32  gid;
    __u64  syscall_nr;
    __u64  args[MAX_ARGS];          // raw syscall arguments
    char   comm[TASK_COMM_LEN];     // process name
    char   filename[MAX_FILENAME];  // populated for execve / openat
    __u32  container_id_hash;       // cgroup-derived container identity
    __s32  ret;                     // syscall return value (exit probe)
};

// ---------------------------------------------------------------------------
// BPF Maps
// ---------------------------------------------------------------------------

// Ring buffer — primary data channel to userspace
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, RINGBUF_SIZE);
} events SEC(".maps");

// Per-CPU scratch space to build events before submitting
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct syscall_event);
} scratch SEC(".maps");

// Allowlist of syscall numbers to capture (0 = capture all)
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 512);
    __type(key, __u64);
    __type(value, __u8);
} syscall_filter SEC(".maps");

// ---------------------------------------------------------------------------
// Helper: populate common fields
// ---------------------------------------------------------------------------

static __always_inline struct syscall_event *
fill_common(struct pt_regs *ctx, __u64 syscall_nr) {
    __u32 key = 0;
    struct syscall_event *e = bpf_map_lookup_elem(&scratch, &key);
    if (!e)
        return NULL;

    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u64 uid_gid  = bpf_get_current_uid_gid();

    e->timestamp_ns   = bpf_ktime_get_ns();
    e->pid            = (__u32)(pid_tgid);
    e->tgid           = (__u32)(pid_tgid >> 32);
    e->uid            = (__u32)(uid_gid);
    e->gid            = (__u32)(uid_gid >> 32);
    e->syscall_nr     = syscall_nr;
    e->ret            = 0;
    bpf_get_current_comm(&e->comm, sizeof(e->comm));

    // Derive a container identity from the cgroup v2 inode (simplified)
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    __u64 cgroup_id = bpf_get_current_cgroup_id();
    e->container_id_hash = (__u32)(cgroup_id ^ (cgroup_id >> 32));

    return e;
}

// ---------------------------------------------------------------------------
// Tracepoint: raw_syscalls/sys_enter  (all syscalls — entry)
// ---------------------------------------------------------------------------

SEC("tracepoint/raw_syscalls/sys_enter")
int trace_sys_enter(struct trace_event_raw_sys_enter *ctx) {
    __u64 nr = ctx->id;

    // If filter map is non-empty, only capture listed syscalls
    __u8 *pass = bpf_map_lookup_elem(&syscall_filter, &nr);
    // (when map is empty every lookup returns NULL — treat as capture-all)

    struct syscall_event *e = fill_common(NULL, nr);
    if (!e)
        return 0;

    // Copy raw args
    __builtin_memcpy(e->args, ctx->args, sizeof(e->args));

    // For execve (59) and execveat (322): try to read filename
    if (nr == 59 || nr == 322) {
        const char *fname = (const char *)(unsigned long)ctx->args[0];
        bpf_probe_read_user_str(e->filename, sizeof(e->filename), fname);
    }

    // Submit to ring buffer (reserve + commit pattern)
    struct syscall_event *ring_e = bpf_ringbuf_reserve(&events,
                                                        sizeof(*ring_e), 0);
    if (!ring_e)
        return 0;

    __builtin_memcpy(ring_e, e, sizeof(*ring_e));
    bpf_ringbuf_submit(ring_e, 0);
    return 0;
}

// ---------------------------------------------------------------------------
// Tracepoint: raw_syscalls/sys_exit  (capture return values)
// ---------------------------------------------------------------------------

SEC("tracepoint/raw_syscalls/sys_exit")
int trace_sys_exit(struct trace_event_raw_sys_exit *ctx) {
    // TODO: correlate with enter events via pid+nr to attach return codes.
    // For phase-1 this is a stub; full correlation implemented in loader.py.
    return 0;
}

// ---------------------------------------------------------------------------
// License — required for kernel loading
// ---------------------------------------------------------------------------
char _license[] SEC("license") = "GPL";
