# eBPF Monitoring Layer

Kernel-level syscall and network event capture using eBPF.

## Files
| File | Description |
|------|-------------|
| `probes/syscall_monitor.bpf.c` | Tracepoint programs for `raw_syscalls/sys_enter` + `sys_exit` |
| `probes/network_monitor.bpf.c` | kprobes for `tcp_v4_connect` and `inet_csk_accept` |
| `loader/loader.py` | Userspace loader: attaches probes, polls ring buffer, forwards events |

## Prerequisites
- Linux kernel ≥ 5.8 with BTF enabled (`/sys/kernel/btf/vmlinux` must exist)
- `clang`, `llvm`, `libbpf-dev`, `bpftool` — matching the **target kernel version**
- Root or `CAP_BPF + CAP_SYS_ADMIN` capabilities

## Compilation (CO-RE approach — native Linux required)

The `.bpf.c` probes use **CO-RE** (Compile Once, Run Everywhere) with `vmlinux.h`.
This header must be generated from the **running kernel's BTF data**:

```bash
# Step 1: Generate vmlinux.h from the running kernel
bpftool btf dump file /sys/kernel/btf/vmlinux format c > probes/vmlinux.h

# Step 2: Compile both probes to BPF object files
clang -O2 -g -target bpf -D__TARGET_ARCH_x86 \
      -I./probes \
      -I/usr/include/x86_64-linux-gnu \
      -c probes/syscall_monitor.bpf.c -o probes/syscall_monitor.bpf.o

clang -O2 -g -target bpf -D__TARGET_ARCH_x86 \
      -I./probes \
      -I/usr/include/x86_64-linux-gnu \
      -c probes/network_monitor.bpf.c -o probes/network_monitor.bpf.o
```

> **Deployment constraint**: CO-RE compilation requires `bpftool` built for the
> **exact target kernel**. On the thesis demo environment (Windows 11 / WSL2 kernel 6.6,
> Docker Desktop), the Ubuntu 22.04 `bpftool` (built for kernel 5.15) cannot parse the
> WSL2 6.6 BTF. Compilation and deployment therefore require a native Ubuntu 22.04+ host
> with a matching kernel, or a purpose-built build container.
>
> **In the thesis demo, the eBPF monitoring role is fulfilled by Falco** (deployed via Helm
> with `driver.kind=modern_ebpf`), which uses the same kernel 6.6 BTF under the hood.
> The custom eBPF probes here are designed for production bare-metal / production-grade
> Linux deployments where full control over the kernel monitoring pipeline is required.

## Quick run (BCC runtime-compilation mode, native Linux only)
```bash
sudo python loader/loader.py --verbose --output stdout
```

## Event Schema (JSON lines output)
```json
{
  "timestamp_ns": 1700000000000000000,
  "pid": 1234,
  "tgid": 1234,
  "uid": 0,
  "gid": 0,
  "syscall_nr": 59,
  "syscall_name": "execve",
  "args": [140234567890, 0, 0, 0, 0, 0],
  "comm": "sh",
  "filename": "/bin/sh",
  "container_id_hash": 3829471928,
  "ret": 0,
  "threat_score": 0.0,
  "anomaly_label": "unknown"
}
```
