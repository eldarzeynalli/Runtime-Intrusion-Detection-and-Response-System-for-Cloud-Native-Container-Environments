# ebpf/Dockerfile
# eBPF loader image — runs as a privileged DaemonSet pod on each node.
#
# Requirements:
#   - Linux kernel 5.8+ with BTF enabled (/sys/kernel/btf/vmlinux)
#   - CAP_BPF, CAP_SYS_ADMIN, CAP_SYS_RESOURCE
#   - Host PID namespace (optional, for container ID correlation)

FROM python:3.11-slim

# Install BCC runtime (eBPF framework)
# Note: BCC requires kernel headers to be present at runtime on the host.
# The /lib/modules and /usr/src paths are volume-mounted from the host.
RUN apt-get update && apt-get install -y --no-install-recommends \
        bpfcc-tools \
        python3-bpfcc \
        libbpf-dev \
        linux-headers-generic \
        curl \
        && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Install Python dependencies
COPY ebpf/requirements.txt requirements.txt
RUN pip install --no-cache-dir -r requirements.txt

# Copy eBPF source files
COPY ebpf/ /app/

ENV PYTHONUNBUFFERED=1 \
    BPF_PROBE_PATH=/app/probes

# The loader runs as root (required for eBPF)
# It is isolated by the DaemonSet's securityContext/capabilities

ENTRYPOINT ["python", "loader/loader.py"]
CMD ["--backend", "bcc", "--output", "kafka", "--kafka-servers", "kafka:9092"]
