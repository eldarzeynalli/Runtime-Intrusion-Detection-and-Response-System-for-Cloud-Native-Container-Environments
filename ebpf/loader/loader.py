#!/usr/bin/env python3
"""
ebpf/loader/loader.py
---------------------
Userspace loader for the IDS eBPF probes.

Responsibilities:
  1. Load and attach BPF programs (syscall_monitor, network_monitor) using BCC or
     a libbpf skeleton (configurable via --backend).
  2. Poll the ring buffer for events.
  3. Deserialize events into structured Python dicts.
  4. Forward events to downstream consumers:
       - Stdout (JSON lines) for debug / piping
       - Kafka topic `ids.ebpf.events` for production ingestion
       - ML inference service via HTTP (optional, for real-time scoring)

Usage:
    python loader.py [--backend bcc|libbpf] [--output stdout|kafka] [--verbose]

Requirements (BCC backend):
    pip install bcc
    # BCC must be installed system-wide: https://github.com/iovisor/bcc

Requirements (libbpf skeleton):
    pip install pylibbpf  # or use ctypes with the compiled skeleton
"""

import argparse
import ctypes
import json
import logging
import os
import struct
import sys
import time
from dataclasses import asdict, dataclass
from typing import Optional

# ---------------------------------------------------------------------------
# Structured event types (mirror the C structs)
# ---------------------------------------------------------------------------

TASK_COMM_LEN = 16
MAX_ARGS      = 6
MAX_FILENAME  = 64


@dataclass
class SyscallEvent:
    timestamp_ns:       int
    pid:                int
    tgid:               int
    uid:                int
    gid:                int
    syscall_nr:         int
    args:               list         # list[int], length MAX_ARGS
    comm:               str
    filename:           str
    container_id_hash:  int
    ret:                int
    # Enriched fields added by userspace
    syscall_name:       str = ""
    threat_score:       float = 0.0  # filled by ML classifier (optional)
    anomaly_label:      str = "unknown"


@dataclass
class NetEvent:
    timestamp_ns:       int
    pid:                int
    tgid:               int
    event_type:         int          # 1=connect, 2=accept
    ip_version:         int
    protocol:           int
    saddr_v4:           str
    daddr_v4:           str
    sport:              int
    dport:              int
    comm:               str
    container_id_hash:  int


# ---------------------------------------------------------------------------
# Syscall number → name mapping (x86-64, abbreviated)
# ---------------------------------------------------------------------------

SYSCALL_NAMES = {
    0:   "read",
    1:   "write",
    2:   "open",
    3:   "close",
    11:  "munmap",
    56:  "clone",
    59:  "execve",
    61:  "wait4",
    101: "ptrace",
    105: "setuid",
    106: "setgid",
    157: "prctl",
    165: "mount",
    228: "clock_gettime",
    257: "openat",
    293: "accept4",
    322: "execveat",
}


def syscall_name(nr: int) -> str:
    return SYSCALL_NAMES.get(nr, f"syscall_{nr}")


# ---------------------------------------------------------------------------
# BCC-based loader
# ---------------------------------------------------------------------------

def load_bcc(bpf_src_dir: str, verbose: bool):
    """
    Attach BPF programs via BCC and return a poll function + stop function.
    """
    try:
        from bcc import BPF  # type: ignore
    except ImportError:
        logging.critical(
            "BCC Python bindings not found. "
            "Install via: apt install python3-bpfcc  OR  pip install bcc"
        )
        sys.exit(1)

    syscall_src = os.path.join(bpf_src_dir, "syscall_monitor.bpf.c")
    net_src     = os.path.join(bpf_src_dir, "network_monitor.bpf.c")

    with open(syscall_src) as f:
        bpf_text = f.read()

    b = BPF(text=bpf_text)
    if verbose:
        logging.info("BCC: BPF programs loaded and attached.")

    events = []

    def handle_event(cpu, data, size):
        # BCC ring buffer callback — deserialize and append
        raw = bytes(data)[:size]
        ev  = _parse_syscall_event(raw)
        ev.syscall_name = syscall_name(ev.syscall_nr)
        events.append(ev)

    b["events"].open_ring_buffer(handle_event)

    def poll(timeout_ms: int = 100):
        b.ring_buffer_poll(timeout_ms)
        batch = events[:]
        events.clear()
        return batch

    def stop():
        b.cleanup()

    return poll, stop


def _parse_syscall_event(raw: bytes) -> SyscallEvent:
    """
    Unpack the C struct syscall_event from raw bytes.

    Layout (little-endian, no padding):
      u64  timestamp_ns
      u32  pid, tgid, uid, gid
      u64  syscall_nr
      u64  args[6]
      char comm[16]
      char filename[64]
      u32  container_id_hash
      s32  ret
    """
    fmt = "<QIIIIQ" + "Q" * MAX_ARGS + f"{TASK_COMM_LEN}s{MAX_FILENAME}sIi"
    size = struct.calcsize(fmt)
    if len(raw) < size:
        raw = raw.ljust(size, b"\x00")

    unpacked = struct.unpack_from(fmt, raw)
    idx = 0
    ts          = unpacked[idx]; idx += 1
    pid         = unpacked[idx]; idx += 1
    tgid        = unpacked[idx]; idx += 1
    uid         = unpacked[idx]; idx += 1
    gid         = unpacked[idx]; idx += 1
    syscall_nr  = unpacked[idx]; idx += 1
    args        = list(unpacked[idx:idx + MAX_ARGS]); idx += MAX_ARGS
    comm        = unpacked[idx].rstrip(b"\x00").decode("utf-8", errors="replace"); idx += 1
    filename    = unpacked[idx].rstrip(b"\x00").decode("utf-8", errors="replace"); idx += 1
    cid_hash    = unpacked[idx]; idx += 1
    ret         = unpacked[idx]

    return SyscallEvent(
        timestamp_ns=ts, pid=pid, tgid=tgid, uid=uid, gid=gid,
        syscall_nr=syscall_nr, args=args, comm=comm, filename=filename,
        container_id_hash=cid_hash, ret=ret,
    )


# ---------------------------------------------------------------------------
# Output sinks
# ---------------------------------------------------------------------------

def sink_stdout(events):
    for ev in events:
        print(json.dumps(asdict(ev)), flush=True)


def sink_kafka(events, producer, topic: str):
    """Push events to a Kafka topic (requires confluent-kafka)."""
    for ev in events:
        producer.produce(topic, json.dumps(asdict(ev)).encode())
    producer.flush()


def build_kafka_producer(bootstrap_servers: str):
    try:
        from confluent_kafka import Producer  # type: ignore
    except ImportError:
        logging.critical("confluent-kafka not installed: pip install confluent-kafka")
        sys.exit(1)
    return Producer({"bootstrap.servers": bootstrap_servers})


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def parse_args():
    p = argparse.ArgumentParser(description="IDS eBPF event loader")
    p.add_argument("--backend",  choices=["bcc", "libbpf"], default="bcc")
    p.add_argument("--output",   choices=["stdout", "kafka"], default="stdout")
    p.add_argument("--kafka-servers", default="localhost:9092")
    p.add_argument("--kafka-topic",   default="ids.ebpf.events")
    p.add_argument("--bpf-src-dir",   default=os.path.dirname(__file__) + "/../probes")
    p.add_argument("--verbose", action="store_true")
    return p.parse_args()


def main():
    args = parse_args()
    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s [%(levelname)s] %(message)s",
    )

    if os.geteuid() != 0:
        logging.critical("eBPF loader must run as root (or with CAP_BPF + CAP_SYS_ADMIN).")
        sys.exit(1)

    # Build output sink
    if args.output == "kafka":
        producer = build_kafka_producer(args.kafka_servers)
        def output(events):
            sink_kafka(events, producer, args.kafka_topic)
    else:
        output = sink_stdout

    # Load and attach BPF programs
    if args.backend == "bcc":
        poll, stop = load_bcc(args.bpf_src_dir, args.verbose)
    else:
        raise NotImplementedError("libbpf skeleton backend: TODO in Phase 2")

    logging.info("IDS eBPF loader running. Press Ctrl-C to stop.")
    try:
        while True:
            events = poll(timeout_ms=100)
            if events:
                output(events)
    except KeyboardInterrupt:
        logging.info("Shutting down eBPF loader.")
    finally:
        stop()


if __name__ == "__main__":
    main()
