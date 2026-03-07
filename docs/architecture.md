# System Architecture

**Project:** Runtime Intrusion Detection and Response System for Cloud-Native Container Environments
**Document version:** 0.1 — Design phase

---

## 1. Overview

The system is a multi-layered, defense-in-depth intrusion detection and automated response
framework designed specifically for containerised workloads running on Kubernetes. It combines
three complementary detection strategies:

| Layer | Approach | Strength |
|-------|----------|----------|
| **L1** | eBPF kernel-level tracing | Zero-overhead, tamper-resistant event capture |
| **L2** | Falco rule engine | Deterministic, low-latency rule-based alerting |
| **L3** | Fine-tuned transformer (ML) | Detects novel, low-signal behavioral anomalies |

When a threat is confirmed by L2 or L3, a Kubernetes-native **response engine** automatically
applies isolation or termination actions against the offending pod/node.

---

## 2. High-Level Data Flow

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                          KUBERNETES NODE (Linux)                            │
│                                                                             │
│   ┌──────────────┐   ┌──────────────┐   ┌──────────────┐                  │
│   │  Container A │   │  Container B │   │  Container C │   (workloads)    │
│   └──────┬───────┘   └──────┬───────┘   └──────┬───────┘                  │
│          │ syscalls         │                   │                           │
│   ───────┴──────────────────┴───────────────────┴──── kernel boundary ─── │
│                                                                             │
│   ┌──────────────────────────────────────────────────┐                     │
│   │           eBPF Probes (tracepoints / kprobes)    │  L1                 │
│   │   syscall_monitor.bpf.c  |  network_monitor.bpf.c│                    │
│   └────────────────────┬─────────────────────────────┘                     │
│                        │ ring buffer (kernel→userspace)                    │
│   ┌────────────────────▼─────────────────────────────┐                     │
│   │              Userspace Loader (loader.py)         │                     │
│   │  deserialise → enrich → forward (JSON lines)      │                     │
│   └──────────┬──────────────────────────┬────────────┘                     │
└──────────────│──────────────────────────│────────────────────────────────────┘
               │                          │
        ┌──────▼──────┐            ┌──────▼──────────┐
        │    Falco    │ L2         │  ML Classifier  │ L3
        │ (eBPF driver│            │  (DistilBERT    │
        │ + rules)    │            │  fine-tuned)    │
        └──────┬──────┘            └──────┬──────────┘
               │ webhook                  │ REST /classify
        ┌──────▼──────────────────────────▼──────────┐
        │           Response Engine (Go)              │
        │   evaluate policy → decide action           │
        │   ISOLATE | KILL | CORDON | LOG             │
        └──────────────────┬──────────────────────────┘
                           │ Kubernetes API
                    ┌──────▼──────┐
                    │  K8s Control│
                    │    Plane    │
                    │ NetworkPolicy│
                    │ Pod Delete  │
                    │ Node Cordon │
                    └─────────────┘
               │                          │
        ┌──────▼──────────────────────────▼──────────┐
        │      Falcosidekick  →  Elasticsearch        │
        │      Prometheus     →  Grafana              │
        │      Alertmanager   →  Notifications        │
        └─────────────────────────────────────────────┘
                    OBSERVABILITY PLANE
```

---

## 3. Component Descriptions

### 3.1 eBPF Monitoring Layer (`ebpf/`)

**Purpose:** Capture every syscall and network event emitted by container processes at the
kernel level, with negligible performance impact.

**Technology:** Linux eBPF (CO-RE / BTF), compiled with clang. Two BPF programs:

| Program | Attachment point | Events captured |
|---------|-----------------|-----------------|
| `syscall_monitor.bpf.c` | `tracepoint/raw_syscalls/sys_enter` | All syscalls: execve, openat, ptrace, clone, mount, setuid, … |
| `network_monitor.bpf.c` | `kprobe/tcp_v4_connect`, `kretprobe/inet_csk_accept` | TCP connection attempts and accepts |

**Ring buffer:** BPF_MAP_TYPE_RINGBUF (16 MB) — lock-free, suitable for high-frequency events.

**Userspace loader (`loader.py`):**
- Attaches BPF programs via BCC or libbpf Python bindings.
- Deserialises binary structs into Python dataclasses.
- Enriches events (syscall name lookup, container identity from cgroup ID).
- Forwards to stdout (dev) or Kafka topic `ids.ebpf.events` (production).

**Container identity:** Derived from the cgroup v2 inode — provides a stable, kernel-level
identity that is harder to spoof than environment variables.

**Why eBPF and not /proc polling?**
eBPF tracepoints fire synchronously at the syscall boundary — zero polling lag, no missed
events under burst traffic, and no additional process overhead.

---

### 3.2 Falco Detection Engine (`falco/`)

**Purpose:** Rule-based, low-latency behavioral anomaly detection with rich Kubernetes
metadata enrichment.

**Technology:** Falco (CNCF project) with eBPF driver mode. Custom rules extend the
upstream ruleset.

**Custom rules (8 categories):**

| Rule | MITRE ATT&CK | Severity |
|------|-------------|----------|
| Shell spawned in container | T1059.004 | WARNING |
| Privileged container running network tool | T1046 | CRITICAL |
| Read sensitive file (shadow, SSH keys, Docker socket) | T1552.004 | CRITICAL |
| Write to /proc/1/mem | T1611 | EMERGENCY |
| Unexpected outbound connection (reverse shell) | T1071 | WARNING |
| Crypto-mining process detected | T1496 | ALERT |
| Package manager in running container | T1072 | ERROR |
| Ptrace in container | T1055 | CRITICAL |

**Falcosidekick** routes alerts to:
- Elasticsearch (structured log storage)
- Response Engine webhook endpoint
- Prometheus metrics endpoint

**Falco metadata enrichment** attaches `k8s.pod.name`, `k8s.ns.name`, `container.image`,
`user.name` to every alert — critical for policy routing in the response engine.

---

### 3.3 ML Anomaly Classification Layer (`ml/`)

**Purpose:** Detect behavioral anomalies that are too subtle for static rules — zero-day
attack patterns, low-and-slow exfiltration, novel privilege escalation sequences.

**Model:** `distilbert-base-uncased` fine-tuned for 3-class sequence classification.

**Why DistilBERT for syscall sequences?**
Syscall traces exhibit sequential dependency and contextual importance similar to natural
language (e.g., `open → mmap → execve` has a different threat meaning than
`open → read → close`). Transformer attention captures these n-gram and long-range
dependencies better than LSTM or bag-of-words approaches. DistilBERT is chosen over full
BERT for its 40% smaller size and 60% faster inference, acceptable for near-real-time scoring.

**Fine-tuning strategy:**
- Freeze the first 4 of 6 DistilBERT transformer layers.
- Train only the last 2 layers + classification head.
- Use inverse-frequency class weights (most container events are normal).
- Warmup ratio 6%, AdamW with weight decay.
- Early stopping on validation macro-F1.

**Input representation:**
```
raw eBPF event → extract syscall_name field → build sliding window of N=64 syscalls
→ join as space-separated string → tokenize with DistilBERT tokenizer → model input
```

Example input: `"read write open execve clone connect socket ptrace read write"`

**Output:** 3 classes — `normal` (0), `suspicious` (1), `malicious` (2) — with a
softmax probability per class.

**Inference service (`ml/inference/api.py`):**
FastAPI service exposing:
- `POST /classify` — single sequence
- `POST /classify/batch` — up to 64 sequences
- `GET /metrics` — Prometheus counters/histograms

**Training data sources** (to be collected in Phase 2):
- ADFA-LD dataset (labeled Linux audit syscall traces)
- CPTC/CCDC competition container capture logs
- Self-generated benign + attack traces from simulation scripts
- Augmented with container workload traces from the thesis evaluation environment

---

### 3.4 Kubernetes Response Engine (`response-engine/`)

**Purpose:** Automatically enforce a security response when a threat is confirmed.

**Technology:** Go service using `client-go` and `controller-runtime`.

**Alert ingestion:**
- HTTP `POST /webhook/falco` — receives Falco alerts via Falcosidekick
- HTTP `POST /webhook/ml` — receives ML service detections
- Both are normalised into an internal `Alert` struct

**Policy evaluation (`pkg/detector/detector.go`):**
Rules are evaluated in order from a YAML policy file. Each rule matches on:
- `falco_rule` (substring of rule name)
- `priority` (exact Falco priority level)
- `ml_label` + `ml_min_conf` (ML classification + confidence threshold)

**Response actions (`pkg/responder/responder.go`):**

| Action | Kubernetes API call | Effect |
|--------|--------------------|---------|
| `ISOLATE` | `Create NetworkPolicy` (deny-all ingress+egress) | Cuts network, pod keeps running |
| `KILL` | `Delete Pod` (grace period = 0) | Immediate pod termination |
| `CORDON` | `Update Node` (unschedulable=true) | Blocks new pods on node |
| `LOG` | (none) | Audit log only — dry-run / investigation mode |

**Idempotency:** NetworkPolicy names include the pod name — repeated isolations are no-ops.

**Dry-run mode:** `--dry-run` flag logs all decisions without executing Kubernetes calls,
used for evaluation and thesis experiments.

---

### 3.5 Observability Pipeline (`logging/`)

**Elasticsearch + Logstash + Kibana (ELK):**
- Logstash ingests Falco JSON alert files and eBPF event streams.
- Elasticsearch indexes by namespace, priority, rule, and timestamp.
- Kibana provides interactive dashboards for incident investigation.

**Prometheus + Grafana:**
- Scrapes metrics from: ML service, response engine, Falcosidekick, node-exporter.
- Key metrics:
  - `ids_ml_anomalies_total` — cumulative detections by label
  - `ids_ml_request_latency_seconds` — inference latency histogram
  - `falcosidekick_alerts_total` — Falco alert throughput
  - `ids_response_engine_actions_total` — automated responses by action type
- Pre-built Grafana dashboard: `logging/grafana/dashboards/ids-overview.json`

**Alertmanager:**
- Routes CRITICAL/EMERGENCY alerts to Slack, PagerDuty, or email.
- Throttles duplicate alerts with 5-minute group wait.

---

## 4. Security Architecture

### 4.1 Principle of Least Privilege
- eBPF loader runs with `CAP_BPF + CAP_SYS_ADMIN` only (not full root in production).
- Response engine uses a dedicated Kubernetes ServiceAccount with RBAC:
  - `get/list/watch pods` — read-only for event correlation
  - `delete pods` — for kill action
  - `create networkpolicies` — for isolation action
  - `get/update nodes` — for cordon action
  - No cluster-admin, no secret access.

### 4.2 Tamper Resistance
- eBPF programs run in kernel context — containers cannot unload them.
- Falco configuration is mounted read-only from a ConfigMap.
- Response engine image is distroless (no shell, no package manager).

### 4.3 False Positive Mitigation
- Two-stage detection: Falco rule must fire AND ML confidence must exceed threshold.
- `LOG` action is the default for unmatched or low-confidence alerts.
- Dry-run mode allows policy tuning before enabling kill/isolate.

---

## 5. Deployment Architecture

```
┌─────────────────── Kubernetes Cluster ────────────────────────────────────┐
│                                                                            │
│  Namespace: falco                    Namespace: ids-system                 │
│  ┌──────────────────────────┐        ┌─────────────────────────────────┐  │
│  │  DaemonSet: falco        │        │  Deployment: ids-response-engine│  │
│  │  (one pod per node)      │───────▶│  Deployment: ids-ml-service     │  │
│  │  DaemonSet: ebpf-loader  │ webhook│  Deployment: falcosidekick      │  │
│  └──────────────────────────┘        └─────────────────────────────────┘  │
│                                                                            │
│  Namespace: monitoring                                                     │
│  ┌───────────────────────────────────────────────────────────────────┐    │
│  │  Deployment: prometheus  │  Deployment: grafana  │  alertmanager  │    │
│  └───────────────────────────────────────────────────────────────────┘    │
│                                                                            │
│  Namespace: logging                                                        │
│  ┌────────────────────────────────────────────────────────────────────┐   │
│  │  StatefulSet: elasticsearch  │  Deployment: logstash  │  kibana    │   │
│  └────────────────────────────────────────────────────────────────────┘   │
└────────────────────────────────────────────────────────────────────────────┘
```

---

## 6. Technology Decisions & Rationale

| Decision | Chosen | Alternatives Considered | Reason |
|----------|--------|------------------------|--------|
| Kernel monitoring | eBPF (CO-RE) | auditd, sysdig, ptrace | Zero overhead, kernel-native, no agent install in container |
| Detection rule engine | Falco | OSQuery, custom YARA | CNCF project, rich K8s metadata, active community |
| ML base model | DistilBERT | LSTM, Isolation Forest, BERT | Best accuracy/latency tradeoff; transfer learning avoids small-data problem |
| Response engine language | Go | Python, Java | Kubernetes ecosystem is Go-native; client-go is best supported |
| Log storage | Elasticsearch | Loki, ClickHouse | Full-text search critical for incident investigation |
| Metrics | Prometheus | Datadog, NewRelic | Open-source, K8s-native, excellent Grafana integration |

---

## 7. Reproducibility Notes

- All Docker images reference a specific digest (`sha256:...`) in Helm values.
- ML training sets `PYTHONHASHSEED=42`, `torch.manual_seed(42)`, `numpy.random.seed(42)`.
- Training data splits are fixed by seed; split indices are saved to `ml/data/splits.json`.
- All MLflow runs are logged to `mlruns/` which is committed (without model artifacts).
- `docker-compose.yml` pins all service image versions.
- `go.sum` and `requirements.txt` are fully pinned.

---

## 8. Open Questions / Future Work

- [ ] Extend eBPF to capture file integrity (inotify-based), not just open/read syscalls
- [ ] Federated detection: aggregate anomaly scores across multiple nodes before acting
- [ ] Online learning: continually update the ML model with confirmed attack traces
- [ ] Formal evaluation: benchmark against MITRE ATT&CK container matrix coverage
- [ ] CRI-O / containerd socket monitoring for image pull anomalies
