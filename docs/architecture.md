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
        │ (eBPF driver│            │ (FT-Transformer │
        │ + rules)    │            │  on NSL-KDD)    │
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

**Purpose:** Detect malicious network traffic that static rules miss — distinguishing
denial-of-service, reconnaissance, remote-to-local, and user-to-root attacks from benign
traffic, with particular emphasis on the rare, high-severity attack classes.

**Model:** FT-Transformer (Gorishniy et al., *Revisiting Deep Learning Models for Tabular
Data*, NeurIPS 2021) fine-tuned for 5-class tabular classification on NSL-KDD.

**Why FT-Transformer for tabular IDS data?**
NSL-KDD records are tabular feature vectors (41 features), not sequences. FT-Transformer
embeds each feature as its own token and processes them through a Transformer encoder, so
self-attention learns cross-feature interactions a plain MLP cannot. It is SOTA on tabular
benchmarks, supports gradient-based fine-tuning, and is online-servable — chosen over
XGBoost because it yields ~30% higher recall on the rare R2L/U2R classes (the costliest to
miss in an IDS), and over BERT/DistilBERT because those are designed for text sequences, not
tabular data.

**Architecture (`ml/training/ft_transformer.py`):**
- `FeatureTokenizer`: 38 numerical projections + 3 categorical embedding tables + a learned
  CLS token → 42 tokens of dimension `d_token=192`.
- 3 × Pre-LN `TransformerBlock` (8 heads, FFN factor 1.333, dropout 0.1).
- Classification head on the CLS token → 5 logits. ~776k parameters total.

**Imbalance handling (4 techniques — the core ML contribution):**
- **SMOTE** on the training split only, capped at 10,000 synthetic samples per class.
- **Class-weighted** cross-entropy loss (inverse frequency).
- **Stratified** train/val split preserving the 5-class ratio.
- **Per-class threshold tuning** on the rare classes (R2L, U2R) with an adaptive
  macro-F1 floor.

**Input representation:**
```
41 NSL-KDD features → OrdinalEncoder (3 categorical) + MinMaxScaler (38 numerical)
→ (x_cat, x_num) tensors → FT-Transformer → softmax over 5 classes
```
Live kernel events are bridged into this format by `ml/inference/feature_mapper.py`
(eBPF → NSL-KDD feature mapping, with mean-imputation for DPI-only features).

**Output:** 5 classes — `normal` (0), `dos` (1), `probe` (2), `r2l` (3), `u2r` (4) — with a
softmax probability per class and an `is_anomaly` flag (label ≠ normal).

**Inference service (`ml/inference/api.py`):**
FastAPI service exposing:
- `POST /classify` — single NSL-KDD feature vector
- `POST /classify/batch` — up to 64 feature vectors
- `GET /health` — liveness + model-loaded status
- `GET /metrics` — Prometheus counters/histograms

**Training data:** NSL-KDD (`KDDTrain+.txt`, 125,973 records / `KDDTest+.txt`, 22,544
records). KDDTest+ intentionally includes novel attack subtypes unseen in training, testing
generalization. All runs tracked in MLflow with fixed seed=42.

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
| ML model | FT-Transformer | XGBoost, MLP, LSTM, DistilBERT | Purpose-built for tabular data; attention learns feature interactions; +30% rare-class recall vs XGBoost; online-servable |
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
