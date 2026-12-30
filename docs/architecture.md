# System Architecture

**Project:** Runtime Intrusion Detection and Response System for Cloud-Native Container Environments
**Document version:** 0.2, 30 December 2026. Describes the system as built and tested; parts that
exist only as a design are marked

---

## 1. Overview

The system is a research prototype of a multi-layered intrusion detection and response
framework for containerised workloads on Kubernetes. It combines three detection approaches:

| Layer | Approach | Role | Status |
|-------|----------|------|--------|
| **L1** | Custom eBPF probes | Kernel-level event capture | Design prototype, not compiled or run |
| **L2** | Falco rule engine | Rule-based alerts on system calls | Tested in the cluster with Falco's default rules |
| **L3** | FT-Transformer (ML) | Classifies network connections into 5 classes | Service tested with prepared inputs, no live traffic |

L2 and L3 work independently: an alert from either one is evaluated by a Kubernetes-native
**response engine**, which decides by policy whether to isolate or delete a pod, cordon a node,
or only log. The engine was tested in dry-run mode, which logs the decisions without carrying
them out. The thesis (`docs/THESIS_DRAFT.md`) gives the full evaluation.

---

## 2. High-Level Data Flow

```
        Container workloads on the node
                     │ system calls
      ┌──────────────┴────────────────┐
      ▼                               ▼
┌───────────────────────┐   ┌─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ┐
│ L2: Falco             │     L1: custom eBPF probes
│ (modern_ebpf driver,  │   │ → loader.py              │
│  default rules)       │     → feature_mapper.py
└──────────┬────────────┘   │ (design only, not run)   │
           │                └─ ─ ─ ─ ─ ─ ┬ ─ ─ ─ ─ ─ ─ ┘
           │                             ┆ not connected
           │                             ▼
           │                ┌──────────────────────────┐
           │                │ L3: ML service           │ ◄── demo scripts send
           │                │ (FT-Transformer)         │     prepared NSL-KDD
           │                │ POST /classify           │     feature vectors
           │                └────────────┬─────────────┘
           │ Falcosidekick               │ result forwarded by the demo
           │ POST /webhook/falco         │ scripts: POST /webhook/ml
           ▼                             ▼
┌──────────────────────────────────────────────────────┐
│ L4: Response engine (Go)                             │
│ evaluate policy → ISOLATE | KILL | CORDON | LOG      │
└──────────────────────────┬───────────────────────────┘
                           │ Kubernetes API (skipped in dry-run mode)
                           ▼
          NetworkPolicy | Pod delete | Node cordon

L5: Observability
  metrics:  ML service, engine, Falco, Falcosidekick → Prometheus → Grafana
  logs:     IDS pods → Fluent Bit → Logstash → Elasticsearch → Kibana
```

---

## 3. Component Descriptions

### 3.1 eBPF Monitoring Layer (`ebpf/`)

**Status:** Design prototype. The probes were not compiled, loaded or run. In the tests, all
kernel-level events come from Falco's own eBPF driver (L2).

**Purpose:** Capture system calls and TCP connections of container processes at the kernel level.

**Technology:** Linux eBPF (CO-RE / BTF), written for clang. Two BPF programs:

| Program | Attachment point | Events captured |
|---------|-----------------|-----------------|
| `syscall_monitor.bpf.c` | `tracepoint/raw_syscalls/sys_enter`, `sys_exit` | Entry of every system call of every process; the filter map is not applied yet and the exit handler is a stub |
| `network_monitor.bpf.c` | `kprobe/tcp_v4_connect`, `kretprobe/inet_csk_accept` | TCP connection attempts and accepts |

**Ring buffer:** BPF_MAP_TYPE_RINGBUF (16 MB). Events are lost if it fills up.

**Userspace loader (`loader.py`):**
- Is written to attach the BPF programs via BCC. The libbpf backend is not implemented.
- Deserialises binary structs into Python dataclasses and looks up syscall names.
- Forwards events to stdout or to the Kafka topic `ids.ebpf.events`.

**Container identity:** A hash of the cgroup ID. A lookup from cgroup to pod is not implemented.

**Why eBPF and not /proc polling?**
eBPF tracepoints fire at the syscall boundary, so short-lived activity between two polls is not
missed. The overhead of these probes was not measured. Section 4.6 of the thesis lists what is
missing for a working layer.

---

### 3.2 Falco Detection Engine (`falco/`)

**Purpose:** Rule-based behavioral detection from real system calls, with Kubernetes metadata.

**Technology:** Falco (CNCF project) with the `modern_ebpf` driver, installed from the upstream
Helm chart with `k8s/helm/falco-values.yaml`.

**Custom rules:** `falco/rules/custom_rules.yaml` contains 8 rules. They were **not loaded** in the
tests; the detections there came from Falco's default rules. The coverage and false-positive rate
of the custom rules were not measured.

| Rule | ATT&CK tag in the rule file | Priority |
|------|-------------|----------|
| Shell spawned in container | T1059.004 | WARNING |
| Privileged container running network tool | T1046 | CRITICAL |
| Read sensitive file (shadow, SSH keys, Docker socket) | T1552.004 | CRITICAL |
| Write to /proc/1/mem | T1611 | EMERGENCY |
| Unexpected outbound connection (reverse shell) | T1071 | WARNING |
| Crypto-mining process detected | T1496 | ALERT |
| Package manager in running container | T1072 | ERROR |
| Ptrace in container | T1055 | CRITICAL |

**Falcosidekick** forwards alerts of priority Warning and above to the response engine's webhook. It
also exposes Prometheus metrics.

**Metadata:** The engine reads the namespace, pod, node and container ID from the alert's output
fields. Only fields that the rule's output contains are available, so a node name is often missing.

---

### 3.3 ML Anomaly Classification Layer (`ml/`)

**Purpose:** Classify network connections as normal, denial-of-service, reconnaissance,
remote-to-local or user-to-root, with emphasis on the rare attack classes.

**Model:** FT-Transformer (Gorishniy et al., *Revisiting Deep Learning Models for Tabular
Data*, NeurIPS 2021), trained from scratch for 5-class tabular classification on NSL-KDD.

**Why FT-Transformer for tabular IDS data?**
NSL-KDD records are tabular feature vectors (41 features), not sequences. FT-Transformer embeds
each feature as its own token and processes the tokens with a Transformer encoder, so
self-attention can learn interactions between features.

**Measured against the baselines (KDDTest+, five seeds):**

| Model | Macro-F1 | ROC-AUC | R2L recall % | Probe recall % | Normal records flagged as attacks % |
|-------|----------|---------|--------------|----------------|-------------------------------------|
| FT-Transformer | 0.613 ± 0.012 | 0.896 ± 0.035 | 23.1 | 65.1 | 7.8 |
| XGBoost | 0.628 ± 0.006 | 0.942 ± 0.003 | 13.2 | 74.3 | 3.0 |

No significant macro-F1 difference between the two was detected. The FT-Transformer has a higher
mean recall on R2L, although unevenly across seeds, and no difference in U2R recall was detected.
It costs more false alarms and far more training time. Both models miss most R2L records. All
tables are in `ml/results/RESULTS.md`.

**Architecture (`ml/training/ft_transformer.py`):**
- `FeatureTokenizer`: 38 numerical projections + 3 categorical embedding tables + a learned
  CLS token → 42 tokens of dimension `d_token=192`.
- 3 × Pre-LN `TransformerBlock` (8 heads, FFN factor 1.333, dropout 0.1).
- Classification head on the CLS token → 5 logits. 774,914 parameters in total.

**Imbalance handling:**
- **SMOTE** on the training split only, which raises minority classes to at most 10,000 records each.
- **Class-weighted** cross-entropy loss.
- **Per-class threshold tuning** on the validation split for R2L and U2R (F2 score).

The split into training and validation data is stratified. In a 2×2 ablation over five seeds, class
weights improved R2L recall by 8.0 percentage points on average. No clear effect of SMOTE was
detected, and threshold tuning had no effect on the full configuration.

**Input representation:**
```
41 NSL-KDD features → OrdinalEncoder (3 categorical) + MinMaxScaler (38 numerical)
→ (x_cat, x_num) tensors → FT-Transformer → softmax over 5 classes
```
`ml/inference/feature_mapper.py` specifies how kernel events would be mapped to this format. It is
**not connected** to any event source, and 18 of the 41 features would be constants.

**Output:** 5 classes — `normal` (0), `dos` (1), `probe` (2), `r2l` (3), `u2r` (4) — with a
softmax probability per class and an `is_anomaly` flag (label ≠ normal).

**Inference service (`ml/inference/api.py`):**
FastAPI service exposing:
- `POST /classify` — single NSL-KDD feature vector
- `POST /classify/batch` — up to 64 feature vectors
- `GET /health` — liveness + model-loaded status
- `GET /metrics` — Prometheus counters/histograms

**Training data:** NSL-KDD (`KDDTrain+.txt`, 125,973 records / `KDDTest+.txt`, 22,544
records). KDDTest+ includes 17 attack sub-types that do not occur in training.

**Experiments:** The results come from `ml/training/experiments.py` with seeds 42 to 46. The service
uses the seed 42 model. `finetune.py` trains a single model and logs to MLflow.

---

### 3.4 Kubernetes Response Engine (`response-engine/`)

**Purpose:** Decide on a response to each alert and, outside dry-run mode, carry it out.

**Technology:** Go service using `client-go`.

**Alert ingestion:**
- HTTP `POST /webhook/falco` — receives Falco alerts via Falcosidekick
- HTTP `POST /webhook/ml` — receives ML results; only the demo scripts send them, because no
  component forwards predictions automatically
- Both are normalised into an internal `Alert` struct

**Policy evaluation (`pkg/detector/detector.go`):**
Rules come from a YAML policy file or the built-in default policy and are evaluated in order. The
first match wins, and an alert without a match gets the action `LOG`. Each rule matches on:
- `falco_rule` (substring of rule name)
- `priority` (exact Falco priority level)
- `ml_label` + `ml_min_conf` (ML classification + confidence threshold)

**Response actions (`pkg/responder/responder.go`):**

| Action | Kubernetes API call | Effect |
|--------|--------------------|---------|
| `ISOLATE` | `Create NetworkPolicy` (deny-all ingress+egress) | Meant to cut the network while the pod keeps running |
| `KILL` | `Delete Pod` (grace period = 0) | Deletes the pod; a Deployment starts a new one |
| `CORDON` | `Update Node` (unschedulable=true) | Blocks new pods on the node; not used by the default policy |
| `LOG` | (none) | Writes the decision to the log only |

**Known limits of ISOLATE:**
- It selects pods by the label `app=<pod name>`, which usually matches nothing for pods created by a
  Deployment. This must be fixed before live use.
- It works only if the cluster's network plugin enforces NetworkPolicies.
- A second alert for the same pod fails, because the policy already exists.

**Dry-run mode:** The `--dry-run` flag logs all decisions without calling the Kubernetes API. All cluster
tests used it, so no real response was ever carried out.

> **Warning:** Dry-run is off by default. `k8s/helm/ids-system/values.yaml` sets `dryRun: false`, and
> `k8s/manifests/response-engine/deployment.yaml` does not pass the flag; the engine ignores the
> `DRY_RUN` variable set there. `values-minikube.yaml` turns dry-run on.

---

### 3.5 Observability Pipeline (`k8s/manifests/monitoring/`, `k8s/manifests/logging/`)

**Fluent Bit + Elasticsearch + Logstash + Kibana:**
- Fluent Bit collects the logs of the IDS pods and sends them to Logstash.
- Logstash writes them to daily Elasticsearch indices, and Kibana searches them.
- In the cluster test, the log lines arrived as one unparsed text field, because Fluent Bit uses the
  Docker log parser and the cluster runs containerd.

**Prometheus + Grafana:**
- Prometheus scrapes the ML service, the response engine, Falco and Falcosidekick.
- Key metrics:
  - `ids_ml_anomalies_total` — anomalous classifications by label
  - `ids_ml_request_latency_seconds` — inference latency histogram
  - `ids_alerts_total` — alerts received by the engine, by source
  - `ids_actions_total`, `ids_errors_total` — engine decisions and processing errors
- Grafana provisions one dashboard and eight alert rules. The rules for an outage of Falco and
  Falcosidekick fired and cleared in three of three runs in the cluster; the other six were not
  triggered there.

**Not included:** Alertmanager is not part of the Kubernetes manifests, so Prometheus alerts are not
sent to anyone. The logging components have no outage alerts.

---

## 4. Security Architecture

### 4.1 Principle of Least Privilege
- The response engine uses its own ServiceAccount. Its ClusterRole applies to all namespaces:
  - `get/list/watch` pods and nodes
  - `delete` pods — for KILL
  - `create/get/list/delete` NetworkPolicies — for ISOLATE
  - `update/patch` nodes — for CORDON
  - `create/patch` events
  - No cluster-admin and no access to Secrets
- Falco needs privileged access to the node. The `ids-system` namespace therefore does not enforce
  the restricted Pod Security level. This is acceptable for a test cluster only; in production, Falco
  belongs in a namespace of its own.

### 4.2 Hardening
- The response engine image is built from `scratch` (no shell, no package manager) and runs as a
  non-root user. The ML service also runs as non-root.
- Elasticsearch runs as a single node without authentication or TLS, for test use only.
- **The webhooks of the response engine are not authenticated.** Any pod that can reach them can send
  forged alerts, which outside dry-run mode could delete or isolate pods in any namespace. This must be
  fixed before live use; see the [threat model](threat-model.md).

### 4.3 False Positives
- Each alert is judged on its own. Falco and ML results are **not** combined, so a single false alert
  can trigger an action.
- ML alerts need a minimum confidence: 0.70 for R2L and U2R, 0.80 for DoS and Probe.
- `LOG` is the action for alerts that match no rule.
- Dry-run mode allows a policy to be tried before it can delete or isolate anything.

---

## 5. Deployment Architecture

All components run in the namespace `ids-system`. The tests used a single-node minikube cluster.

| Component | Kind | Installed from |
|-----------|------|----------------|
| ids-ml-service | Deployment | Helm chart `k8s/helm/ids-system` |
| ids-response-engine | Deployment | Helm chart `k8s/helm/ids-system` |
| falco | DaemonSet | Upstream chart `falcosecurity/falco` 9.2.2 |
| falco-falcosidekick | Deployment | Part of the Falco chart |
| prometheus, grafana | Deployments | `k8s/manifests/monitoring/` |
| elasticsearch | StatefulSet | `k8s/manifests/logging/` |
| logstash, kibana | Deployments | `k8s/manifests/logging/` |
| fluent-bit | DaemonSet | `k8s/manifests/logging/` |

The Helm chart also has a template for the eBPF loader, which was not deployed.

---

## 6. Technology Decisions & Rationale

| Decision | Chosen | Alternatives Considered | Reason |
|----------|--------|------------------------|--------|
| Kernel monitoring | eBPF (CO-RE) | auditd, sysdig, ptrace | Kernel-native, no agent inside the container |
| Detection rule engine | Falco | OSQuery, custom YARA | CNCF project, rich K8s metadata, active community |
| ML model | FT-Transformer | XGBoost, MLP, LSTM, DistilBERT | Designed for tabular data; attention can learn feature interactions. No significant macro-F1 difference from XGBoost was detected (Section 3.3) |
| Response engine language | Go | Python, Java | Most Kubernetes tooling is written in Go; `client-go` is the official client |
| Log storage | Elasticsearch | Loki, ClickHouse | Full-text search for incident investigation |
| Metrics | Prometheus | Datadog, NewRelic | Open-source, widely used with Kubernetes and Grafana |

---

## 7. Reproducibility Notes

- Random seeds are fixed for Python, NumPy, PyTorch, SMOTE and the data split. Whether repeated runs
  are bit-identical was not tested.
- `ml/training/experiments.py` repeats every configuration over seeds 42 to 46, and `make_tables.py`
  builds all result tables from the saved predictions. The prediction arrays are not in Git.
- MLflow run logs (`mlruns/`) are not in Git either.
- Docker images are referenced by tag, not by digest.
- Python packages are pinned to exact versions, and Go modules by `go.sum`.
- The versions and raw output of the cluster test are in `tests/e2e/results/2026-12-26/`.

---

## 8. Open Questions / Future Work

- [ ] Compile and run the eBPF probes, and connect them to the feature mapper and the ML service
- [ ] Fix the pod selector of ISOLATE and test real responses
- [ ] Load the custom Falco rules and measure their coverage and false-positive rate
- [ ] Extend eBPF to capture file integrity (inotify-based), not just open/read syscalls
- [ ] Federated detection: aggregate anomaly scores across multiple nodes before acting
- [ ] Online learning: continually update the ML model with confirmed attack traces
- [ ] Formal evaluation: benchmark against MITRE ATT&CK container matrix coverage
- [ ] CRI-O / containerd socket monitoring for image pull anomalies
