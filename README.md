# Runtime Intrusion Detection and Response System for Cloud-Native Container Environments

> **Thesis Project** | MSc / Graduate Research
> **Focus:** Runtime security, eBPF, behavioral ML, Kubernetes-native response automation

---

## Abstract

This project is a research prototype of a multi-layered runtime intrusion detection and
response system for cloud-native container environments. It combines:

- **Custom eBPF probes** for syscall and network tracing, as a design prototype that has not
  been compiled or run
- **Falco** for behavioral detection from real system calls. Eight custom rules are included,
  but only Falco's default rules were loaded in the tests
- **Fine-tuned FT-Transformer model** (PyTorch) for ML-based anomaly classification of
  network traffic into 5 classes (normal / dos / probe / r2l / u2r) on the NSL-KDD dataset
- **Kubernetes-native response engine** (Go) that decides by policy whether to isolate or
  delete a pod, cordon a node, or only log. It was tested in dry-run mode, which logs the
  decisions without carrying them out
- **Centralized logging and monitoring** via ELK Stack + Prometheus + Grafana

---

## Results and Limitations

- **Model:** on KDDTest+ over five seeds, the FT-Transformer reaches a macro-F1 of
  0.613 ± 0.012 and a ROC-AUC of 0.896 ± 0.035. XGBoost reaches 0.628 ± 0.006 and
  0.942 ± 0.003. No significant macro-F1 difference between the two was detected, and both
  miss most R2L attacks. All tables are in [ml/results/RESULTS.md](ml/results/RESULTS.md).
- **Cluster test (26 December 2026):** in a single-node minikube cluster, two of three
  scenarios that rely on real system calls were detected. The other five scenarios use
  hand-built inputs. The alerts for an outage of Falco and Falcosidekick fired and cleared
  in three of three runs; the other six Grafana alert rules were not triggered. Details are
  in [tests/e2e/results/2026-12-26](tests/e2e/results/2026-12-26/README.md).
- **No live ML input:** the classifier is not connected to live traffic. The demo scripts
  send it prepared NSL-KDD feature vectors.
- **Not tested:** real (non-dry-run) responses and clusters with more than one node.

---

## System Components

| Component          | Technology                        | Role                                          |
|--------------------|-----------------------------------|-----------------------------------------------|
| eBPF Monitor       | BCC / libbpf (C + Python)         | Syscall and network probes (prototype, not run) |
| Detection Engine   | Falco + YAML rules                | Rule-based behavioral anomaly detection       |
| ML Classifier      | FT-Transformer fine-tuned (PyTorch) | 5-class network traffic classification (NSL-KDD) |
| Response Engine    | Go + client-go                    | Policy-based response (isolate/kill/cordon/log) |
| Alert Forwarder    | Falcosidekick                     | Multi-sink alert routing                      |
| Log Ingestion      | Elasticsearch + Logstash + Kibana | Centralized structured log storage/query      |
| Metrics/Alerting   | Prometheus + Grafana              | Dashboard and alert rules                     |

---

## Quick Start

> **Warning:** `make deploy` starts the response engine in live mode, so it can delete or
> isolate pods. Its webhooks are not authenticated, so any pod in the cluster could trigger
> this. For a safe trial, install the Helm chart with
> `k8s/helm/ids-system/values-minikube.yaml`, which turns on dry-run mode. The cluster test
> used this chart. The `make` targets below have not been tested end to end.

```bash
# Prerequisites: Docker, docker-compose, minikube/kind, Python ≥ 3.10, Go ≥ 1.22
# Linux kernel ≥ 5.8 required for eBPF BTF support

# 1. Clone the project
git clone <repo-url> && cd ids-system

# 2. Start local dev environment (Docker Compose; the response engine is a stub that only logs)
docker-compose up -d

# 3. Bootstrap a local Kubernetes cluster
make bootstrap-k8s        # spins up minikube + installs Falco via Helm

# 4. Deploy all components into the cluster
make deploy

# 5. Run the ML training pipeline (requires NSL-KDD in ml/data/raw/, see ml/data/README.md)
make finetune

# 6. Run attack simulations (the eight thesis scenarios are in demo/, see demo/README.md)
make simulate-attacks
```

---

## Project Structure

```
ids-system/
├── ebpf/                   # eBPF kernel probes (C) + userspace loader (Python)
│   ├── probes/             # BPF C programs: syscall_monitor, network_monitor
│   └── loader/             # Python loader using BCC/libbpf
├── falco/                  # Falco configuration and custom detection rules
│   ├── rules/              # custom_rules.yaml
│   └── config/             # falco.yaml
├── ml/                     # ML fine-tuning pipeline and inference service
│   ├── data/               # raw, processed, labeled datasets
│   ├── models/             # saved fine-tuned model checkpoints
│   ├── results/            # result tables of the five-seed experiments
│   ├── training/           # finetune.py, experiments.py, make_tables.py, ...
│   ├── inference/          # REST API serving the fine-tuned model
│   └── notebooks/          # Jupyter notebooks for exploration & analysis
├── response-engine/        # Kubernetes response controller (Go)
│   ├── cmd/                # Main entrypoint
│   └── pkg/                # detector, responder, k8s client packages
├── logging/                # ELK, Prometheus, Grafana configs
│   ├── elasticsearch/
│   ├── logstash/
│   ├── kibana/
│   ├── prometheus/
│   └── grafana/
├── k8s/                    # Kubernetes manifests and Helm charts
│   ├── manifests/          # Namespace, Falco, response-engine, ml-service, monitoring
│   └── helm/               # Helm chart: ids-system
├── tests/                  # Unit, integration, e2e, attack simulations
│   ├── unit/
│   ├── integration/
│   ├── e2e/
│   └── attack-simulations/ # Scripted attack scenarios for validation
├── dashboard/              # React dashboard
├── demo/                   # Eight demo scenarios
├── scripts/                # setup.sh, simulate-attack.sh
├── docs/                   # Architecture, threat model, roadmap, diagrams
│   └── diagrams/
├── docker-compose.yml      # Local dev environment
└── Makefile                # Unified build/deploy/test commands
```

---

## Documentation

- [Architecture Design](docs/architecture.md)
- [Threat Model](docs/threat-model.md)
- [Project Roadmap](docs/roadmap.md)

---

## Requirements

| Dependency         | Minimum Version | Notes                                   |
|--------------------|-----------------|-----------------------------------------|
| Linux kernel       | 5.8             | BTF + CO-RE support for eBPF            |
| Docker             | 24.x            |                                         |
| Docker Compose     | 2.x             |                                         |
| Kubernetes         | 1.28            | minikube ≥ 1.30 or kind ≥ 0.20          |
| Python             | 3.10            |                                         |
| Go                 | 1.22            |                                         |
| CUDA GPU           | Optional        | Speeds up transformer fine-tuning       |

---

## Reproducibility

- The thesis results come from `ml/training/experiments.py` (seeds 42 to 46), and
  `ml/training/make_tables.py` builds the tables from the saved predictions
- Random seeds are fixed for training, data splits and evaluation. Whether repeated runs are
  bit-identical was not tested
- The raw prediction arrays are not in Git, so rebuilding the tables means re-running the
  experiments
- Docker images are referenced by tag, not pinned by digest

---

## License

Academic use only.
