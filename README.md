# Runtime Intrusion Detection and Response System for Cloud-Native Container Environments

> **Thesis Project** | MSc / Graduate Research
> **Focus:** Runtime security, eBPF, behavioral ML, Kubernetes-native response automation

---

## Abstract

This project implements a multi-layered runtime intrusion detection and automated response
framework for cloud-native container environments. It combines:

- **Kernel-level eBPF syscall tracing** for zero-overhead observability
- **Falco** behavioral rule engine with custom detection rules
- **Fine-tuned FT-Transformer model** (PyTorch) for ML-based anomaly classification of
  network traffic into 5 classes (normal / dos / probe / r2l / u2r) on the NSL-KDD dataset
- **Kubernetes-native response engine** (Go) that autonomously isolates or terminates
  compromised pods
- **Centralized logging and observability** via ELK Stack + Prometheus + Grafana

---

## System Components

| Component          | Technology                        | Role                                          |
|--------------------|-----------------------------------|-----------------------------------------------|
| eBPF Monitor       | libbpf / BCC (C + Python)         | Kernel-level syscall capture, ring buffer I/O |
| Detection Engine   | Falco + YAML rules                | Rule-based behavioral anomaly detection       |
| ML Classifier      | FT-Transformer fine-tuned (PyTorch) | 5-class network traffic classification (NSL-KDD) |
| Response Engine    | Go + controller-runtime           | K8s-native automated response (isolate/kill)  |
| Alert Forwarder    | Falcosidekick                     | Multi-sink alert routing                      |
| Log Ingestion      | Elasticsearch + Logstash + Kibana | Centralized structured log storage/query      |
| Metrics/Alerting   | Prometheus + Grafana + Alertmanager | Dashboards, SLOs, alert notifications       |

---

## Quick Start

```bash
# Prerequisites: Docker, docker-compose, minikube/kind, Python ≥ 3.10, Go ≥ 1.22
# Linux kernel ≥ 5.8 required for eBPF BTF support

# 1. Clone the project
git clone <repo-url> && cd ids-system

# 2. Start local dev environment (all services via Docker Compose)
docker-compose up -d

# 3. Bootstrap a local Kubernetes cluster
make bootstrap-k8s        # spins up minikube + installs Falco via Helm

# 4. Deploy all components into the cluster
make deploy

# 5. Run the ML fine-tuning pipeline (requires labeled data in ml/data/labeled/)
make finetune

# 6. Run attack simulations to validate detection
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
│   ├── rules/              # custom_rules.yaml, base_rules.yaml
│   └── config/             # falco.yaml
├── ml/                     # ML fine-tuning pipeline and inference service
│   ├── data/               # raw, processed, labeled datasets
│   ├── models/             # saved fine-tuned model checkpoints
│   ├── training/           # finetune.py, dataset.py, evaluate.py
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
├── scripts/                # setup.sh, deploy.sh, simulate-attack.sh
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

- All ML experiments tracked via **MLflow** (see `ml/`)
- Random seeds fixed across training, data splits, and evaluation
- Docker images pinned to **digest hashes** in all manifests
- `docker-compose.yml` includes deterministic volume mounts for data
- See [Architecture](docs/architecture.md) for full reproducibility notes

---

## License

Academic use only. See `LICENSE`.
