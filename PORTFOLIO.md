## Runtime Intrusion Detection & Response System for Cloud-Native Containers

A multi-layered intrusion detection and automated response system designed for
Kubernetes environments, built as a Master's thesis project. The system combines
kernel-level behavioral monitoring with machine learning-based network traffic
classification to detect and autonomously respond to security threats in
real-time.

### Architecture

The system operates across five detection and response layers:

1. **eBPF Probes** — Kernel-level syscall tracing using CO-RE/BTF for
   low-overhead container monitoring
2. **Falco Rules Engine** — Behavioral detection with 8 custom rules mapped to
   the MITRE ATT&CK framework (container escapes, binary drops, sensitive file
   reads, shell spawns)
3. **ML Classifier** — FT-Transformer neural network trained on NSL-KDD,
   classifying network traffic into 5 categories (Normal, DoS, Probe, R2L, U2R)
   with a ROC-AUC of 0.906
4. **Automated Response Engine** — Policy-driven actions (KILL, ISOLATE, CORDON,
   LOG) executed via the Kubernetes API based on threat severity
5. **Observability Stack** — Real-time dashboards, alerting, and centralized
   logging for full operational visibility

### Tech Stack

| Layer              | Technologies                                           |
|--------------------|--------------------------------------------------------|
| ML Model           | PyTorch, FT-Transformer, SMOTE, Stratified K-Fold     |
| ML Inference API   | FastAPI, Uvicorn                                       |
| Response Engine    | Go, Kubernetes client-go, Zap logger                   |
| Behavioral Detection | Falco, Falcosidekick, eBPF (CO-RE)                  |
| Orchestration      | Kubernetes, Helm, Minikube, Docker                     |
| Monitoring         | Prometheus, Grafana (provisioned dashboards + alerts)  |
| Logging            | Elasticsearch, Logstash, Kibana, Fluent Bit            |
| Dashboard          | React, TypeScript, Vite, Recharts                      |
| Data               | NSL-KDD dataset (125k training / 22k test samples)     |
