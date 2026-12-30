## Runtime Intrusion Detection & Response System for Cloud-Native Containers

A research prototype of a multi-layered intrusion detection and response system
for Kubernetes, built as a Master's thesis project. The system combines
behavioral monitoring with Falco, machine learning-based classification of
network connections, and a policy-driven response engine. It was tested in a
single-node cluster, with the response engine in dry-run mode.

### Architecture

The system is designed in five layers:

1. **eBPF Probes** — Design prototype of custom syscall and network probes
   (CO-RE/BTF); not compiled or run
2. **Falco Rules Engine** — Behavioral detection from real system calls with
   Falco's default rules; 8 custom rules mapped to MITRE ATT&CK are written but
   were not loaded in the tests
3. **ML Classifier** — FT-Transformer trained on NSL-KDD, classifying
   connections into 5 categories (Normal, DoS, Probe, R2L, U2R) with a macro-F1
   of 0.613 ± 0.012 and a ROC-AUC of 0.896 ± 0.035 on KDDTest+ over five seeds
   (XGBoost: 0.628 and 0.942); no significant macro-F1 difference between the
   two was detected, and the classifier is not connected to live traffic
4. **Response Engine** — Policy-driven actions (KILL, ISOLATE, CORDON, LOG)
   through the Kubernetes API, tested in dry-run mode only
5. **Observability Stack** — Dashboard, alert rules and centralized logging; the
   alerts for an outage of Falco and Falcosidekick were tested in the cluster

### Tech Stack

| Layer              | Technologies                                           |
|--------------------|--------------------------------------------------------|
| ML Model           | PyTorch, FT-Transformer, SMOTE, class weights          |
| ML Inference API   | FastAPI, Uvicorn                                       |
| Response Engine    | Go, Kubernetes client-go, Zap logger                   |
| Behavioral Detection | Falco (modern eBPF driver), Falcosidekick            |
| Orchestration      | Kubernetes, Helm, Minikube, Docker                     |
| Monitoring         | Prometheus, Grafana (provisioned dashboards + alerts)  |
| Logging            | Elasticsearch, Logstash, Kibana, Fluent Bit            |
| Dashboard          | React, TypeScript, Vite, Recharts                      |
| Data               | NSL-KDD dataset (125k training / 22k test samples)     |
