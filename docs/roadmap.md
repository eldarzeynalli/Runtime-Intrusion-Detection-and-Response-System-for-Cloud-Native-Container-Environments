# Project Roadmap

**Project:** Runtime Intrusion Detection and Response System for Cloud-Native Container Environments
**Total estimated duration:** 6 months (thesis timeline)

---

## Phases at a Glance

```
Month 1          Month 2          Month 3          Month 4          Month 5          Month 6
|                |                |                |                |                |
|-- Phase 1 -----|                |                |                |                |
|   Design       |                |                |                |                |
|                |-- Phase 2 -----|                |                |                |
|                |   Data         |                |                |                |
|                |   Collection   |-- Phase 3 -----|                |                |
|                |                |   Model        |                |                |
|                |                |   Fine-tuning  |-- Phase 4 -----|                |
|                |                |                |   Implementation|               |
|                |                |                |                |-- Phase 5 -----|
|                |                |                |                |   Testing &    |
|                |                |                |                |   Evaluation   |
|                |                |                |                |                |-- Phase 6
|                |                |                |                |                |   Docs & Write-up
```

---

## Phase 1 — System Design (Weeks 1-4)

**Goal:** Finalise architecture, threat model, and toolchain decisions before writing any code.

| # | Task | Deliverable | Status |
|---|------|------------|--------|
| 1.1 | Define system architecture and component boundaries | docs/architecture.md | Done |
| 1.2 | Write threat model (STRIDE + MITRE ATT&CK) | docs/threat-model.md | Done |
| 1.3 | Scaffold project structure with placeholder files | All directories | Done |
| 1.4 | Justify tech stack choices (eBPF, Falco, FT-Transformer, Go) | Architecture Section 6 | Done |
| 1.5 | Spin up Kubernetes dev environment (minikube) | scripts/setup.sh | Pending |
| 1.6 | Literature review: IDS surveys, NSL-KDD papers, eBPF monitoring | Chapter 2 draft | Pending |
| 1.7 | Key papers to cite: Gorishniy 2021, Tavallaee 2009, Falco CNCF | BibTeX file | Pending |

**Exit criteria:** Architecture reviewed by supervisor; dev cluster running; literature outline complete.

---

## Phase 2 — Data Collection and Preparation (Weeks 3-6)

**Goal:** Obtain and prepare the NSL-KDD dataset. Collect live container traces for qualitative validation.

| # | Task | Deliverable | Status |
|---|------|------------|--------|
| 2.1 | Download NSL-KDD (KDDTrain+.txt, KDDTest+.txt) from UNB | ml/data/raw/ | Pending |
| 2.2 | Exploratory data analysis — class distribution, feature statistics | ml/notebooks/exploration.ipynb | Pending |
| 2.3 | Implement NslKddPreprocessor (OrdinalEncoder + MinMaxScaler) | ml/training/dataset.py | Done |
| 2.4 | Visualise class imbalance (U2R: 67 samples, R2L: 995 samples) | Notebook figures | Pending |
| 2.5 | Implement and unit-test SMOTE pipeline | dataset.py apply_smote() | Done |
| 2.6 | Validate stratified k-fold splits preserve class ratios | Unit test | Pending |
| 2.7 | Collect live eBPF traces from dev cluster (benign workloads) | ml/data/raw/live_traces/ | Pending |
| 2.8 | Implement eBPF to NSL-KDD feature mapper | ml/inference/feature_mapper.py | Done |

**Exit criteria:** Dataset EDA notebook complete with class distribution plots.
SMOTE pipeline passes unit tests. Feature mapper unit-tested against mock eBPF events.

---

## Phase 3 — Model Fine-tuning (Weeks 5-9)

**Goal:** Train, tune, and validate the FT-Transformer. Establish XGBoost baseline. Run ablation study.

### 3.1 XGBoost Baseline

| # | Task | Deliverable |
|---|------|------------|
| 3.1.1 | Train XGBoost with per-sample class weights + SMOTE | finetune.py train_xgboost() |
| 3.1.2 | Evaluate: per-class F1, AUC, confusion matrix | evaluate.py output |
| 3.1.3 | Tune hyperparameters via RandomizedSearchCV | Notebook |

### 3.2 FT-Transformer

| # | Task | Deliverable |
|---|------|------------|
| 3.2.1 | Implement FeatureTokenizer (numerical projections + categorical embeddings) | ft_transformer.py |
| 3.2.2 | Implement Pre-LN Transformer encoder blocks | ft_transformer.py |
| 3.2.3 | Train with all 4 imbalance techniques enabled | finetune.py |
| 3.2.4 | Track all runs in MLflow | mlruns/ |
| 3.2.5 | Tune: d_token, n_blocks, dropout, learning rate | config.yaml + MLflow |
| 3.2.6 | Save best checkpoint and preprocessor | ml/models/fine_tuned/ |

### 3.3 Ablation Study

| Variant | SMOTE | Class weights | Threshold tuning | Expected U2R recall impact |
|---------|-------|---------------|-----------------|---------------------------|
| Full pipeline | YES | YES | YES | Baseline (target > 0.60) |
| No SMOTE | NO | YES | YES | -30 to -50% expected |
| No class weights | YES | NO | YES | -20 to -40% expected |
| No threshold tuning | YES | YES | NO | -10 to -20% expected |
| XGBoost baseline | (own) | (sample_weight) | N/A | Comparison point |

### 3.4 Target Metrics (KDDTest+)

| Metric | Target | Notes |
|--------|--------|-------|
| Macro-F1 | > 0.92 | Primary comparison metric |
| U2R recall | > 0.60 | Most critical — rarest class |
| R2L recall | > 0.75 | Second rarest class |
| DoS F1 | > 0.97 | High-volume, easier to detect |
| Inference latency | < 5ms | CPU, single sample |

**Exit criteria:** FT-Transformer macro-F1 exceeds XGBoost; U2R recall target met;
ablation table complete with statistical significance notes.

---

## Phase 4 — System Implementation (Weeks 8-14)

**Goal:** Integrate all components into a running end-to-end system on Kubernetes.

| # | Task | Deliverable | Status |
|---|------|------------|--------|
| 4.1 | Compile eBPF probes on Linux 5.8+ (WSL2 / VM required) | ebpf/probes/*.bpf.o | Pending |
| 4.2 | Test eBPF loader: ring buffer, event deserialisation, Kafka output | ebpf/loader/loader.py | Pending |
| 4.3 | Deploy Falco via Helm on minikube | Helm release | Pending |
| 4.4 | Test custom Falco rules against simulate-attack.sh | Alert output validation | Pending |
| 4.5 | Deploy ML inference API in Kubernetes | k8s/manifests/ml-service/ | Pending |
| 4.6 | Build and unit-test Go response engine | go test ./... passes | Pending |
| 4.7 | Wire Falcosidekick to response engine webhook | Integration test | Pending |
| 4.8 | Wire ML API inference results to response engine | Integration test | Pending |
| 4.9 | Deploy ELK stack via docker-compose | Kibana dashboard visible | Pending |
| 4.10 | Configure Prometheus scrape targets + Grafana dashboards | logging/grafana/ | Pending |
| 4.11 | End-to-end test: attack simulation triggers detection + response | tests/e2e/ | Pending |

**Exit criteria:** Full pipeline runs on minikube. All 5 attack simulation scenarios
trigger at least one detection. At least one automated response action executes.

---

## Phase 5 — Testing and Evaluation (Weeks 13-18)

### 5.1 ML Evaluation (offline, KDDTest+)

- Per-class precision, recall, F1 with confidence intervals
- Confusion matrices (normalised) for all model variants
- ROC curves per class (one-vs-rest)
- Full ablation table with statistical test (Wilcoxon signed-rank)
- Inference latency benchmarks (CPU and GPU if available)

### 5.2 System Evaluation (live Kubernetes cluster)

| Experiment | Method | Metric |
|------------|--------|--------|
| False positive rate | 1-hour normal workload | FP alerts per hour |
| True positive rate | 5 scripted attack scenarios | Detection rate % |
| Response latency | Time from alert to NetworkPolicy | Seconds |
| eBPF CPU overhead | With/without probes under load | % CPU increase |
| Falco rule precision | TP vs FP per rule category | Per-rule precision |

### 5.3 Attack Simulation Scenarios

| Scenario | Script | Detection layers expected |
|----------|--------|--------------------------|
| Shell spawn | simulate-attack.sh shell | Falco WARN + ML |
| Privilege escalation | simulate-attack.sh priv-escalation | Falco ERROR + eBPF |
| Network scan | simulate-attack.sh network-scan | Falco CRIT + ML probe class |
| Crypto mining | simulate-attack.sh crypto | Falco ALERT |
| Sensitive file access | simulate-attack.sh escape | Falco CRIT |

**Exit criteria:** All 5 scenarios detected by at least one layer.
Response engine executes ISOLATE or KILL for at least 2 scenarios.
Evaluation chapter data tables complete.

---

## Phase 6 — Documentation and Thesis Write-up (Weeks 16-24)

| # | Chapter | Key content |
|---|---------|------------|
| 6.1 | Introduction | Problem statement, contributions, structure |
| 6.2 | Background | eBPF, Falco, transformers for tabular data, NSL-KDD, class imbalance |
| 6.3 | System Architecture | Component descriptions, data flow, security model |
| 6.4 | ML Pipeline | NSL-KDD preprocessing, FT-Transformer, SMOTE, ablation study |
| 6.5 | Runtime Integration | eBPF loader, feature mapper, inference API, response engine |
| 6.6 | Evaluation | All tables, figures, statistical analysis |
| 6.7 | Conclusion | Summary of contributions, limitations, future work |

**Documentation checklist:**
- README.md updated with final setup instructions
- All MLflow runs archived
- Docker images pinned to digest hashes
- All unit and integration tests passing (make test-unit test-integration)
- Attack simulation outputs saved as figures for thesis
- Confusion matrices and ablation tables exported to LaTeX

---

## Key Milestones

| Milestone | Target week | Deliverable |
|-----------|-------------|------------|
| M1: Architecture approved | Week 2 | docs/architecture.md signed off |
| M2: Dataset pipeline ready | Week 5 | NSL-KDD loads, SMOTE passes tests |
| M3: Baseline model trained | Week 7 | XGBoost macro-F1 > 0.88 on KDDTest+ |
| M4: FT-Transformer trained | Week 9 | Beats baseline; ablation complete |
| M5: Full system running | Week 14 | End-to-end test passes all 5 scenarios |
| M6: Evaluation complete | Week 18 | All metrics tables finalised |
| M7: Thesis draft submitted | Week 22 | Full draft to supervisor |
| M8: Final submission | Week 24 | Submitted to examination board |

---

## Risk Register

| Risk | Probability | Impact | Mitigation |
|------|-------------|--------|-----------|
| eBPF compilation fails on Windows dev machine | High | High | Use WSL2 or Linux VM; all eBPF runs in Docker/CI |
| U2R recall stays below 0.60 target | Medium | Medium | Further augmentation; relax threshold; document as limitation |
| Minikube resource exhaustion | Medium | Low | Switch to kind; reduce replica counts |
| NSL-KDD novel attack types degrade test F1 | Medium | Medium | Document explicitly; analyse per-subtype performance |
| Supervisor review delays | Low | Medium | Weekly check-ins; milestone-driven schedule |
