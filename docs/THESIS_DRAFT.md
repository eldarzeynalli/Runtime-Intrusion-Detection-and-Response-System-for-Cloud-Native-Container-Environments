# Implementation of a Runtime Intrusion Detection and Response System for Cloud Native Container Environments

**Master of Science Thesis — Computer Science / Cybersecurity**

---

## Abstract

Container orchestration platforms such as Kubernetes have become the dominant substrate for cloud-native workloads, yet their security monitoring remains largely reactive. This thesis presents the design, implementation, and evaluation of a five-layer Runtime Intrusion Detection and Response System (IDS) purpose-built for Kubernetes environments. The system integrates kernel-level eBPF telemetry, behavioral rule-based detection via Falco, a deep-learning network traffic classifier based on the Feature-Tokenizer Transformer (FT-Transformer) architecture trained on the NSL-KDD benchmark, and an automated Kubernetes-native response engine written in Go.

The ML classifier assigns connections to five traffic classes: normal, DoS, probe, R2L and U2R. The training data are extremely imbalanced (U2R has 52 records, 0.04%), so the training pipeline combines SMOTE oversampling, class weights and validation-based threshold tuning. Under a leak-free, multi-seed protocol, no significant macro-F1 difference was detected between the FT-Transformer (0.613 ± 0.012 on KDDTest+, five seeds) and XGBoost (0.628 ± 0.006). The FT-Transformer showed higher recall on DoS (82.4% against 78.9%) and, unevenly across seeds, on R2L (23.1% against 13.2%), but lower recall on Probe (65.1% against 74.3%), more false alarms (7.8% against 3.0% of normal records) and a far higher training cost. In a 2×2 ablation over five seeds, class weights improved macro-F1 by 0.043 and R2L recall by 8.0 percentage points on average, with gains in every seed. No clear effect of SMOTE was detected, and threshold tuning had no effect on the full configuration. Both models still miss most R2L records.

The system is deployed on a single-node Kubernetes cluster (minikube) and exercised with eight attack scenarios. Two scenarios trigger Falco's default rules from real system calls in a container, and Falcosidekick forwards the alerts to the response engine. A third scenario injects a Falco-format alert directly into the response engine. Four scenarios send hand-built NSL-KDD feature vectors to the ML service and forward its predictions; no live traffic is classified. The custom eBPF probes could not be compiled in the demonstration environment and remain a design prototype, and the custom Falco rules were not loaded. The response engine evaluates its policy and logs ISOLATE, KILL and LOG decisions in dry-run mode, without changing cluster state. Fluent Bit and an ELK stack aggregate the logs of all IDS pods, and Prometheus and Grafana provide metrics and a dashboard. Because of a configuration error, the five Grafana alert rules of the demonstration could not be evaluated and must have fired permanently, as established afterwards, so alerting did not work. In a later test in a new single-node cluster, the corrected alerts for an outage of Falco or Falcosidekick fired and cleared in three of three runs; the other six corrected rules were not triggered there.

**Keywords**: intrusion detection, Kubernetes, eBPF, Falco, machine learning, FT-Transformer, NSL-KDD, cloud-native security, MITRE ATT&CK, anomaly detection.

---

## Table of Contents

1. Introduction
2. Background and Related Work
3. System Architecture
4. Layer 1: eBPF Runtime Monitoring
5. Layer 2: Behavioral Detection with Falco
6. Layer 3: Machine Learning Inference Service
7. Layer 4: Automated Response Engine
8. Layer 5: Observability Stack
9. Evaluation
10. Discussion
11. Conclusion and Future Work
12. References
13. Appendices

---

## 1. Introduction

### 1.1 Motivation

The rapid adoption of microservice architectures and container orchestration has fundamentally transformed how software is developed, deployed, and operated. Kubernetes is now widely used for this orchestration: in the 2024 annual survey of the Cloud Native Computing Foundation (CNCF), 80% of the responding organisations ran it in production, up from 66% in 2023 [CNCF, 2025]. The respondents are members of the cloud-native community, so the figure describes that community rather than all organisations. This ubiquity brings with it a commensurate expansion of the attack surface: every new pod is a potential entry point, every inter-service API call a potential lateral movement vector, and every privileged container a potential escape route to the host.

Traditional intrusion detection systems were designed for a world of stable perimeters and long-lived servers. They assume that a monitored host exists for days or weeks, that network topology changes slowly, and that the identity of a process is stable. None of these assumptions hold in a container environment. Containers are ephemeral — they may exist for seconds during a job run, or be replaced by a new version within a rolling update. The network topology changes continuously as Kubernetes schedules pods across nodes. Process identities rotate with each container restart, and a container's IP address may be recycled within minutes.

This mismatch between the threat model assumed by legacy IDS tools and the reality of Kubernetes workloads creates a dangerous blind spot. Security teams running commercial or open-source IDS software in front of their clusters may achieve good perimeter coverage while remaining blind to attacks that exploit Kubernetes-specific mechanisms: container escapes via privileged pods, lateral movement through the cluster's internal network, API server abuse via compromised service accounts, or supply-chain attacks that install backdoors at image build time.

A cloud-native IDS must be designed from the ground up for the Kubernetes operational model. It must observe at the kernel level — where all container actions ultimately resolve — and correlate those observations with Kubernetes-level metadata (pod name, namespace, labels, service account). It must respond through Kubernetes primitives — NetworkPolicies, pod deletion, node cordoning — rather than through host-level firewall rules that may be bypassed by container networking overlays. And it must be deployable and operable using standard Kubernetes tooling: Helm, kubectl, and YAML manifests.

Beyond the architectural requirement, there is a pressing need for machine learning integration. Signature-based detection — matching events against a library of known bad patterns — is effective against known threats but is inherently blind to novel attacks. The arms race between attackers who craft new techniques and defenders who write new signatures is a race that defenders cannot win at scale. A complementary anomaly detection layer that learns the statistical fingerprint of normal behaviour and flags deviations can, in principle, detect zero-day exploits, slow-and-low intrusions, and polymorphic attacks that evade signature matching.

The challenge is to do this practically. Much of the work on ML-based network intrusion detection evaluates classifiers on benchmark datasets only, and Arp et al. [2022] list such lab-only evaluation among ten common pitfalls of machine learning in security research. The gap between "classifier trained on NSL-KDD achieves X% accuracy" and "classifier classifying live Kubernetes traffic in real time" involves dozens of engineering decisions: how to extract the right features from raw kernel events, how to handle class imbalance in training data, how to deploy the model as a low-latency microservice, and how to connect its outputs to automated remediation.

This thesis works towards closing that gap. It builds the deployment, automated response and observability around a classifier, and it specifies the feature-mapping step. The live telemetry feed itself remains future work (Sections 4 and 6.9).

### 1.2 Problem Statement

The central problem addressed is: *How can a practical, open-source, cloud-native intrusion detection and response system be designed and implemented for Kubernetes environments, combining kernel-level telemetry, behavioral rule-based detection, and machine learning classification into a single operationally deployable system?*

Three sub-problems are addressed:

1. **Detection breadth**: No single detection technique is sufficient. Signature-based detection misses novel attacks; anomaly detection produces false positives on legitimate behavioural variation. A hybrid architecture combining both is necessary.

2. **Class imbalance in ML training**: The NSL-KDD training set contains only 52 U2R samples (0.04% of the dataset). A classifier trained without imbalance handling has little incentive to learn this class, because ignoring it barely changes the training loss or the accuracy. This thesis examines oversampling, cost-sensitive learning and threshold tuning as countermeasures.

3. **System integration**: The detection pipeline must connect kernel-level events to Kubernetes-level responses through well-defined interfaces, and its components must be monitored, so that the failure of a detection component is noticed. This requires careful API design, feature mapping between kernel event representations and ML model inputs, and reliable policy evaluation logic.

### 1.3 Research Questions and Objectives

The problem statement leads to three research questions:

- **RQ1 (model choice)**: Under a leak-free, multi-seed protocol on NSL-KDD, does an FT-Transformer detect attacks better than the tree-based baselines XGBoost and Random Forest, overall and per attack class?
- **RQ2 (class imbalance)**: How do SMOTE oversampling, class weighting and threshold tuning affect the FT-Transformer's recall on the rare classes R2L and U2R, and its macro-F1?
- **RQ3 (system integration)**: To what extent can open-source components be combined into a working detection-to-response pipeline in Kubernetes, and which gaps separate the resulting prototype from automated response to live traffic?

RQ1 is answered by the model comparison in Section 9.2 and RQ2 by the ablation study in Section 9.3. RQ3 is answered by the integration tests in Section 9.4 and the analysis of limitations and security in Sections 10.1 and 10.3. Section 11.1 answers each question in turn.

To answer these questions, the thesis pursues five objectives. Objectives 2 and 3 serve RQ1 and RQ2, and objectives 1, 4 and 5 serve RQ3:

1. **Architecture**: Design a multi-layer IDS architecture that is cloud-native from the ground up, using Kubernetes APIs as the integration substrate throughout.
2. **ML classifier**: Train an FT-Transformer on NSL-KDD with explicit handling of the class imbalance, and measure its detection performance, including recall on the rare classes (U2R, R2L), against tree-based baselines.
3. **Ablation study**: Measure the separate effects of SMOTE and class weights, and their interaction, in a 2×2 ablation over five seeds, and measure the effect of threshold tuning on the full configuration.
4. **System integration**: Deploy the detection, response and observability layers in a single-node Kubernetes cluster, and demonstrate the path from a detection to a logged response decision in dry-run mode. The inputs are Falco alerts, from real container actions and one injected payload, and ML predictions on hand-built feature vectors. The custom eBPF telemetry layer is designed and analysed as a prototype.
5. **Observability**: Monitor the IDS components with standard open-source tools (Prometheus, Grafana, ELK stack): collect their metrics and logs, and raise an alert when a detection component fails.

### 1.4 Contributions

The primary contributions of this work are:

1. **Five-layer IDS architecture**: A layered design combining a prototype eBPF telemetry layer (Layer 1), Falco behavioral detection (Layer 2), FT-Transformer ML classification (Layer 3), a Go response engine (Layer 4), and an ELK + Prometheus/Grafana observability stack (Layer 5). Layers 2 to 5 are deployed with Helm charts and Kubernetes manifests in a single-node minikube cluster; Layer 1 is a design prototype.

2. **Leak-free training and evaluation pipeline**: An FT-Transformer pipeline for NSL-KDD that combines SMOTE oversampling with a per-class cap, class-weighted cross-entropy loss and per-class threshold tuning. Oversampling is applied only to the training split, early stopping and threshold tuning use only a validation split of real records, and the test sets are used only for the final evaluation. "Leak-free" refers to the test sets: the encoder and scaler are fitted on all of `KDDTrain+`, including the validation records (Section 10.2). The baselines pass through the same pipeline (Chapter 6).

3. **Multi-seed comparison and ablation**: A comparison of the FT-Transformer with XGBoost and Random Forest over five seeds, with paired significance tests, and an ablation over the same seeds that crosses SMOTE with class weights in a 2×2 design and examines threshold tuning on the full configuration. Negative results are reported as such: no significant macro-F1 difference from XGBoost was detected, no clear effect of SMOTE was detected, and threshold tuning had no effect on the full configuration (Sections 9.2 and 9.3).

4. **Feature-mapping design for live classification**: An `EbpfToNslKddMapper` component that specifies how kernel-level connection events would be turned into the 41 NSL-KDD features. It documents which features can be observed, which can only be approximated, and which must be imputed. The mapper is implemented but not yet connected to live telemetry, and its fidelity has not been validated (Section 6.9).

5. **Kubernetes deployment**: Helm charts, Kubernetes manifests, RBAC configurations, Docker images and a monitoring configuration for deploying the system from source in a single-node minikube cluster, demonstrated with eight attack scenarios in dry-run mode (Section 9.4). Falco was installed with a separate command (Section 5.3), and the alert rules did not work during the demonstration; in a later single-node test cluster, the corrected alerts for an outage of Falco and Falcosidekick fired and cleared in three of three runs, while the other corrected rules were not triggered there (Sections 8.3 and 9.4).

### 1.5 Thesis Organisation

The remainder of this thesis is organised as follows. Section 2 surveys relevant background and related work across intrusion detection, eBPF, machine learning for NIDS, and Kubernetes security. Section 3 describes the overall system architecture and the design decisions that shape it. Sections 4 through 8 detail the implementation of each of the five layers. Section 9 presents comprehensive evaluation results including training metrics, the ablation study, and system integration tests. Section 10 discusses limitations, threats to validity, and security considerations. Section 11 answers the research questions and outlines seven directions for future work. Appendices provide the full Falco rule listing, model hyperparameter table, and key code structure overview.

---

## 2. Background and Related Work

### 2.1 Intrusion Detection Systems: A Taxonomy

Intrusion detection has been studied since Anderson's 1980 report on using audit trails to monitor computer systems for security threats [Anderson, 1980] and Denning's model of detecting intrusions as abnormal patterns of system use [Denning, 1987]. Surveys of the field commonly distinguish two detection paradigms [Khraisat et al., 2019].

**Signature-based IDS (SIDS)** maintains a library of known attack patterns, such as byte sequences, network signatures or behavioural templates, and raises an alert when observed events match a pattern. For an attack that is covered by a precise signature, a match is strong evidence, so false positives are usually few, although a loosely written signature can also match benign activity. The weakness of SIDS is that it cannot recognise attacks for which no signature exists: zero-day exploits, modified variants of known attacks, and multi-stage intrusions whose individual steps resemble legitimate activity [Khraisat et al., 2019].

**Anomaly-based IDS (AIDS)** learns a model of normal behaviour from benign data and flags observations that deviate from it [Denning, 1987]. In principle, it can detect any sufficiently unusual behaviour, including novel attacks. Its main weakness is the base-rate problem [Axelsson, 2000]: because attacks are rare, even a low false-positive rate can produce far more false alarms than true alarms. At 10,000 connections per second, for example, a false-positive rate of 0.1% produces about 10 false alarms per second, or roughly 860,000 per day.

**Hybrid approaches** combine both paradigms: signature matching for known threats and anomaly detection for novel ones. This thesis follows this strategy, with Falco rules at layer 2 and the ML classifier at layer 3.

A further dimension is the monitoring point. **Network IDS (NIDS)** inspects packet streams at network boundaries and is the subject of the NSL-KDD benchmark. **Host-based IDS (HIDS)** monitors system calls, process trees, and file system access at the endpoint level. In the 1999 DARPA evaluation, a combination of host- and network-based systems would have given the best overall performance [Lippmann et al., 2000b]. Intrusion detection for containers adapts host-based techniques to the container abstraction and typically observes the Linux kernel, where container boundaries are enforced. KubAnomaly, for example, collects system-call, I/O and network activity from containers in a Kubernetes cluster and classifies it with neural networks [Tien et al., 2019]. This thesis combines NIDS-style ML classification with HIDS-style kernel monitoring.

### 2.2 The NSL-KDD Benchmark Dataset

The KDD Cup 1999 dataset was derived from the 1998 DARPA intrusion detection evaluation [Lippmann et al., 2000a], which recorded about nine weeks of simulated network traffic on a LAN modelled on a US Air Force network, with attacks injected under controlled conditions. It was for a long time the most widely used dataset for evaluating anomaly-based NIDS [Tavallaee et al., 2009], but it has well-documented problems. It inherits the criticism of how the DARPA traffic was generated [McHugh, 2000], and Tavallaee et al. [2009] found that most of its records are duplicates, that two DoS attack types dominate it, and that about 98% of the training records and 86% of the test records were classified correctly by every one of 21 trained classifiers.

Tavallaee et al. [2009] built NSL-KDD from KDD Cup 1999 to address the first and third problems. They (1) removed redundant records, which made up about 78% of the KDD training data and 75% of its test data; (2) labelled every record with a difficulty level, defined as the number of 21 trained classifiers that classify it correctly (seven learning algorithms, each trained three times on different 50,000-record subsets of the KDD training data), and sampled records from each difficulty group in inverse proportion to the group's share of the original data, so that easy records no longer dominate; and (3) kept both sets small enough to be used in full. The resulting training set `KDDTrain+` has 125,973 records and the test set `KDDTest+` has 22,544. A harder test subset, `KDDTest-21`, contains only the test records that were not classified correctly by all 21 classifiers. Tavallaee et al. also report baseline results on the new test sets, but they trained their learners on the first 20% of `KDDTrain+` and report accuracy, so their figures are not comparable with the macro-F1 values of this thesis, which trains on all of `KDDTrain+` and averages over five seeds.

Each NSL-KDD record describes one connection with 41 features, conventionally grouped as follows:
- **Basic features (9)**: `duration`, `protocol_type`, `service`, `flag`, `src_bytes`, `dst_bytes`, `land`, `wrong_fragment`, `urgent`. Three of these are symbolic: `protocol_type` (tcp/udp/icmp), `service` (70 values in `KDDTrain+`) and `flag` (11 values).
- **Content features (13)**: `hot`, `num_failed_logins`, `logged_in`, `num_compromised`, `root_shell`, `su_attempted`, `num_root`, `num_file_creations`, `num_shells`, `num_access_files`, `num_outbound_cmds`, `is_host_login`, `is_guest_login`. These are derived from the connection payload using domain knowledge. `num_outbound_cmds` is zero in every `KDDTrain+` record.
- **Time-based traffic features (9)**: statistics over the connections of the previous two seconds, for example `count` (connections to the same host), `srv_count` (connections to the same service), `serror_rate` and `rerror_rate`.
- **Host-based traffic features (10)**: statistics over the previous 100 connections to the same destination host, for example `dst_host_count` and `dst_host_srv_count`.

Each record is labelled `normal` or with one of 39 attack sub-types, which are grouped into four categories. The table below uses the category mapping of this thesis's preprocessing code (`ml/training/dataset.py`); the record counts were computed from the two data files.

| Category | Sub-types in `KDDTrain+` | Sub-types that occur only in `KDDTest+` | `KDDTrain+` records | `KDDTest+` records |
|---|---|---|---|---|
| normal | — | — | 67,343 (53.46%) | 9,711 (43.08%) |
| DoS | back, land, neptune, pod, smurf, teardrop | apache2, mailbomb, processtable, udpstorm, worm | 45,927 (36.46%) | 7,460 (33.09%) |
| Probe | ipsweep, nmap, portsweep, satan | mscan, saint | 11,656 (9.25%) | 2,421 (10.74%) |
| R2L | ftp_write, guess_passwd, imap, multihop, phf, spy, warezclient, warezmaster | httptunnel, named, sendmail, snmpgetattack, snmpguess, xlock, xsnoop | 995 (0.79%) | 2,885 (12.80%) |
| U2R | buffer_overflow, loadmodule, perl, rootkit | ps, sqlattack, xterm | 52 (0.04%) | 67 (0.30%) |

Two properties of this split matter for the rest of the thesis. First, the minority classes are extremely small in training: U2R has 52 records and R2L 995. Second, the test set is not drawn from the training distribution. Seventeen attack sub-types occur only in `KDDTest+`, and they account for 3,750 of its 12,833 attack records (29.2%). For R2L, 686 of the 2,885 test records (23.8%) belong to unseen sub-types, and the two largest test sub-types, guess_passwd (1,231 records) and warezmaster (944), have only 53 and 20 training records. R2L is also far more common in the test set (12.80%) than in training (0.79%). Any classifier trained on `KDDTrain+` therefore faces both a covariate shift and a prior shift on R2L. Section 9.2 examines how far unseen sub-types account for the weak R2L performance.

NSL-KDD has been criticised for using simulated, 1999-era traffic that does not reflect modern attack patterns. It nevertheless remains a common benchmark for ML-based NIDS research, which allows comparison with prior work. Newer datasets, such as CICIDS-2017 [Sharafaldin et al., 2018] and UNSW-NB15 [Moustafa & Slay, 2015], address some of these limitations but have problems of their own: a re-examination of CICIDS-2017 found errors in its flow construction, feature extraction and labelling, and reconstructed or relabelled more than 20% of its traffic traces [Engelen et al., 2021]. Retraining on a newer dataset is identified as future work.

### 2.3 Machine Learning for Network Intrusion Detection

Classical ML approaches to NIDS include:

**Decision trees and random forests** [Breiman, 2001]: Decision trees are fast and interpretable. A random forest averages many trees, each grown with a random choice of features at every split, which reduces the error of single trees. A random forest was one of the seven learners that Tavallaee et al. [2009] used to construct NSL-KDD.

**Support Vector Machines** [Cortes and Vapnik, 1995]: Effective in high-dimensional feature spaces and with kernel tricks for non-linear boundaries. Computationally expensive at scale.

**Gradient-boosted trees** such as XGBoost [Chen and Guestrin, 2016]: A strong method for tabular classification, against which deep tabular models are usually compared [Gorishniy et al., 2021]. XGBoost and Random Forest are the baselines in this thesis.

**Deep learning approaches** to NIDS include convolutional and recurrent networks over connection features or sequences of connections, and autoencoders that learn a compressed representation of normal traffic and flag records with a high reconstruction error. Kitsune, for example, uses an ensemble of autoencoders for online, unsupervised detection [Mirsky et al., 2018].

The **Feature-Tokenizer Transformer (FT-Transformer)** [Gorishniy et al., 2021] is a transformer architecture for tabular data. Unlike conventional transformers, which are designed for sequential data (text, speech), FT-Transformer treats each tabular feature as a "token": a feature-specific linear projection maps the feature value into a shared embedding space, and the transformer's self-attention mechanism then learns interactions between features. A [CLS] token aggregates information from all feature tokens for final classification.

More precisely, each numerical feature is embedded with its own learned weight vector and bias, and each categorical feature with its own lookup table, so that all features become tokens of the same dimension. This suits NSL-KDD's mix of three categorical and 38 numerical features, which motivated its choice for this thesis. Gorishniy et al. [2021] also report that neither deep models nor gradient-boosted trees are superior on all tabular datasets, so Section 9.2 compares the FT-Transformer with tree-based baselines.

Evaluations of machine learning in security are also prone to methodological pitfalls. One of them is data snooping, where information that would not be available in practice is used during training or model selection [Arp et al., 2022]. The protocol of Chapter 6 keeps the test sets out of training, early stopping and threshold selection for this reason.

### 2.4 Class Imbalance in IDS

Class imbalance in IDS datasets is a well-studied problem with several families of solutions:

**Resampling methods** modify the class distribution of the training data. SMOTE (Synthetic Minority Over-sampling Technique) [Chawla et al., 2002] generates synthetic minority-class samples by interpolating between real samples in feature space: for each minority sample, k nearest neighbours are found, and a synthetic sample is created along the line segment connecting the sample to a randomly chosen neighbour. SMOTE variants include Borderline-SMOTE, which oversamples only minority samples near the class boundary [Han et al., 2005]; ADASYN, which generates more samples for minority samples that are harder to learn [He et al., 2008]; and SMOTE followed by the removal of Tomek links, which cleans the boundary after oversampling [Batista et al., 2004].

**Cost-sensitive learning** assigns different costs to different errors [Elkan, 2001]. In neural networks, a common form weights the loss so that misclassifying a minority class costs more. In cross-entropy loss, class weights inversely proportional to class frequency (`w_k = N / (K * n_k)`, the weighting used in this thesis) scale the gradient contribution of each sample.

**Threshold optimisation** recognises that the standard classification rule (argmax of softmax logits) need not be optimal when class distributions are skewed or errors have unequal costs [Elkan, 2001]. By adjusting per-class decision thresholds on a held-out validation set, one can trade precision for recall independently per class.

**Ensemble methods** train multiple classifiers on differently resampled views of the data and aggregate their predictions. This thesis does not use them.

This thesis combines the first three approaches, applied at complementary stages of the pipeline, and measures their effects in an ablation study (Section 9.3).

### 2.5 eBPF for Linux Security Monitoring

The extended Berkeley Packet Filter (eBPF) became available to user space with the `bpf()` system call in Linux 3.18 [Linux man-pages, bpf(2)] and has been extended substantially in later releases. eBPF allows small, sandboxed programs to be attached to various kernel hook points — tracepoints, kprobes, kretprobes, XDP hooks, cgroup hooks — and run safely inside the kernel, triggered by kernel events, without modifying kernel source code or loading kernel modules.

Safety is guaranteed by the **BPF verifier**, which performs static analysis of all BPF programs before loading: it checks that all memory accesses are in bounds, that the program terminates (loops were rejected in older kernels; bounded loops are accepted since Linux 5.3 [Rybczyńska, 2019]), and that helper function arguments are valid. Programs that fail verification are rejected.

Performance is a key advantage: eBPF programs run in kernel context and access kernel data structures directly, without the context switches required by a userspace monitoring agent. For packet processing at the network driver (XDP), Høiland-Jørgensen et al. [2018] measured up to 24 million minimum-sized packets per second on a single CPU core, and line rate on a 100 Gbps link with full-sized packets. These figures concern packet processing; they say nothing about the overhead of tracing system calls, which is what Falco and the probes of Layer 1 do, and that overhead was not measured in this work.

**CO-RE (Compile Once – Run Everywhere)** [Nakryiko, 2020] solves the historical portability problem of eBPF programs. Historically, BPF programs that accessed kernel struct fields needed to be recompiled for each kernel version, since field offsets change across kernel versions. CO-RE uses **BTF (BPF Type Format)**, a compact type format that records the actual types and field offsets of the running kernel. Kernels built with BTF expose it at `/sys/kernel/btf/vmlinux`, which the kernel documents since Linux 5.5 [Linux kernel documentation, sysfs-kernel-btf]. BPF programs compiled with CO-RE embed relocations that are patched by the BPF loader at runtime using the kernel's own BTF, eliminating the need to ship kernel headers or recompile per kernel.

**Falco** [Falco Project, n.d.-a] is an open-source runtime security tool that Sysdig created in 2016 and that became a graduated CNCF project in 2024 [CNCF, 2024]. It defines a rule language (YAML with Sysdig filter syntax) for matching kernel events, and an output system that can emit structured JSON alerts to various destinations. Falco has offered three kernel drivers: a kernel module, a legacy eBPF probe, and a modern eBPF probe that uses BTF and CO-RE. Its current documentation lists the modern eBPF probe as the default, alongside the kernel module [Falco Project, n.d.-b]. Falcosidekick is a companion service that forwards Falco's alerts to many destinations, including webhooks, chat services and Elasticsearch [Falco Project, n.d.-c].

### 2.6 Kubernetes Security Architecture

Kubernetes provides several security mechanisms that this thesis builds on and complements:

**Role-Based Access Control (RBAC)** defines what API operations are permitted for each subject (user, service account) on each resource type. The response engine is granted, through a ClusterRole, permission to delete pods, create and delete NetworkPolicies, and update nodes in every namespace (Section 7.7). This grant is broader than the engine needs.

**NetworkPolicy** is a Kubernetes API resource that expresses L3/L4 traffic rules as label selectors. A `deny-all` NetworkPolicy applied to a pod's labels effectively isolates it from all ingress and egress — the IDS's ISOLATE action.

**Pod Security Standards** (replacing PodSecurityPolicy, which was deprecated in Kubernetes v1.21 and removed in v1.25 [Kubernetes, n.d.]) define three policy levels (privileged, baseline, restricted) that restrict pod capabilities. The response engine runs as a non-root user, but Falco, and the eBPF loader if enabled, must run privileged in order to load kernel programs.

**Runtime security tooling**: Commercial products, such as Aqua Security, Sysdig Secure and Prisma Cloud, offer integrated container security. They are closed-source, so their detection models cannot be inspected or retrained, and they were not evaluated in this work. Open-source tools cover several parts of the problem:
- **Falco** detects threats with rules over kernel events [Falco Project, n.d.-a].
- **Tracee**, from Aqua Security, is an eBPF-based runtime security and forensics tool [Aqua Security, n.d.].
- **Tetragon**, from the Cilium project, provides eBPF-based security observability and can enforce policy in the kernel, by overriding the return value of a kernel function or by sending a signal such as SIGKILL to the offending process [Cilium, n.d.].
- **KubeArmor** restricts what pods and containers can do through Linux security modules such as AppArmor, SELinux and BPF-LSM [KubeArmor, n.d.].
- **NeuVector**, open-sourced by SUSE under the Apache 2.0 licence, learns the normal network connections and processes of each service in a discovery mode, reports deviations in a monitor mode, and blocks them in a protect mode [NeuVector, n.d.].
- **Kubescape**, a CNCF incubating project, includes a node agent that learns application profiles and raises alerts on anomalous behaviour [Kubescape, n.d.].

Learned behaviour models and automated responses therefore already exist in open-source tools, and research prototypes such as KubAnomaly [Tien et al., 2019] apply neural networks to container monitoring data. What this thesis adds is narrower: a supervised network-traffic classifier with an open training pipeline and a multi-seed evaluation, connected to rule-based detection and a Kubernetes-native response engine in one open-source prototype. The tools above were not compared experimentally with it.

---

## 3. System Architecture

### 3.1 Design Principles

The architecture is guided by four principles:

**1. Cloud-native first**: Every component is a Kubernetes workload. In the demonstration, the IDS chart deployed the ML service and the response engine, Falco was installed from its own Helm chart, and the monitoring and logging stacks were applied as plain manifests (Section 5.3 and Appendix C). Integration between components uses Kubernetes APIs (Services for networking, NetworkPolicy for isolation, pod operations for response) rather than custom sidecar agents, iptables rules, or external orchestration systems. A security engineer already familiar with kubectl and Helm should be able to deploy, upgrade, and debug the entire system without learning new tools.

**2. Defence in depth**: No single detection mechanism is relied upon. Falco's rule-based detection fires within milliseconds of a matching syscall, but only on threats for which rules have been written. The ML classifier can catch novel network-level anomalies that have no matching Falco rule. Either pipeline can independently trigger a response. If one component fails, the other continues to provide coverage.

**3. Observability by design**: Metrics, logs, and dashboards are first-class system outputs, not afterthoughts. The ML service, the response engine, Falcosidekick and, with its metrics enabled, Falco expose Prometheus metrics on a `/metrics` endpoint, and Fluent Bit collects the logs of all IDS pods for the ELK stack. The logging components themselves are not monitored for availability (Section 8.3). Grafana dashboards and alert rules are version-controlled and provisioned declaratively. Declarative provisioning alone did not make the alerts work, however: every alert rule of the demonstration was broken, and this went unnoticed at the time (Section 8.3). Alert rules therefore have to be tested by causing failures on purpose. The logging pipeline preserves per-stage granularity: each alert produces one Elasticsearch document per processing step, providing a built-in audit trail that enables precise fault diagnosis without any additional instrumentation.

**4. Graduated response**: Automated responses are proportional to threat severity and detection confidence. Low-confidence or low-priority detections are logged for human review. Medium-severity threats trigger network isolation (preserving the pod for forensic analysis). High-severity threats trigger pod deletion. Node cordoning is reserved for cases where the threat may have compromised the node kernel itself. This proportionality is critical for production use: a system that kills pods on every low-confidence anomaly will quickly erode operator trust.

### 3.2 Five-Layer Architecture

```
┌─────────────────────────────────────────────────────────────────┐
│  Layer 5: Observability                                          │
│  ┌─────────────────┐ ┌──────────────────────────────────────┐  │
│  │ Prometheus      │ │ Grafana (10 panels, 8 alert rules)   │  │
│  │ (metric store)  │ │ IDS Overview dashboard               │  │
│  └─────────────────┘ └──────────────────────────────────────┘  │
│  ┌─────────────────┐ ┌──────────────────────────────────────┐  │
│  │ Fluent Bit      │ │ Logstash → Elasticsearch → Kibana    │  │
│  │ (DaemonSet log  │ │ 4 indices: falco/ml/ebpf/ids-logs    │  │
│  │  collector)     │ │ 3 Kibana data views                  │  │
│  └─────────────────┘ └──────────────────────────────────────┘  │
├─────────────────────────────────────────────────────────────────┤
│  Layer 4: Automated Response Engine (Go, client-go v0.30.0)     │
│  POST /webhook/falco   POST /webhook/ml   GET /metrics          │
│  PolicyEvaluator: ISOLATE / KILL / CORDON / LOG                 │
│  Kubernetes API: NetworkPolicy create, Pod delete, Node update  │
├─────────────────────────────────────────────────────────────────┤
│  Layer 3: ML Inference Service (Python, FastAPI)                │
│  FT-Transformer (775k params, 3 blocks, d_token=192)            │
│  Trained: NSL-KDD 125k samples, 5 classes, 41 features          │
│  API: /health  /classify  /classify/batch  /metrics             │
│  EbpfToNslKddMapper: events → 41 features (not wired in)        │
├─────────────────────────────────────────────────────────────────┤
│  Layer 2: Behavioral Detection (Falco + Falcosidekick)          │
│  modern_ebpf driver — default rules; 8 custom ATT&CK rules      │
│  Rule priorities: WARNING / ERROR / CRITICAL / ALERT /          │
│  EMERGENCY → Falcosidekick → HTTP webhook → Response Engine     │
├─────────────────────────────────────────────────────────────────┤
│  Layer 1: eBPF Monitoring (prototype; not deployed in the demo) │
│  syscall_monitor.bpf.c — raw_syscalls tracepoints               │
│  network_monitor.bpf.c — tcp_v4_connect / inet_csk_accept       │
│  loader.py (BCC) — ring buffer poll → JSON → stdout / Kafka     │
└─────────────────────────────────────────────────────────────────┘
                           │ kernel events
                    ┌──────┴──────┐
                    │  Linux 6.x  │
                    │  (WSL2/K8s) │
                    └─────────────┘
```

### 3.3 Component Deployment Map

All components run in the `ids-system` Kubernetes namespace. The following table summarises the workloads:

| Component | Kind | Image | Port | Notes |
|---|---|---|---|---|
| ids-ml-service | Deployment (1 replica) | ids-ml:latest | 8000 | CPU-only PyTorch |
| ids-response-engine | Deployment (1 replica) | ids-response-engine:latest | 9000 | Go static binary |
| falco | DaemonSet | falcosecurity/falco | — | modern_ebpf driver |
| falco-falcosidekick | Deployment (2 replicas) | falcosecurity/falcosidekick | 2801 | webhook forwarder |
| prometheus | Deployment (1 replica) | prom/prometheus | 9090 | RBAC scraping |
| grafana | Deployment (1 replica) | grafana/grafana | 3000 | provisioned dashboards |
| elasticsearch | StatefulSet (1 replica) | elasticsearch:8.13.0 | 9200 | single-node, no TLS |
| logstash | Deployment (1 replica) | logstash:8.13.0 | 5044/5001/5045/5046 | 4-input pipeline |
| kibana | Deployment (1 replica) | kibana:8.13.0 | 5601 | 3 data views |
| fluent-bit | DaemonSet | fluent/fluent-bit:3.2 | — | pod log collector |

### 3.4 Data Flow

Two parallel detection pipelines converge at the response engine:

**Falco pipeline**:
```
Container syscall → Linux kernel → Falco (modern_ebpf driver)
  → rule evaluation → JSON alert (if match)
  → Falcosidekick HTTP POST /webhook/falco → Response Engine
  → PolicyEvaluator → K8s API action
  → Prometheus counter increment
  → Structured log → Fluent Bit → Logstash → Elasticsearch
```

**ML pipeline** (target design). The first two stages are not implemented: Layer 1 does not run (Section 4) and the feature mapper is not connected to it (Section 6.9). The step from the classification result to `/webhook/ml` is not implemented as a component either. In the demonstration, scripts post feature vectors to `/classify` and forward the result to the response engine.
```
Network flow → [eBPF probes → EbpfToNslKddMapper] → 41-feature NSL-KDD vector
  → POST /classify → FT-Transformer inference
  → classification result (label + confidence)
  → if anomaly: POST /webhook/ml → Response Engine
  → PolicyEvaluator → K8s API action
  → Prometheus counter increment
  → Structured log → Fluent Bit → Logstash → Elasticsearch
```

**Observability pipeline** (continuous, independent):
```
All IDS components → /metrics endpoint
  → Prometheus scrape (every 15s)
  → Grafana dashboards + alert evaluation

All IDS pod stdout/stderr
  → Fluent Bit tail → JSON enrichment (pod name, namespace)
  → Logstash TCP → field normalisation → index routing
  → Elasticsearch → Kibana data views
```

### 3.5 Threat Model

The ML layer targets the four attack categories of the NSL-KDD taxonomy. The table below maps each category to the closest MITRE ATT&CK technique. The NSL-KDD categories are much coarser than ATT&CK techniques, so each mapping is approximate and is anchored on the dominant attack sub-type in the category. The response column is the action that the response engine's default policy assigns to the category (Section 7.4).

| Attack Class | NSL-KDD Label | Dominant sub-types | MITRE Tactic | Closest MITRE Technique | Response |
|---|---|---|---|---|---|
| Denial of Service | `dos` | neptune (SYN flood), smurf | Impact (TA0040) | T1499.001 — Endpoint DoS: OS Exhaustion Flood; T1498 — Network DoS | ISOLATE |
| Network Scanning | `probe` | satan, ipsweep, portsweep, nmap | Discovery (TA0007) | T1046 — Network Service Discovery | LOG |
| Remote-to-Local | `r2l` | guess_passwd, warezmaster, warezclient | Credential Access (TA0006) | T1110 — Brute Force (guess_passwd); other sub-types exploit network services and have no single equivalent technique | KILL |
| User-to-Root | `u2r` | buffer_overflow, rootkit | Privilege Escalation (TA0004) | T1068 — Exploitation for Privilege Escalation | KILL |

Falco (Layer 2) adds host-level behavioural detection for threats that lie outside NSL-KDD's connection-level feature space. The eight custom rules (Section 5.2) cover the following behaviours:
- **Interactive shells in containers**: a shell binary spawned inside a container (T1059.004 — Unix Shell)
- **Credential and host-file access**: reads of `/etc/shadow` and `/etc/passwd` (T1003.008 — OS Credential Dumping: /etc/passwd and /etc/shadow), `/root/.ssh` (T1552.004 — Private Keys), and the container runtime sockets
- **Container escape**: writes to `/proc/1/mem` (T1611 — Escape to Host)
- **Process injection**: use of `ptrace` inside a container (T1055.008 — Ptrace System Calls)
- **Tool installation**: a package manager executed in a running container (closest technique: T1105 — Ingress Tool Transfer)
- **Reconnaissance from privileged containers**: network tools run in a privileged container (T1046)
- **Command-and-control indicators**: unexpected outbound connections (T1071 — Application Layer Protocol)
- **Cryptojacking**: known mining binaries or pool URLs on a command line (T1496 — Resource Hijacking)

**Out of scope**: The system does not detect attacks at the Kubernetes API server level (compromised service accounts, API abuse), image-level supply-chain attacks (malicious base images), or encrypted C2 traffic that produces normal-looking network statistics. These are identified as future work.

---

## 4. Layer 1: eBPF Runtime Monitoring

### 4.1 Status and Design Rationale

**Layer 1 is a design prototype. It was not compiled, loaded or run in this work.** In the demonstration, kernel-level telemetry comes from Falco's `modern_ebpf` driver (Layer 2). Falco ships its own pre-built eBPF programs. This chapter describes the custom probes as they are written in the repository. It records what they would capture, where the implementation falls short of the design, and what would be needed to make the layer operational. Section 4.6 summarises the gaps.

The custom layer was motivated by a requirement that Falco does not meet directly: an **independent, unfiltered telemetry stream** for the ML layer. Falco emits an event only when a rule matches. The ML classifier (Layer 3), by contrast, needs a record of *every* connection, together with its duration, byte counts and termination state, in order to compute NSL-KDD-style features. The design therefore calls for two kinds of probe, one for system calls and one for TCP connections. Both write into BPF ring buffers that a userspace loader reads.

The design aims for three properties: **completeness** (all relevant system calls and connections are observed), **low overhead** (in-kernel filtering and a ring buffer as the transport), and **portability** (CO-RE, so that one compiled object runs on different kernel versions). Sections 4.2–4.4 assess the code against each of them.

### 4.2 Syscall Monitor

`ebpf/probes/syscall_monitor.bpf.c` attaches two programs to the `raw_syscalls` tracepoints, which fire for every system call on the host:

```c
SEC("tracepoint/raw_syscalls/sys_enter")
int trace_sys_enter(struct trace_event_raw_sys_enter *ctx)

SEC("tracepoint/raw_syscalls/sys_exit")
int trace_sys_exit(struct trace_event_raw_sys_exit *ctx)
```

On every system-call entry, `trace_sys_enter` fills a `struct syscall_event` with the following fields:
- a timestamp (`bpf_ktime_get_ns`), PID and thread-group ID, UID and GID;
- the system-call number (`ctx->id`) and its six raw arguments;
- the process name (`bpf_get_current_comm`);
- for `execve` (syscall 59 on x86-64), the first 64 bytes of the executed file name, read with `bpf_probe_read_user_str`;
- a 32-bit container identifier, obtained by XOR-folding the 64-bit cgroup ID returned by `bpf_get_current_cgroup_id()`.

The event is first assembled in a per-CPU array (`BPF_MAP_TYPE_PERCPU_ARRAY`), then copied into a 16 MB ring buffer (`BPF_MAP_TYPE_RINGBUF`) using the reserve/submit pattern. When the buffer is full, `bpf_ringbuf_reserve` returns `NULL` and the probe returns without emitting anything. `bpf_ringbuf_submit` itself returns no status. Dropped events are therefore silent: the code keeps no drop counter, so userspace cannot detect data loss.

Reading the code against the design reveals five gaps.

- **The syscall filter is not applied.** A hash map `syscall_filter` is meant to restrict capture to selected system calls. The probe looks up the current syscall number in it but ignores the result, so *every* system call of *every* process on the host is captured, including processes outside containers. Together with a Python consumer (Section 4.4), this design is likely to cost a lot of CPU and to drop events under load. No measurement was made.
- **There is no exit handling.** `trace_sys_exit` is a stub that returns immediately. The `ret` field of every event is therefore always 0, and no map correlates entry and exit events.
- **The `execveat` path is wrong.** For `execveat` (syscall 322) the probe reads the file name from `args[0]`, which for this call is a directory file descriptor; the path is in `args[1]`.
- **Portability is limited.** CO-RE makes the probes independent of kernel *structure layouts*, but the hard-coded syscall numbers (59, 322) and the loader's name table are specific to x86-64.
- **The container identifier is coarse.** XOR-folding a cgroup ID into 32 bits can produce collisions. The network probe (Section 4.3) also truncates the same ID differently, so the two probes do not produce matching identifiers for the same container. No mapping from cgroup ID to Kubernetes pod is implemented.

### 4.3 Network Monitor

`ebpf/probes/network_monitor.bpf.c` defines two programs. A kprobe on the entry of `tcp_v4_connect` records outbound IPv4 TCP connection attempts. A kretprobe on `inet_csk_accept` records inbound connections, using the socket that `accept` returns:

```c
SEC("kprobe/tcp_v4_connect")
int BPF_KPROBE(kprobe_tcp_v4_connect, struct sock *sk)

SEC("kretprobe/inet_csk_accept")
int BPF_KRETPROBE(kretprobe_inet_csk_accept, struct sock *sk)
```

Both programs read the IPv4 addresses and ports from the socket with CO-RE relocations, which the loader resolves against the running kernel's BTF:

```c
BPF_CORE_READ_INTO(&e->saddr_v4, sk, __sk_common.skc_rcv_saddr);
BPF_CORE_READ_INTO(&e->daddr_v4, sk, __sk_common.skc_daddr);
BPF_CORE_READ_INTO(&e->sport,    sk, __sk_common.skc_num);
BPF_CORE_READ_INTO(&e->dport,    sk, __sk_common.skc_dport);
```

Each event carries a timestamp, PID/TGID, process name, event type (connect or accept) and the truncated cgroup ID. Events go to a separate 16 MB ring buffer, `net_events`. A comment in the source says the two probes share one buffer, but they do not.

The network probe has four limitations, and the first is a correctness problem.

- **The connect probe reads the socket too early.** At the *entry* of `tcp_v4_connect`, the kernel has not yet copied the destination address into the socket or assigned a local port. Those fields are filled in during the call. For an unbound socket, the destination address and both ports read by the kprobe are therefore zero. Tools such as BCC's `tcpconnect` avoid this by saving the socket pointer at entry and reading its fields in a kretprobe.
- **There is no per-connection state.** The probe records only connection establishment. It keeps no per-connection map, counts no bytes or packets, and observes neither connection termination nor TCP state transitions. It therefore cannot provide `duration`, `src_bytes`, `dst_bytes` or `flag`.
- **Only IPv4 TCP is covered.** IPv6 (`tcp_v6_connect`), UDP and ICMP are not observed. The `ip_version` and `protocol` fields are constants.
- **The probe is never loaded.** The loader (Section 4.4) never loads `network_monitor.bpf.c` and never reads `net_events`.

### 4.4 Userspace Loader

`ebpf/loader/loader.py` offers two back-ends through a `--backend` flag. Only the BCC back-end is implemented; selecting `libbpf` raises `NotImplementedError`. The BCC back-end does the following:
1. It reads `syscall_monitor.bpf.c` and passes the source text to `bcc.BPF(text=…)`, which compiles it at load time. It does not load `network_monitor.bpf.c`.
2. It opens the `events` ring buffer with a Python callback, which unpacks each record with `struct.unpack` into a `SyscallEvent` dataclass and adds a syscall name from a small x86-64 lookup table.
3. It polls the ring buffer every 100 ms and writes the batch of events to one of two sinks: JSON lines on stdout (the default) or a Kafka topic (`ids.ebpf.events`).

Several functions that the architecture assigns to the loader are not implemented. It does not resolve container identifiers to pod names through the CRI socket. It does not aggregate events into NSL-KDD time windows. It has no Logstash output and does not call the ML service. Its docstring mentions an HTTP path to the ML service, but none is implemented.

There is also a mismatch between the probes and the loader. The probe sources follow **libbpf conventions**: they include a generated `vmlinux.h`, declare maps in the BTF-defined `.maps` section, and name their attach points in `SEC()` annotations. Such sources are meant to be compiled ahead of time with Clang and loaded by libbpf, which attaches programs according to their section names. BCC instead compiles source at run time and attaches automatically only functions that follow its own naming conventions (for example `kprobe__…` or `TRACEPOINT_PROBE`); the loader makes no explicit `attach_*` calls. As committed, the BCC path is therefore unlikely to attach anything, even on a suitable Linux host, and the libbpf path does not exist. Neither path was tested.

### 4.5 Deployment Status

The IDS Helm chart contains a DaemonSet for the loader (`templates/ebpf-loader.yaml`). It runs privileged, with `CAP_BPF`, `CAP_SYS_ADMIN` and `CAP_SYS_RESOURCE`, shares the host PID namespace, and sends its output to Kafka. The image (`ebpf/Dockerfile`) installs BCC and kernel headers. The minikube values file disables the DaemonSet (`ebpfLoader.enabled: false`), and the demonstration cluster runs no Kafka broker.

An attempt was made to build the CO-RE objects in the demonstration environment (Windows 11, Docker Desktop, WSL2 kernel 6.6). It failed at the first step: the `bpftool` shipped with the Ubuntu 22.04 build image could not parse the kernel's BTF, so no `vmlinux.h` could be generated. This is a version mismatch between the user-space tool and the kernel, not a fundamental restriction of WSL2. A `bpftool` built from a current libbpf release, or a native Linux host, would probably remove it; neither was tried. On a suitable Linux host, the intended build is:

```bash
bpftool btf dump file /sys/kernel/btf/vmlinux format c > ebpf/probes/vmlinux.h
clang -O2 -g -target bpf -D__TARGET_ARCH_x86 \
      -I./ebpf/probes -I/usr/include/x86_64-linux-gnu \
      -c ebpf/probes/syscall_monitor.bpf.c \
      -o ebpf/probes/syscall_monitor.bpf.o
```

Even with compiled objects, the layer would not run without the libbpf loader described in Section 4.4.

### 4.6 Summary: from Prototype to Working Layer

The table compares the role that Layer 1 plays in the architecture (Sections 3.2 and 3.4) with what the code provides.

| Required for the architecture | Provided by the current code |
|---|---|
| Probes compiled and loaded on a cluster node | Not achieved: no compiled objects, BCC path unlikely to attach, libbpf back-end not implemented |
| All system calls of container processes, filterable in the kernel | All system calls of all processes; the filter map is ignored |
| System-call return values | Not captured (exit handler is a stub) |
| Connection 4-tuple for outbound connections | Read at kprobe entry, before the kernel fills it in |
| Connection duration, byte counts, termination state (for `duration`, `src_bytes`, `dst_bytes`, `flag`) | Not captured |
| Container → pod attribution | 32-bit truncated cgroup ID, inconsistent between probes, no pod lookup |
| Delivery of connection records to the feature mapper (Section 6.9) | Not implemented; output is stdout or Kafka only |
| Drop accounting | None; dropped events are silent |

Most of these gaps can be closed with well-documented techniques. One option follows BCC's `tcplife` tool: the `sock:inet_sock_set_state` tracepoint reports every TCP state transition with the connection 4-tuple. On the transition to `TCP_CLOSE`, it also allows reading the byte counters kept in the kernel's TCP socket. Together this yields duration, bytes and termination state from a single hook. Combined with a libbpf loader, a cgroup-to-pod lookup and in-kernel filtering, this would provide the input the feature mapper expects. This plan is item 1 of the future work (Section 11.2).

---

## 5. Layer 2: Behavioral Detection with Falco

### 5.1 Rule Design

The custom rule set is defined in `falco/rules/custom_rules.yaml`. It contains eight rules, seven macros and two lists. The rules follow four conventions:

1. **ATT&CK tagging**: every rule carries an ATT&CK technique identifier in its `tags` field, so that alerts can be grouped by technique in Elasticsearch and Grafana.
2. **Reuse of upstream macros**: the conditions build on macros from Falco's default rule file (`spawned_process`, `open_read`, `open_write`, `outbound`). For this reason `falco/config/falco.yaml` loads the upstream `falco_rules.yaml` before `custom_rules.yaml`.
3. **Local macros and lists**: project-specific predicates are factored into macros (`container`, `sensitive_files`, `privileged_container`, `shell_binaries`, `package_managers`, `network_tool`) and a list (`mining_keywords`), so that the sets of binaries and paths can be changed without touching rule logic. Two further definitions, the `known_safe_containers` macro and the `high_risk_syscalls` list, are declared but not referenced by any rule.
4. **Kubernetes context in every output**: each rule's output string includes the pod name and namespace (`%k8s.pod.name`, `%k8s.ns.name`). The response engine needs these fields to identify the target of a response action (Section 7.3).

### 5.2 Rule Set

The table below lists the eight rules as defined in `custom_rules.yaml`. The "ATT&CK tag" column reproduces the tag in the YAML file. Where the tag is not the most precise technique, the closest technique is given in brackets. The last column gives the action that the response engine's built-in default policy (Section 7.4) assigns to the rule's priority. This is the policy that the Helm deployment uses.

| # | Rule | ATT&CK tag | Priority | Condition (summary) | Default response |
|---|---|---|---|---|---|
| 1 | Shell Spawned in Container | T1059.004 | WARNING | `spawned_process` in a container, process is a shell (`bash`, `sh`, `ash`, `busybox`, …), parent is not `entrypoint`, `init`, `tini` or `s6-svscan` | LOG |
| 2 | Privileged Container Running Network Scanner | T1046 | CRITICAL | `spawned_process` in a privileged container, process is a network tool (`nmap`, `nc`, `curl`, `wget`, `ssh`, `socat`, …) | ISOLATE |
| 3 | Read Sensitive File Untrusted | T1552.004 (T1003.008 for `/etc/shadow`) | CRITICAL | `open_read` in a container of a path starting with `/etc/shadow`, `/etc/passwd`, `/root/.ssh`, `/proc/1/mem`, `/var/run/docker.sock` or `/run/containerd/containerd.sock` | ISOLATE |
| 4 | Write to /proc/1/mem | T1611 | EMERGENCY | `open_write` of `/proc/1/mem` (no container filter) | KILL |
| 5 | Unexpected Outbound Connection (Reverse Shell Indicator) | T1071 | WARNING | `outbound` connection from a container with `fd.sport > 1024`, excluding `curl`/`wget` to ports 80/443 and `prometheus`, `node_exporter`, `falco` | LOG |
| 6 | Crypto Mining Activity Detected | T1496 | ALERT | `spawned_process` whose name is in `mining_keywords` or whose command line contains `stratum+` or `--donate-level` | LOG |
| 7 | Package Manager Executed in Running Container | T1072 (T1105) | ERROR | `spawned_process` in a container, process is a package manager (`apt`, `apk`, `yum`, `pip`, `npm`, …) | LOG |
| 8 | Ptrace Used in Container | T1055 (T1055.008) | CRITICAL | `ptrace` system call in a container, process is not `strace`, `gdb` or `lldb` | ISOLATE |

A critical reading of the rule set shows several weaknesses. None of them was found by testing, because the rules were not evaluated against benign workloads (Section 5.4).

- **Priority and response are inconsistent.** Falco ranks ALERT above CRITICAL and ERROR above WARNING. The default policy, however, matches only EMERGENCY and CRITICAL, so the cryptomining rule (ALERT) and the package-manager rule (ERROR) fall through to LOG, while the lower-ranked ptrace rule (CRITICAL) leads to isolation.
- **Rule 5 tests the wrong port.** Its description refers to an unusual *destination* port, but the condition tests the *source* port `fd.sport`. For an outbound connection the source port is an ephemeral client port, which on Linux is almost always above 1024. As written, the rule therefore matches nearly every outbound connection that the upstream `outbound` macro accepts, apart from the listed exclusions.
- **Rule 3 is likely to be noisy.** `/etc/passwd` is world-readable and is read during ordinary user-name lookups (for example by `id`, `whoami` or `ls -l`), so a CRITICAL rule on it will isolate pods for benign activity. The `startswith` operator also matches the backup files `/etc/passwd-` and `/etc/shadow-`. The rule name differs only in capitalisation from Falco's default rule `Read sensitive file untrusted`, which makes alerts easy to confuse.
- **Rule 4 rests on an assumption about PID namespaces.** In a container with its own PID namespace, `/proc/1` refers to the container's own init process, not to the host's. A write to `/proc/1/mem` reaches the host init process only if the pod shares the host PID namespace (`hostPID: true`) or has the host's `/proc` mounted. Because the rule has no container filter, it also fires for host processes.
- **Rules 2 and 6 are narrow or loosely scoped.** Rule 2 fires only in privileged containers. Rule 6 is not restricted to containers, and its list mixes process names with URL fragments (`stratum+tcp`) that can never match `proc.name`.
- **There are two diverging copies.** A second copy of the rules is embedded in `k8s/manifests/falco/configmap.yaml`. It differs in rule names (for example "Unexpected Outbound Connection on Sensitive Port", "Ptrace Syscall in Container") and in some conditions. The repository should keep a single source of truth.

### 5.3 Falco Deployment on Kubernetes

For the demonstration cluster, Falco was installed from the official `falcosecurity/falco` Helm chart, separately from the IDS chart (whose minikube values disable the Falco sub-chart):

```powershell
helm install falco falcosecurity/falco --namespace ids-system `
  --set driver.kind=modern_ebpf `
  --set falcosidekick.enabled=true `
  --set falcosidekick.config.webhook.address=http://ids-response-engine:9000/webhook/falco `
  --set falcosidekick.config.webhook.minimumpriority=warning
```

With `minimumpriority=warning`, Falcosidekick forwards every alert of priority WARNING or higher to the response engine, which covers all eight custom rules. The `modern_ebpf` driver needs Linux ≥ 5.8 with BTF type information (`/sys/kernel/btf/vmlinux`). The demonstration environment (WSL2 kernel 6.6) meets this requirement, and so does the kernel of the cluster test in Section 9.4 (6.18).

**Other install paths in the repository.** Besides the command above, the repository contains four other ways to configure or install Falco. After the demonstration, all of them were set to the `modern_ebpf` driver used in the demonstration:
- `k8s/helm/falco-values.yaml` holds the values for the upstream chart: the `modern_ebpf` driver, the webhook address, `minimumpriority=warning` and Falco's metrics endpoint (Section 8.1).
- `scripts/setup.sh` and the Makefile target `bootstrap-k8s` install chart version 9.2.2 into `ids-system` with this values file and wait until the Falco pods are ready.
- The IDS chart's own Falco sub-chart (`k8s/helm/ids-system/values.yaml`), which the minikube values disable, also selects `modern_ebpf`.
- `falco/config/falco.yaml` sets `engine.kind: modern_ebpf`, but no chart or manifest loads this file.

Before this change, `scripts/setup.sh`, the IDS chart values and `falco.yaml` selected `ebpf`, Falco's legacy eBPF probe, which Falco 0.44.0 removed [Falco Project, n.d.-d]. The Makefile target passed the IDS chart's values file to the upstream chart, which expects a different structure, and `scripts/setup.sh` and the Makefile installed Falco into a separate `falco` namespace. The current Falco documentation lists only the modern eBPF probe and the kernel module [Falco Project, n.d.-b]. In the cluster test of 26 December 2026 (Section 9.4), the install command that `scripts/setup.sh` and the Makefile share was run in a fresh cluster, Falco 0.45.2 started with the `modern_ebpf` driver, and scenarios 1 and 2 were repeated with the same rules firing as in the demonstration. `scripts/setup.sh` and the Makefile target were not run as a whole, and the IDS chart's sub-chart and `falco.yaml` remain untested. The chart version used in the demonstration was not recorded, so chart 9.2.2 is the version these paths install, not necessarily the one that produced the results in Section 9.4.

**The custom rules were not loaded in the demonstration.** The installation command above sets no `customRules` value and mounts no rules ConfigMap. The IDS chart's own Falco values (`k8s/helm/ids-system/values.yaml`) contain only a placeholder comment under `customRules`, and `scripts/setup.sh` and the Makefile install Falco without custom rules too, because `k8s/helm/falco-values.yaml` sets none. The custom rules were not loaded by any other route either, so Falco in the demonstration cluster ran only its default rule set. The rule names in the recorded live alerts agree with this (Section 5.4). Loading the custom rules (through the chart's `customRules` value or a mounted ConfigMap) and evaluating them is listed as future work (Section 11.2).

**Falcosidekick configuration note.** Kubernetes injects environment variables of the form `<SERVICE>_PORT=tcp://<cluster-ip>:<port>` for every Service in the namespace when a pod starts. This is Kubernetes' environment-variable form of service discovery, which exists alongside DNS. Because the namespace contains a Service named `logstash`, Falcosidekick pods receive a `LOGSTASH_PORT` variable. Falcosidekick also uses this variable name for its own Logstash output setting, so it fails to parse the value as a port number and logs a non-fatal error. The webhook output is not affected.

### 5.4 Falco Testing and Rule Coverage

Falco was exercised by the four Falco scenarios of the demonstration (`demo/01`–`04`). In each one the attacker pod is recreated first, so that Falco sees a fresh container. The table records what each scenario does and which rule produced the alert.

| Scenario | Action | Path to response engine | Rule that fired | Rule set | Priority | Response (dry-run) |
|---|---|---|---|---|---|---|
| 1 — Sensitive file read | `cat /etc/shadow` in the attacker pod | Falco → Falcosidekick → webhook | Read sensitive file untrusted | Falco default | WARNING | LOG (default action: no policy rule matches) |
| 2 — New binary | `apk add --no-cache curl` in the attacker pod | Falco → Falcosidekick → webhook | Drop and execute new binary in container | Falco default | CRITICAL | ISOLATE |
| 3 — Shell spawn | `kubectl exec … -- sh -c "whoami && hostname"` | Falco → Falcosidekick → webhook | None (not detected) | — | — | — |
| 4 — Container escape | None. A hand-written Falcosidekick-format JSON payload is POSTed to `/webhook/falco` | Direct injection | "Write to /proc/1/mem" (name only) | — | EMERGENCY | KILL |

Three observations follow from this table.

First, **no custom rule was shown to fire on a real kernel event.** Scenarios 1 and 2 were detected by rules from Falco's default rule set, which is consistent with Section 5.3. Scenario 4 uses the name of custom rule 4, but no write to `/proc/1/mem` takes place: the payload is constructed by the demo script. This scenario therefore tests the response engine's handling of an EMERGENCY alert (policy match → KILL → metrics), not Falco's detection.

Second, **scenario 3 is not detected.** The demo script expects a rule called "Container Shell Spawn", which exists in neither rule set. Falco's default shell rule ("Terminal shell in container") matches only processes attached to a terminal, and the script runs `kubectl exec` without `-t`. Custom rule 1 would match, but it was not loaded. The records of the demonstration show no alert for this scenario, and in both runs of the cluster test (Section 9.4) it raised none either. With Falco 0.45.2's default rules, scenario 3 is therefore an undetected case, not a detection whose rule name was not recorded.

Third, **coverage of the custom rule set is zero out of eight**, and no false-positive evaluation was carried out. The cluster test gave one incidental example of false alarms: while containerd unpacked the container images of the logging stack, the default rule "Clear Log Activities" raised three WARNING alerts, which the response engine counted and handled like any other alert. A proper evaluation would (i) load the custom rules, (ii) trigger each rule with a minimal reproducing action, (iii) run a representative benign workload for a fixed period and count the alerts per rule, and (iv) measure the time from system call to webhook delivery. These steps are listed as future work in Section 11.2. Falco's detection latency was not benchmarked; Section 9.5 reports eight delays observed in the cluster test.

---

## 6. Layer 3: Machine Learning Inference Service

### 6.1 Dataset Preparation

**Loading**: The training set (`KDDTrain+.txt`, 125,973 records) and the test set (`KDDTest+.txt`, 22,544 records) are read without a header, and the 41 feature names are assigned in code. The difficulty score in the last column is not used as a feature. It is kept only to select the harder subset KDDTest-21, which leaves out the records that all 21 reference classifiers of Tavallaee et al. [2009] classified correctly.

**Label encoding**: Each attack sub-type (e.g., `neptune`, `smurf`, `guess_passwd`) is mapped to one of the five classes `normal`, `dos`, `probe`, `r2l` and `u2r`.

**Categorical encoding**: `protocol_type`, `service` and `flag` are converted to integer codes with an `OrdinalEncoder`. They have 3, 70 and 11 distinct values in the training set. A value that was not seen in training receives the code −1, which the model clamps to 0, so it shares the embedding of the first category. This does not affect the results reported here, because `KDDTest+` contains no unseen value in these three features. It would matter for live traffic.

**Feature scaling**: The 38 numerical features are scaled to [0, 1] with a `MinMaxScaler`. This scaler is sensitive to outliers. In the training set `src_bytes` has a maximum of 1,379,963,888 and a median of 44, so after scaling almost all of its values lie very close to zero. A logarithmic or quantile transformation would preserve more of the information in such heavy-tailed features and is a possible improvement. The tree-based baselines are not affected, because they depend only on the order of the values.

**Data splits**: `KDDTrain+` is split into 85% training data (107,077 records) and 15% validation data (18,896 records), stratified by class. `KDDTest+` is never used for training, early stopping or threshold tuning. The encoder and the scaler are fitted on the whole of `KDDTrain+` before this split, so the validation records influence the category list and the feature ranges. No information from the test set is involved.

The stratified split leaves very few rare-class records for validation:

| Class | Training split | Validation split |
|---|---|---|
| normal | 57,241 | 10,102 |
| dos | 39,038 | 6,889 |
| probe | 9,908 | 1,748 |
| r2l | 846 | 149 |
| u2r | 44 | 8 |

With only eight U2R records, a single changed prediction moves the validation recall of U2R by 12.5 percentage points. This makes the validation macro-F1, which drives early stopping, a noisy signal (Section 6.5).

The fitted encoder, the scaler and the category counts are saved together with the model (`cat_encoder.pkl`, `num_scaler.pkl`, `cardinalities.json`), so the inference service applies the same transformation as training.

### 6.2 SMOTE with Per-Class Cap

SMOTE [Chawla et al., 2002] is applied after the split and only to the training portion. The validation and test sets contain only real records. Every class with fewer than `smote_max_per_class = 10,000` records is raised to 10,000, and larger classes are left unchanged:

| Class | Before SMOTE | After SMOTE | Synthetic records |
|---|---|---|---|
| normal | 57,241 | 57,241 | 0 |
| dos | 39,038 | 39,038 | 0 |
| probe | 9,908 | 10,000 | 92 |
| r2l | 846 | 10,000 | 9,154 |
| u2r | 44 | 10,000 | 9,956 |
| **Total** | **107,077** | **126,279** | **19,202** |

Without the cap, all five classes would be raised to the size of the largest, giving 286,205 training records and a correspondingly longer training time.

Two limitations apply. First, all synthetic U2R records are interpolated between only 44 real ones with five nearest neighbours. They fill in the region around known examples but add no new attack behaviour. Second, SMOTE interpolates the integer codes of the categorical features, which have no meaningful order, and the result is rounded to the nearest code. A synthetic record can therefore carry a `service` value that neither of its parents has. SMOTE-NC, a variant for mixed data that is also described by Chawla et al. [2002], avoids this problem and would be the better choice.

### 6.3 Model Architecture: FT-Transformer

The model is a PyTorch implementation of the FT-Transformer of Gorishniy et al. [2021].

**Feature tokenizer**: Each of the 41 features becomes a token of dimension `d_token = 192`. A numerical feature is multiplied by a learned weight vector and shifted by a learned bias vector:

```
x_i ∈ ℝ  →  e_i = x_i · W_i + b_i,   W_i, b_i ∈ ℝ^192
```

Each categorical feature has its own embedding table (`nn.Embedding`), so the arbitrary order of the integer codes plays no role in the transformer. A learned [CLS] token is prepended, giving a sequence of 42 tokens.

**Transformer blocks**: The model has three blocks in the pre-norm arrangement, with layer normalisation before each sub-layer:

```
x = x + MultiHeadAttention(LayerNorm(x))        # 8 heads, 24 dimensions per head
x = x + FFN(LayerNorm(x))                       # Linear(192, 255) → GELU → Dropout(0.1)
                                                #   → Linear(255, 192) → Dropout(0.1)
```

The hidden size of the feed-forward network is `int(192 × 1.333) = 255`. Dropout is applied only in the feed-forward network, not to the attention weights.

**Classification head**: The final [CLS] representation passes through layer normalisation and one linear layer, `Linear(192, 5)`, which produces the five class logits.

**Total parameters**: 774,914.

### 6.4 Training Procedure

**Optimiser**: AdamW [Loshchilov & Hutter, 2019] with weight decay 1e-5. The gradient norm is clipped at 1.0.

**Learning rate schedule**: One-cycle schedule [Smith & Topin, 2019] with a maximum learning rate of 1e-3. The rate rises during the first 10% of the planned steps and is then annealed. The schedule is laid out for 30 epochs, so a run that stops early never reaches the low learning rates at the end.

**Loss function**: Cross-entropy with class weights `w_k = N / (K · n_k)`, computed from the training data that the model actually sees. After SMOTE the weights are moderate:

| Class | Weight with SMOTE | Weight without SMOTE |
|---|---|---|
| normal | 0.441 | 0.374 |
| dos | 0.647 | 0.549 |
| probe | 2.526 | 2.161 |
| r2l | 2.526 | 25.3 |
| u2r | 2.526 | 486.7 |

The right-hand column applies to the ablation variant that uses class weights without SMOTE (Section 6.7). The two techniques are therefore coupled by construction: when SMOTE is removed, the class weights take over most of the correction. Section 9.3 examines whether this coupling is visible in the results.

**Batch size and stopping**: Batches of 512 records, reshuffled each epoch, for at most 30 epochs. Training stops when the validation macro-F1 has not improved for five epochs, and the weights of the best epoch are restored.

**Hyperparameters**: The architecture and training hyperparameters were fixed in advance (Appendix B). No systematic hyperparameter search was carried out for any model, and no cross-validation was used.

**Seeds**: Every configuration is trained several times with different random seeds. The seed controls the train/validation split, the SMOTE sampling and the model initialisation, so the spread over seeds covers all three sources of variation.

### 6.5 Training Behaviour

The table summarises the five training runs of the full configuration. Test macro-F1 is included for comparison; it played no part in training.

| Seed | Epochs run | Best epoch | Best validation macro-F1 | Test macro-F1 | Training time (min) |
|---|---|---|---|---|---|
| 42 | 12 | 7 | 0.814 | 0.613 | 60 |
| 43 | 12 | 7 | 0.784 | 0.617 | 63 |
| 44 | 30 | 28 | 0.935 | 0.628 | 155 |
| 45 | 30 | 27 | 0.875 | 0.613 | 148 |
| 46 | 26 | 21 | 0.854 | 0.595 | 128 |

Two observations matter for interpreting the results. First, early stopping is sensitive to noise. The training loss falls almost steadily in every run, but the validation macro-F1 fluctuates by several points between epochs, partly because it includes a class with eight records. Seeds 42 and 43 stopped at epoch 12. Seed 44 went four epochs without improvement after epoch 11, one short of being stopped, and then continued to improve until epoch 28. A longer patience, or a larger share of rare-class records for validation, would make the stopping point more stable.

Second, a higher validation score did not reliably bring a higher test score. Validation macro-F1 ranges from 0.784 to 0.935, whereas test macro-F1 stays between 0.595 and 0.628, and seed 43, with the lowest validation score, has the second-highest test score. Validation data drawn from `KDDTrain+` is therefore a poor guide to performance on `KDDTest+`.

### 6.6 Validation-Based Threshold Tuning

After training, a decision threshold is chosen for R2L and then for U2R. The other three classes keep a threshold of 0.50. A record is assigned to the class whose probability exceeds its threshold. If several classes qualify, the most probable of them is chosen, and if none does, the rule falls back to the most probable class overall.

For each of the two classes, ten thresholds from 0.05 to 0.50 are tried, and the one with the highest F2 score on the validation set is kept. The F2 score weights recall more heavily than precision, reflecting the assumption that a missed attack costs more than a false alarm. Ties are resolved in favour of the higher threshold. Values above 0.50 are not tried, because the fallback rule would make them almost without effect. Tuning can therefore only lower a threshold. The chosen values are frozen before the test set is evaluated.

For the full FT-Transformer and for XGBoost, the procedure selected 0.50 for both classes in all five seeds, so tuned and untuned predictions are identical. It lowered a threshold only for Random Forest (in three of five seeds) and for the FT-Transformer with class weights but without SMOTE (in one of five). A likely reason is that the validation set gives no cause to lower the thresholds. The full FT-Transformer already detects between 93% and 99% of the R2L records in the validation set, so a lower threshold would mainly add false alarms there. The weak R2L recall appears only on the test set, which the procedure must not see. Threshold tuning on data from the training distribution cannot correct an error that this data does not show.

### 6.7 Baselines and Ablation Design

**Baselines**: XGBoost [Chen and Guestrin, 2016] uses 500 trees of maximum depth 6, a learning rate of 0.05, and row and column subsampling of 0.8. Random Forest [Breiman, 2001] uses 300 trees. Both receive the same treatment as the FT-Transformer: the same splits, the same SMOTE output, balanced weights and validation-tuned thresholds. They take the categorical features as integer codes.

**Ablation**: The ablation has two parts. The first is a 2×2 design that crosses SMOTE (on or off) with class weights (on or off). The four combinations are the full configuration, no SMOTE, no class weights, and neither technique, and each is trained from scratch. This design allows the effect of each technique to be measured both with and without the other. The second part examines threshold tuning on the full configuration only. It uses the same trained models with the most probable class as the prediction, which isolates the effect of the thresholds without adding retraining noise. Thresholds were not crossed with the other two techniques, so the design is not a full three-factor experiment.

**Seeds**: All four FT-Transformer configurations and both baselines were run with the same five seeds (42–46). Within a seed, all runs use the same data split, so differences between configurations are computed as paired differences. One FT-Transformer run takes between about 35 minutes and 2.6 hours on the available hardware.

The results are presented in Sections 9.2 and 9.3.

### 6.8 Inference API

The ML service is a FastAPI application exposing four endpoints:

**`GET /health`** — Kubernetes liveness probe:
```json
{"status": "ok", "model_loaded": true, "model_version": "ft-transformer-v1"}
```

**`GET /metrics`** — Prometheus text format. Exposes:
- `ids_ml_requests_total{endpoint, label}`: classifications per endpoint and predicted label
- `ids_ml_request_latency_seconds{endpoint}`: histogram of model latency, with buckets at 1, 5, 10, 25, 50, 100, 500 and 1,000 ms. The timer covers only the call into the classifier (DataFrame preprocessing and the forward pass), not HTTP handling.
- `ids_ml_anomalies_total{label}`: classifications with a non-normal label

**`POST /classify`** — Single classification:
```json
// Request: 41-feature NSL-KDD dict (all features required)
{"duration": 0, "protocol_type": "tcp", "service": "http", ...}

// Response:
{
  "label": "normal",
  "confidence": 0.9965,
  "probabilities": {"normal": 0.9965, "dos": 0.0012, "probe": 0.0019, "r2l": 0.0002, "u2r": 0.0002},
  "is_anomaly": false,
  "container_id": "test-pod",
  "src_ip": "10.0.0.1",
  "dst_ip": "10.0.0.2",
  "dst_port": 80
}
```

**`POST /classify/batch`**: a batch of up to 64 vectors (configurable through the `MAX_BATCH` environment variable). Returns one classification result per vector. The vectors are preprocessed together, but the model is then run once per vector, so batching saves preprocessing and HTTP overhead only (Section 9.5).

### 6.9 Feature Mapping Design: EbpfToNslKddMapper

`ml/inference/feature_mapper.py` defines `EbpfToNslKddMapper`, a component that turns connection events into NSL-KDD feature dictionaries. **It is not used at run time.** The inference service imports the class but never instantiates it, and no component produces the events it consumes (Section 4.6). The mapper is therefore a specification in code of how live classification would work, not part of the running system.

The mapper exposes three callbacks: `on_connect` (connection opened), `on_data` (bytes in one direction) and `on_close` (connection closed normally, reset or rejected). It keeps active connections in a dictionary keyed by the 4-tuple. When a connection closes, or after a 60-second timeout, the mapper builds a feature vector and appends the connection to a sliding window of recently closed connections. The table shows how each feature group is derived.

| NSL-KDD feature(s) | Derivation in the mapper | Fidelity |
|---|---|---|
| `duration` | Close time − open time, truncated to whole seconds | Observable |
| `protocol_type` | IP protocol number → tcp / udp / icmp | Observable |
| `service` | Destination port → service name from a 28-entry table; all other ports → `other` | Approximate: NSL-KDD has 70 service values |
| `src_bytes`, `dst_bytes` | Sums of `on_data` byte counts per direction | Observable, if byte events are supplied |
| `flag` | From the close callback: SF (normal close), S0 (SYN only), REJ, RSTO, OTH | Approximate: only 5 of NSL-KDD's 11 flag values can be produced |
| `land`, `wrong_fragment`, `urgent` | Constant | Imputed |
| 13 content features (`hot`, `num_failed_logins`, `logged_in`, `root_shell`, …) | Hard-coded constants, described in the code as training-set means | Imputed; several constants differ markedly from the actual `KDDTrain+` means (for example `num_root`: 0.025 in the code vs. 0.302 in the data; `num_compromised`: 0.024 vs. 0.279) |
| `count`, `srv_count`, `serror_rate`, `rerror_rate`, `same_srv_rate`, `diff_srv_rate` | Statistics over connections closed in the last 2 seconds to the same host / service | Approximate: the `srv_*` rates reuse the host-level rates |
| `srv_diff_host_rate`, `dst_host_srv_diff_host_rate` | Constant 0 | Not computed |
| Remaining 8 host-based features (`dst_host_count`, …) | Computed over the same 2-second window | Approximate: NSL-KDD computes them over the last 100 connections to the host |

This makes the main risk of live classification concrete: **training/serving skew**. 18 of the 41 features would be constants at inference time, and the host-based features would follow a different definition from the one in training. The classifier would therefore see inputs from a distribution it was never trained on. Imputing the content features also removes the signals that matter most for the rarest classes. `num_failed_logins` is central to guess_passwd (R2L), and `root_shell`, `num_root` and `num_file_creations` characterise U2R attacks. Live R2L and U2R detection through this mapper should therefore be expected to perform considerably worse than the test-set results in Section 9.2. Quantifying that gap needs labelled live traffic and is left as future work.

---

## 7. Layer 4: Automated Response Engine

### 7.1 Design

The response engine (`response-engine/`, about 780 lines of Go) is an HTTP service. It receives alerts from Falcosidekick and from ML clients, matches each alert against a response policy, and executes the selected action through the Kubernetes API using `client-go` v0.30.0. Go was chosen for three reasons. First, the Kubernetes ecosystem is predominantly written in Go, and `client-go` is the reference API client. Second, Go compiles to a static binary that can ship in a `scratch` image with no operating-system layer, which keeps the attack surface of this privileged component small (Section 7.7). Third, Go's `net/http` server handles each request in its own goroutine, so alerts from Falco and the ML path are processed concurrently without explicit thread management.

The engine is stateless. It keeps no record of earlier alerts or actions apart from in-memory counters, and it does not correlate alerts from different sources (Section 7.4).

### 7.2 Package Structure

```
response-engine/
├── cmd/
│   └── main.go          — flags (--listen, --config, --dry-run, --kubeconfig), wiring, graceful shutdown
├── pkg/
│   ├── server/
│   │   └── server.go    — HTTP endpoints, counters, alert dispatch
│   ├── detector/
│   │   └── detector.go  — Alert type, Falco payload parsing, policy loading and evaluation, defaultPolicy()
│   ├── responder/
│   │   └── responder.go — ISOLATE / KILL / CORDON / LOG execution
│   └── k8sclient/
│       └── client.go    — thin wrapper exposing the CoreV1 and NetworkingV1 clients
└── go.mod
```

The server exposes five endpoints: `POST /webhook/falco`, `POST /webhook/ml`, `GET /health`, `GET /ready` and `GET /metrics`.

### 7.3 Alert Normalisation

Both input paths produce the same internal `Alert` struct:

```go
type Alert struct {
    Source       string            // "falco" | "ml"
    Rule         string            // Falco rule name
    Priority     string            // Falco priority (EMERGENCY, CRITICAL, …)
    Output       string            // human-readable description
    Namespace    string
    PodName      string
    NodeName     string
    ContainerID  string
    Labels       map[string]string
    MLLabel      string            // "normal" | "dos" | "probe" | "r2l" | "u2r"
    MLConfidence float64           // [0, 1]
}
```

**Falco path.** `/webhook/falco` reads the Falcosidekick payload (at most 1 MB) and copies `rule`, `priority` and `output`. It takes the namespace, pod, node and container ID from the `output_fields` entries `k8s.ns.name`, `k8s.pod.name`, `k8s.node.name` and `container.id`. Falcosidekick only includes fields that the rule's output string references. The custom rules reference pod and namespace but not the node (Appendix A), so `NodeName` is normally empty.

**ML path.** `/webhook/ml` unmarshals the request body *directly* into the `Alert` struct and then sets `Source = "ml"`. Every other field, including `Priority`, `Rule`, `PodName` and `Namespace`, is taken from the payload as sent. If the payload has no `pod_name` but has a `container_id`, the engine uses the container ID as the pod name. Real container IDs are not pod names, so a KILL or ISOLATE based on them would target a non-existent pod. In the demonstration this works only because the demo scripts put pod names into the `container_id` field. Alerts with `ml_label = "normal"` are acknowledged and dropped.

The ML service itself never calls the webhook. In the demonstration, the scripts `demo/05`–`08` call `/classify` and then post the result to `/webhook/ml` (Section 9.4). A live deployment would need a component that does this, which is part of the missing live pipeline described in Section 6.9.

### 7.4 Policy Evaluation

The evaluator matches each alert against an ordered list of policy rules. The first rule whose non-empty criteria all match wins. If no rule matches, the decision is LOG.

```go
type PolicyRule struct {
    FalcoRule string  `yaml:"falco_rule"`  // substring of Alert.Rule
    Priority  string  `yaml:"priority"`    // case-insensitive exact match
    MLLabel   string  `yaml:"ml_label"`    // case-insensitive exact match
    MLMinConf float64 `yaml:"ml_min_conf"` // minimum Alert.MLConfidence
    Action    string  `yaml:"action"`      // LOG | ISOLATE | KILL | CORDON
    Reason    string  `yaml:"reason"`
}
```

The policy is read from a YAML file given by `--config`. If the file is missing or invalid, the built-in `defaultPolicy()` is used. The Helm chart passes `--config=/etc/ids/policy.yaml` but mounts no file at that path, so **the demonstration ran with the built-in default policy**:

| # | Match | Action |
|---|---|---|
| 1 | priority = EMERGENCY | KILL |
| 2 | priority = CRITICAL | ISOLATE |
| 3 | ml_label = u2r, confidence ≥ 0.70 | KILL |
| 4 | ml_label = r2l, confidence ≥ 0.70 | KILL |
| 5 | ml_label = dos, confidence ≥ 0.80 | ISOLATE |
| 6 | ml_label = probe, confidence ≥ 0.80 | LOG |
| — | no match | LOG |

Four properties of this policy matter for the evaluation and for security.

- **The thresholds are set by hand.** The confidence thresholds (0.70 and 0.80) were chosen by hand and are not derived from any measurement. No study related them to false-positive rates. Moreover, the ML service's confidences come from a model trained with SMOTE and class weights. Such training changes the class priors the model has learned, so its raw softmax scores cannot be read as calibrated probabilities on real traffic.
- **Matching ignores the alert source.** `PolicyRule` has no source field. A rule such as "priority = EMERGENCY → KILL" therefore matches any alert carrying that priority, including an ML alert whose payload contains a `priority` field. Section 10.3 discusses the security consequence.
- **Some priorities have no rule.** As Section 5.2 noted, Falco ALERT and ERROR alerts fall through to LOG, while lower-ranked CRITICAL alerts lead to isolation.
- **The raw-manifest policy matches nothing from the ML service.** An alternative policy file is shipped in the raw-manifest deployment (`k8s/manifests/response-engine/deployment.yaml`). It matches the ML labels `malicious` and `suspicious`, which the ML service never produces. With that manifest, all ML alerts would fall through to LOG.

The engine evaluates each alert in isolation. It does not deduplicate repeated alerts, rate-limit actions, or correlate Falco and ML alerts about the same pod. The "defence in depth" of Section 3.1 is therefore two independent paths to the same policy, not a fused decision.

### 7.5 Response Actions

**ISOLATE** creates a NetworkPolicy named `ids-isolate-<pod>` in the alert's namespace. The policy declares both `Ingress` and `Egress` policy types with no allow rules, which denies all traffic to and from the selected pods:

```yaml
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: ids-isolate-<pod-name>
  namespace: <namespace>
  labels: {managed-by: ids-response-engine, ids/pod-name: <pod-name>}
spec:
  podSelector:
    matchLabels:
      app: <pod-name>          # or Alert.Labels["app"] if present
  policyTypes: [Ingress, Egress]
```

The design intent is to cut the pod off while keeping it running for forensic analysis. The implementation has four weaknesses.

- **The pod selector usually matches nothing.** It selects pods labelled `app=<pod name>`. Pods created by a Deployment have generated names (for example `web-7d9f8c-x2k4q`) and carry a label such as `app=web`, so the policy selects no pod and isolates nothing. Falco alerts never carry labels, so the fallback is always used for them. The demonstration's attacker pod happens to be named `attacker` and labelled `app=attacker`, which is why ISOLATE appeared to work there. If an `app` label *is* supplied, the policy isolates every pod with that label, not just the compromised one.
- **Enforcement depends on the CNI plugin.** NetworkPolicies are enforced only if the cluster's network plugin implements them. Whether the CNI of the demonstration cluster did was not checked, and no isolation was ever applied (Section 7.6).
- **It is not idempotent.** A second alert for the same pod fails with `AlreadyExists` and is counted as an error.
- **Nothing removes isolation.** No code path removes an isolation policy, so releasing a pod is a manual step.

**KILL** deletes the pod with `GracePeriodSeconds = 0`. This is a plain `Delete` call, not the Eviction API. It therefore bypasses PodDisruptionBudgets, despite a code comment that suggests otherwise. Two consequences limit its value as a response:
- **Evidence is destroyed.** Deleting the pod destroys the container state that an investigation would need.
- **The pod comes back.** If the pod belongs to a Deployment or ReplicaSet, the controller immediately creates a replacement from the same image. A compromise that comes from the image or its configuration therefore returns at once.

**CORDON** reads the node object, sets `spec.unschedulable = true`, adds the label `ids/cordoned=true` and writes the object back with `Update`. It does **not** evict or drain the pods already running on the node. It also needs `Alert.NodeName`, which Falco alerts from the custom rules do not carry (Section 7.3). No rule in the default policy selects CORDON, so the action was never exercised.

**LOG** performs no Kubernetes action. Every decision, whatever its action, is written as a structured JSON log line (zap). Fluent Bit ships these lines to Elasticsearch (Section 8.4).

### 7.6 Dry-Run Mode

With `--dry-run`, ISOLATE, KILL and CORDON validate their inputs and then log what they would have done, without calling the Kubernetes API. Example log lines:

```
[DRY RUN] Would apply NetworkPolicy  policy=ids-isolate-attacker  ns=ids-system
[DRY RUN] Would delete pod           pod=attacker  ns=ids-system
```

In dry-run mode a decision counts towards `ids_actions_total` exactly as an executed action would. LOG decisions count as actions too, so the counter measures decisions taken, not cluster changes. The minikube values set `dryRun: true`, and **every response in this thesis was produced in dry-run mode.** No NetworkPolicy was created, no pod was deleted and no node was cordoned. The policy logic and the construction of the API requests are thus demonstrated. Their effect on a cluster is not.

### 7.7 Deployment and RBAC

The engine is built in two stages. The Go binary is compiled with `CGO_ENABLED=0` and copied, together with a CA bundle, into a `scratch` image of about 49 MB. The pod runs as UID 1000 with `runAsNonRoot: true`.

The engine's service account is bound to a **ClusterRole** through a ClusterRoleBinding. It can therefore act on pods and NetworkPolicies in *every* namespace:

```yaml
rules:
- apiGroups: [""]
  resources: ["pods", "nodes"]
  verbs: ["get", "list", "watch"]
- apiGroups: [""]
  resources: ["pods"]
  verbs: ["delete"]
- apiGroups: [""]
  resources: ["nodes"]
  verbs: ["update", "patch"]
- apiGroups: ["networking.k8s.io"]
  resources: ["networkpolicies"]
  verbs: ["create", "get", "list", "delete"]
- apiGroups: [""]
  resources: ["events"]
  verbs: ["create", "patch"]
```

The engine is reachable inside the cluster through a ClusterIP Service on port 9000. No NetworkPolicy restricts which pods may call it, and the webhooks require no authentication. Section 10.3 analyses what this combination of cluster-wide permissions and unauthenticated input means for the security of the IDS itself.

### 7.8 Verification

The response engine has no automated tests: the repository contains no Go test files (`*_test.go`), and the Python test suites cover only the ML components. All behaviour described in this chapter was established by reading the code and by the dry-run demonstration in Section 9.4.

---

## 8. Layer 5: Observability Stack

### 8.1 Prometheus

Prometheus 2.50.0 scrapes its targets every 15 seconds. The scrape configuration (`k8s/manifests/monitoring/prometheus.yaml`) combines static targets for the IDS services with Kubernetes pod discovery. Abridged:

```yaml
scrape_configs:
  - job_name: prometheus
    static_configs:
      - targets: ['localhost:9090']

  - job_name: ids-ml-service
    static_configs:
      - targets: ['ids-ml-service:8000']

  - job_name: ids-response-engine
    static_configs:
      - targets: ['ids-response-engine:9000']

  - job_name: falcosidekick
    static_configs:
      - targets: ['falco-falcosidekick:2801']

  - job_name: falco               # one target per Falco pod, i.e. per node
    kubernetes_sd_configs:
      - role: pod
        namespaces: { names: ['ids-system'] }
    relabel_configs:              # keep the falco container, scrape port 8765
      ...

  - job_name: kubernetes-pods     # pods annotated prometheus.io/scrape: "true"
    kubernetes_sd_configs:
      - role: pod
        namespaces: { names: ['ids-system'] }
    relabel_configs:
      - source_labels: [__meta_kubernetes_pod_annotation_prometheus_io_scrape]
        action: keep
        regex: true
```

Prometheus requires RBAC permissions to query the Kubernetes API for pod discovery: a `ServiceAccount`, `ClusterRole` (get/list/watch on nodes/pods/services/endpoints), and `ClusterRoleBinding` are created alongside Prometheus.

The `falco` job needs Falco's own metrics endpoint, which the Falco chart serves on port 8765 only when `metrics.enabled=true`. The values file `k8s/helm/falco-values.yaml` sets this, together with the `modern_ebpf` driver, the webhook address and `minimumpriority=warning`, for chart version 9.2.2, which ships Falco 0.45.2 [Falco Project, n.d.-e]. The version matters, because before Falco 0.45.1 a race condition could crash Falco when its metrics were scraped while it was processing events [Falco Project, 2026]. The demonstration used neither the `falco` job nor this values file, and the chart version it used was not recorded.

**Changes since the demonstration.** The version of the file used in the demonstration (commit `2bfc822`) differed in three ways:
- `rule_files` pointed to `/etc/prometheus/rules/*.yaml`. The ConfigMap is mounted at `/etc/prometheus`, so the rules file is at `/etc/prometheus/rules.yaml`, and the pattern matched nothing. Prometheus would therefore have loaded none of its own alert rules. This follows from the configuration; which rules Prometheus had loaded was not recorded during the demonstration.
- The Falcosidekick target was `falcosidekick:2801`. The Falco chart names the service `falco-falcosidekick`, so this target could not be reached, and Falcosidekick was never scraped.
- There was no `falco` job.

In addition, the rule `IDSHighAnomalyRate` used `rate(...[1m]) > 5`, which means five alerts per second, although its description says five per minute. It now uses `increase(...[1m]) > 5`. The current Prometheus rules are:

| Rule | Expression | Pending period | Severity |
|---|---|---|---|
| IDSHighAnomalyRate | `increase(ids_alerts_total{source="ml"}[1m]) > 5` | 1 min | warning |
| IDSResponseEngineErrors | `rate(ids_errors_total[5m]) > 0.1` | 2 min | critical |
| IDSMLServiceDown | `up{job="ids-ml-service"} == 0` | 30 s | critical |
| IDSFalcoDown | `(min(up{job="falco"}) or vector(0)) == 0` | 1 min | critical |
| IDSFalcoBlind | `rate(falcosecurity_scap_n_evts_total{job="falco"}[5m]) == 0` | 2 min | critical |
| IDSFalcosidekickDown | `up{job="falcosidekick"} == 0` | 1 min | critical |

Prometheus is configured to send its alerts to `alertmanager:9093`, but no Alertmanager is deployed. These alerts are therefore visible only in Prometheus' own interface. Most of them duplicate the Grafana rules of Section 8.3.

### 8.2 Grafana Dashboard

Grafana 10.4.0 provisions the IDS Overview dashboard (`uid: ids-overview`) from a ConfigMap. The dashboard has ten panels in three rows:

| Row | Panel | Type | Query |
|---|---|---|---|
| Alert Overview | Total Alerts (All Sources) | Stat | `ids_alerts_total{source="all"}` |
| | Falco Alerts | Stat | `ids_alerts_total{source="falco"}` |
| | ML Anomalies Detected | Stat | `ids_alerts_total{source="ml"}` |
| | Response Actions Taken | Stat | `ids_actions_total` |
| | Engine Errors | Stat | `ids_errors_total` |
| Alert Rate Over Time | Alert Rate (per second) | Time series | `rate(ids_alerts_total{source="falco"}[2m])` and the same for `source="ml"` |
| Service Health | ML Service Status | Stat | `up{job="ids-ml-service"}` |
| | Response Engine Status | Stat | `up{job="ids-response-engine"}` |
| | Falco Status | Stat | `min(up{job="falco"}) or vector(0)` |
| | Falcosidekick Status | Stat | `up{job="falcosidekick"}` |

All alert counters are kept by the response engine. "ML Anomalies Detected" therefore counts the ML alerts that the engine received at `/webhook/ml`, which only the demonstration scripts send (Section 3.4), not the classifications made by the ML service. The ML service's own counters (`ids_ml_anomalies_total` and the latency histogram, Section 6.8) are scraped but not shown on the dashboard. The dashboard of the demonstration had eight panels; the Falco and Falcosidekick status panels were added afterwards. Earlier drafts of this thesis also listed panels for the median and 99th-percentile inference latency and for predictions by class. These panels do not exist in the repository.

### 8.3 Grafana Alert Rules

Eight alert rules are provisioned in the `IDS-Alerts` folder (the folder name was changed from the initial "General" because Grafana has a reserved "General" folder that cannot be overwritten by provisioning). Each rule sends a query to Prometheus (A) and compares its result with a threshold (B). Grafana evaluates both rule groups every minute.

| Group | Alert | Severity | Query A | Fires when A | Pending period |
|---|---|---|---|---|---|
| Service Health | [IDS] ML Service Down | critical | `up{job="ids-ml-service"}` | < 1 | 1 min |
| | [IDS] Response Engine Down | critical | `up{job="ids-response-engine"}` | < 1 | 1 min |
| | [IDS] Response Engine Processing Errors | warning | `ids_errors_total` | > 0 | none |
| | [IDS] Falco Down | critical | `min(up{job="falco"}) or vector(0)` | < 1 | 1 min |
| | [IDS] Falco Receives No Events | critical | `rate(falcosecurity_scap_n_evts_total{job="falco"}[5m]) == bool 0` | > 0 | 2 min |
| | [IDS] Falcosidekick Down | critical | `up{job="falcosidekick"}` | < 1 | 1 min |
| Threat Detection | [IDS] Sustained High Alert Rate | critical | `rate(ids_alerts_total{source="all"}[5m])` | > 0.05 per second (3 per minute) | 2 min |
| | [IDS] ML Anomaly Spike | warning | `increase(ids_alerts_total{source="ml"}[5m])` | > 5 | none |

Three details of these rules matter:
- In "Falco Down", `or vector(0)` makes the rule fire also when no Falco pod exists. Prometheus then has no target, so `up` would be missing instead of 0.
- "Falco Receives No Events" treats missing data as normal (`noDataState: OK`), because missing data means that Falco is down, which the previous rule reports. A running node always makes system calls, so a Falco whose event counter stays flat cannot detect anything. In the cluster test, Falco 0.45.2 exposed this counter on its metrics endpoint, and it rose throughout the test (Section 9.4).
- "Response Engine Processing Errors" compares a cumulative counter with zero. After the first error, it keeps firing until the response engine restarts.

**Finding: the alert rules could not work during the demonstration.** The demonstration used the version of `grafana.yaml` in commit `2bfc822`, which had the first three and the last two rules of the table. In every rule, the threshold step B lacked the field `expression: A`, which names its input, so Grafana could not evaluate any rule. In a local test with the same Grafana version, Grafana logged `failed to parse expression 'B': no variable specified to reference for refId B`. By default, Grafana treats an evaluation error as Alerting, so all five rules must have fired permanently, also when every service was healthy. This was established afterwards, from the committed configuration and a local reproduction with Grafana 10.4.0; it was not observed during the demonstration, whose notes record only that Grafana's provisioning API returned the five rules. Alerting was therefore not functional during the original demonstration: a real outage or attack would have looked the same as the normal state. The fault was not noticed at the time, because the rules were checked only for being provisioned, not for their state. Even a look at their state would not have revealed it, since a rule that cannot be evaluated and a rule that fires correctly look the same in Grafana's alert list. Only failures caused on purpose exposed the fault. All rules now name their input and set `execErrState: Error`, so that a failed evaluation is reported as a data-source error instead of looking like an outage or an attack. Section 9.4 describes how the corrected rules were tested.

**Limits.** Two gaps remain in the corrected configuration:
- No rule reports an outage of Elasticsearch, Logstash, Kibana or Fluent Bit, so a failure of the logging pipeline goes unnoticed.
- The provisioning configures no contact point or notification policy, and no notification was sent or tested. Grafana alerts appear only in Grafana's interface, and Prometheus alerts only in Prometheus.

### 8.4 ELK Stack

**Fluent Bit** runs as a DaemonSet (one pod per Kubernetes node) with the following pipeline:

```
[INPUT]     tail — /var/log/containers/ids-*.log  (container stdout/stderr)
[FILTER]    kubernetes — enriches with pod name, namespace, labels, annotations
[FILTER]    record_modifier — adds {"log_source": "fluent-bit", "cluster": "minikube"}
[OUTPUT]    tcp — logstash:5046, format=json_lines
```

A `ClusterRole` grants Fluent Bit `get/list/watch` on pods and namespaces (required by the Kubernetes filter to resolve pod metadata from the log file path).

The tail input parses each line with the `docker` parser, which expects the JSON log format that Docker writes. This fits a node that runs Docker as its container runtime, as the node of the demonstration did (Section 9.1). A node that runs containerd writes the CRI log format instead, which this parser does not split into fields. The configuration defines a `cri` parser, but no input uses it. In the cluster test, whose node ran containerd, every log line therefore reached Elasticsearch as a single unparsed text field (Section 9.4).

**Logstash** runs a single pipeline with four input streams:

```
input {
  tcp { port => 5044; codec => json_lines; tags => ["falco"] }    # Falco alerts
  http { port => 5001; codec => json }                             # ML events
  tcp { port => 5045; codec => json_lines; tags => ["ebpf"] }    # eBPF loader
  tcp { port => 5046; codec => json_lines; tags => ["fluent"] }  # Container logs
}
filter {
  if "falco" in [tags] {
    mutate { add_field => { "event_type" => "falco_alert" } }
    # Map Falco priority strings to numeric severity (0-6)
  }
  if "fluent" in [tags] {
    mutate { add_field => { "event_type" => "container_log" } }
  }
}
output {
  if "falco" in [tags]  { elasticsearch { index => "falco-alerts-%{+YYYY.MM.dd}" } }
  if [event_type] == "ml_classification" { elasticsearch { index => "ml-events-%{+YYYY.MM.dd}" } }
  if "ebpf" in [tags]   { elasticsearch { index => "ebpf-events-%{+YYYY.MM.dd}" } }
  else                   { elasticsearch { index => "ids-logs-%{+YYYY.MM.dd}" } }
}
```

**Elasticsearch** runs as a single-node StatefulSet with security disabled (`xpack.security.enabled=false`) for the demo environment. An init container sets `vm.max_map_count=262144` (required by Elasticsearch's memory-mapped index files). JVM heap is limited to 512 MB (`-Xms512m -Xmx512m`) to fit within the minikube resource budget.

**Kibana** is configured with three data views pre-created via the Kibana REST API at deployment time:
- `ids-logs-*` — container logs from all IDS pods
- `ml-events-*` — ML classification events
- `falco-alerts-*` — Falco rule-triggered alerts

**Per-event log granularity**: A notable property of the logging pipeline is that a single alert event produces multiple discrete log documents in Elasticsearch — one per processing stage inside the response engine. For a typical ML alert, four documents are generated: (1) alert received, (2) policy evaluated and action decided, (3) action executed (or dry-run logged), and (4) Prometheus counters updated. Because Fluent Bit ships every stdout line as a separate document, each stage is independently searchable and filterable in Kibana. This granularity serves as a built-in audit trail: an operator can determine exactly which stage of the pipeline processed (or failed to process) a given alert, enabling precise fault diagnosis. For example, the presence of document (1) without document (2) indicates the policy evaluator crashed, while (2) without (3) indicates a Kubernetes API failure during the response action.

---

## 9. Evaluation

### 9.1 Experimental Setup

**Hardware**: The ML experiments ran on a Windows 11 Pro machine with an AMD Ryzen 9 7940HS processor and 16 GB of RAM. All training used the CPU. The demonstration cluster ran on the same machine. According to the project notes, it was started with `minikube start --driver=docker --memory=4096 --cpus=2`, i.e. with 2 vCPUs and 4 GB of RAM. The Makefile's `bootstrap-k8s` target starts a larger cluster (4 vCPUs, 8 GB, Kubernetes v1.29.0), but the notes record the command above for the demonstration. The cluster test of 26 December 2026 (Section 9.4) ran on the same machine in a new cluster with 4 vCPUs and 6 GB of RAM.

**Software (ML experiments)**: Python 3.12.10, PyTorch 2.2.2 (CPU build), scikit-learn 1.4.2, XGBoost 2.0.3 and imbalanced-learn 0.12.2.

**Software (demonstration)**: The project notes record the output of `minikube start`: Kubernetes v1.35.1, with Docker 29.2.1 as the container runtime inside the minikube node. minikube ran with the Docker driver on Docker Desktop with the WSL 2 back-end. The response engine was built in the `golang:1.22-alpine` image and the inference service in `python:3.11-slim`. The versions of minikube, Helm and Docker Desktop used in the demonstration were not recorded, and they can no longer be read from the machine, whose Windows installation was replaced after the demonstration. An earlier draft gave minikube v1.32.0, which cannot be correct: that release supports Kubernetes only up to v1.28.3, and support for v1.35.1 was added in minikube v1.38.1 [Kubernetes Authors, n.d.]. The versions of the cluster test of 26 December 2026 were recorded in full and are given below.

**Software (cluster test, 26 December 2026)**: minikube v1.39.0, Kubernetes v1.35.1 with containerd 2.3.4 as the container runtime in the node, WSL 2 kernel 6.18.58.1, Docker Desktop 4.103.0 (Docker 29.10.2), Helm v4.3.3, kubectl v1.36.1 and Falco 0.45.2. The repository was at commit `8f8ecd7` with uncommitted changes. These versions were recorded at the time of the test (`00_environment.txt` in `tests/e2e/results/2026-12-26/`).

**Evaluation protocol**: All models are trained on `KDDTrain+` and evaluated on `KDDTest+` (22,544 records) and on its harder subset KDDTest-21 (11,850 records). The test sets are used only for the final evaluation. Thresholds are chosen on the validation split and then frozen (Section 6.6). Results are reported as the mean ± sample standard deviation over five seeds. For the 2×2 ablation, 95% t-intervals over the five paired seeds are also reported, without correction for multiple comparisons.

**Metrics**: Macro-F1 is the main metric because it weights all five classes equally. Accuracy, weighted F1, macro-averaged one-vs-rest ROC-AUC and per-class recall are also reported.

**Statistical tests**: Two paired comparisons are made for each seed, with both models evaluated on the same test records. The first is a 95% bootstrap confidence interval [Efron & Tibshirani, 1993] for the difference in macro-F1, from 2,000 resamples of the test set. If it contains zero, no significant difference was detected, which is not evidence that the models are equivalent. The second is an exact two-sided McNemar test [McNemar, 1947] on whether each record is classified correctly. The per-seed tests share one test set, so they are not five independent confirmations.

**Reproducibility**: The tables in Sections 9.2 and 9.3 are generated by a script (`ml/training/make_tables.py`) from the saved class probabilities of every run. These probability arrays are not kept in Git; the repository holds the resulting tables (`ml/results/RESULTS.md`) and the configuration and training metadata of every run, so regenerating the tables requires re-running the experiments (`ml/training/experiments.py`). Seeds are fixed for Python, NumPy, PyTorch, SMOTE and the data split. Whether repeated runs are bit-identical was not tested.

**Deployed model**: The inference service uses the FT-Transformer trained with seed 42, one of the five evaluated runs, with a threshold of 0.50 for every class. This run was selected because 42 is the project's default seed, not because of its test score. On `KDDTest+` it reaches a macro-F1 of 0.613 and an accuracy of 78.3%, with recalls of 91.7% (normal), 84.1% (DoS), 66.6% (Probe), 28.7% (R2L) and 29.9% (U2R). The conclusions in this chapter rest on all five seeds. The original demonstration in the Kubernetes cluster used an earlier model of the same architecture. For the cluster test of December 2026, the image was rebuilt with the seed 42 model, and the deployed service was checked against the saved predictions of that run (Section 9.4).

### 9.2 ML Model Performance

#### Comparison with the baselines

**Results on KDDTest+** (five seeds, validation-tuned thresholds):

| Model | Accuracy % | Macro-F1 | Weighted F1 | ROC-AUC |
|---|---|---|---|---|
| FT-Transformer | 77.0 ± 0.9 | 0.613 ± 0.012 | 0.753 ± 0.014 | 0.896 ± 0.035 |
| XGBoost | 77.7 ± 0.5 | 0.628 ± 0.006 | 0.747 ± 0.007 | 0.942 ± 0.003 |
| Random Forest | 74.0 ± 0.1 | 0.513 ± 0.010 | 0.696 ± 0.002 | 0.913 ± 0.004 |

**Recall per attack class on KDDTest+ (%)**:

| Model | DoS | Probe | R2L | U2R |
|---|---|---|---|---|
| FT-Transformer | 82.4 ± 2.0 | 65.1 ± 3.0 | 23.1 ± 7.7 | 35.2 ± 7.0 |
| XGBoost | 78.9 ± 0.9 | 74.3 ± 2.7 | 13.2 ± 1.8 | 33.4 ± 6.9 |
| Random Forest | 76.6 ± 0.6 | 58.8 ± 0.2 | 2.6 ± 0.9 | 11.9 ± 3.0 |

**Results on KDDTest-21** (same models):

| Model | Accuracy % | Macro-F1 | Weighted F1 | ROC-AUC |
|---|---|---|---|---|
| FT-Transformer | 56.4 ± 1.7 | 0.512 ± 0.010 | 0.578 ± 0.022 | 0.816 ± 0.032 |
| XGBoost | 57.6 ± 1.0 | 0.534 ± 0.007 | 0.576 ± 0.011 | 0.874 ± 0.006 |
| Random Forest | 50.5 ± 0.2 | 0.414 ± 0.010 | 0.494 ± 0.003 | 0.847 ± 0.002 |

The ranking by macro-F1 is the same on both test sets: XGBoost first, the FT-Transformer close behind, and Random Forest clearly last.

#### Statistical significance

Differences are FT-Transformer minus baseline on KDDTest+:

| Seed | Δ macro-F1 vs XGBoost [95% CI] | McNemar p | Δ macro-F1 vs Random Forest [95% CI] | McNemar p |
|---|---|---|---|---|
| 42 | −0.020 [−0.048, +0.010] | 0.33 | +0.101 [+0.075, +0.128] | 1.2e-102 |
| 43 | −0.012 [−0.038, +0.013] | 2.2e-06 | +0.096 [+0.071, +0.121] | 5.6e-51 |
| 44 | −0.001 [−0.036, +0.032] | 0.026 | +0.121 [+0.087, +0.152] | 1.8e-58 |
| 45 | −0.019 [−0.044, +0.005] | 2.3e-11 | +0.087 [+0.058, +0.115] | 3.6e-21 |
| 46 | −0.023 [−0.049, +0.004] | 0.011 | +0.093 [+0.066, +0.120] | 4.5e-57 |

The FT-Transformer is significantly better than Random Forest in every seed. Against XGBoost, no significant difference in macro-F1 was detected in any seed. The observed difference is nevertheless negative in all five, so the data give no indication that the FT-Transformer is better.

The McNemar test finds a significant difference between the FT-Transformer and XGBoost in four of the five seeds. This does not contradict the macro-F1 result, because the two tests measure different things. The McNemar test counts correctly classified records, so it is dominated by the large classes, and with 22,544 records it detects small differences. The accuracy gap in these four seeds is between 0.4 and 1.2 percentage points, in favour of XGBoost. Macro-F1 gives U2R, with 67 records, the same weight as the normal class with 9,711, so resampling changes it much more and its confidence intervals are wide.

#### Per-class behaviour

**FT-Transformer, per class on KDDTest+**:

| Class | Precision | Recall | F1 | Support |
|---|---|---|---|---|
| normal | 0.705 ± 0.020 | 0.922 ± 0.004 | 0.799 ± 0.012 | 9,711 |
| dos | 0.961 ± 0.003 | 0.824 ± 0.020 | 0.887 ± 0.012 | 7,460 |
| probe | 0.655 ± 0.030 | 0.651 ± 0.030 | 0.652 ± 0.018 | 2,421 |
| r2l | 0.733 ± 0.189 | 0.231 ± 0.077 | 0.341 ± 0.092 | 2,885 |
| u2r | 0.461 ± 0.189 | 0.352 ± 0.070 | 0.387 ± 0.089 | 67 |

The two best models have different profiles. The differences in per-class recall below were not tested for significance.

- **DoS**: The FT-Transformer has higher recall than XGBoost in every seed, by 1.9 to 5.8 percentage points.
- **Probe**: XGBoost has higher recall in every seed, by 5.5 to 13.7 points.
- **R2L**: The FT-Transformer has higher mean recall (23.1% against 13.2%), but the advantage is uneven. It is 13.6 to 15.5 points for seeds 42–44 and only 2.3 and 2.8 points for seeds 45 and 46. The size of this advantage is therefore uncertain.
- **U2R**: No difference in recall was detected in any seed, and every confidence interval contains zero. With 67 test records, one record changes the recall by 1.5 points.
- **False alarms**: The FT-Transformer labels 7.8% of normal records as attacks, against 3.0% for XGBoost. Its higher recall on DoS and R2L comes with more than twice as many false alarms.

The normal class has a precision of only 0.705 because missed attacks are mostly labelled as normal. For an IDS this is the most serious kind of error, as such an attack raises no alert.

#### Known and unseen attack sub-types

Seventeen attack sub-types occur only in the test set (Section 2.2). The table separates recall on these from recall on sub-types that also occur in training (mean over five seeds):

| Class | Records, known / unseen | FT-Transformer recall %, known / unseen | XGBoost recall %, known / unseen |
|---|---|---|---|
| dos | 5,741 / 1,719 | 99.0 / 27.2 | 99.4 / 10.5 |
| probe | 1,106 / 1,315 | 92.6 / 41.9 | 100.0 / 52.7 |
| r2l | 2,199 / 686 | 30.3 / 0.1 | 17.3 / 0.1 |
| u2r | 37 / 30 | 38.4 / 31.3 | 30.3 / 37.3 |

For DoS and Probe, about 90% or more of the missed records belong to unseen sub-types (FT-Transformer 96% and 90%, XGBoost 98% and 100%). Both models recognise more than 92% of the records of known sub-types.

**R2L is different.** Unseen sub-types are missed almost entirely, but they explain only part of the problem. Even among known sub-types, the FT-Transformer detects only 30.3%, and these account for 69% of all missed R2L records. Two known sub-types dominate the R2L test records. Warezmaster (944 test records, 20 in training) is detected in 56.1% of cases on average, and guess_passwd (1,231 test records, 53 in training) in only 10.7%. Since the models detect most R2L records in the validation set (Section 6.6), the test records of the same sub-types must differ from the training records in their feature values. This is consistent with a shift between the two sets, although the experiment does not isolate its cause.

The same shift appears in the overall scores. Mean macro-F1 falls from 0.853 on the validation data to 0.613 on KDDTest+ for the FT-Transformer, and from 0.946 to 0.628 for XGBoost.

#### Training cost

On the same CPU, training took 110.5 minutes on average for the FT-Transformer (between 60 and 155) and about 9 seconds for XGBoost, a factor of roughly 750. Random Forest needed about 5 seconds. These times are indicative, as the machine was not reserved for the experiments, and a GPU would shorten the training of the FT-Transformer.

#### Implications for model choice

On this benchmark the results give no reason to prefer the FT-Transformer for overall detection quality. XGBoost has slightly higher mean macro-F1, higher ROC-AUC, fewer false alarms and a far lower training cost. The FT-Transformer offers higher recall on DoS and, unevenly, on R2L. Whether that justifies the additional false alarms depends on the cost assigned to each kind of error, which this work did not quantify.

### 9.3 Ablation Study

The ablation covers all four combinations of SMOTE and class weights, each trained with the five seeds of Section 9.2. The row "Full" is therefore the same configuration and the same runs as the FT-Transformer in Section 9.2. Threshold tuning was examined only on the full configuration. Differences to the full configuration are in parentheses, with recall differences in percentage points.

| Configuration | Macro-F1 | R2L recall % | U2R recall % | DoS recall % | ROC-AUC |
|---|---|---|---|---|---|
| Full | 0.613 ± 0.012 | 23.1 ± 7.7 | 35.2 ± 7.0 | 82.4 ± 2.0 | 0.896 ± 0.035 |
| No SMOTE | 0.637 ± 0.027 (+0.024) | 21.9 ± 4.9 (−1.2) | 40.9 ± 13.0 (+5.7) | 81.6 ± 4.6 (−0.9) | 0.916 ± 0.017 (+0.020) |
| No class weights | 0.592 ± 0.023 (−0.021) | 15.8 ± 2.4 (−7.3) | 35.5 ± 7.7 (+0.3) | 80.5 ± 2.7 (−1.9) | 0.912 ± 0.019 (+0.016) |
| Neither SMOTE nor class weights | 0.572 ± 0.018 (−0.042) | 13.3 ± 3.3 (−9.8) | 17.9 ± 5.7 (−17.3) | 80.5 ± 2.9 (−2.0) | 0.923 ± 0.014 (+0.027) |
| No threshold tuning | 0.613 ± 0.012 (+0.000) | 23.1 ± 7.7 (+0.0) | 35.2 ± 7.0 (+0.0) | 82.4 ± 2.0 (+0.0) | 0.896 ± 0.035 (+0.000) |

**Differences to the full configuration per seed** (threshold tuning is omitted because all its differences are zero):

| Configuration | Metric | Seed 42 | Seed 43 | Seed 44 | Seed 45 | Seed 46 |
|---|---|---|---|---|---|---|
| No SMOTE | Macro-F1 | +0.001 | +0.001 | +0.048 | +0.042 | +0.030 |
| No SMOTE | R2L recall (pp) | −14.2 | −7.3 | −1.1 | +9.6 | +7.1 |
| No SMOTE | U2R recall (pp) | +13.4 | −19.4 | +26.9 | +10.4 | −3.0 |
| No class weights | Macro-F1 | −0.057 | −0.013 | −0.013 | −0.022 | +0.002 |
| No class weights | R2L recall (pp) | −16.6 | −9.6 | −14.1 | +3.5 | +0.2 |
| No class weights | U2R recall (pp) | −3.0 | −4.5 | +17.9 | −9.0 | +0.0 |
| Neither SMOTE nor class weights | Macro-F1 | −0.040 | −0.034 | −0.055 | −0.071 | −0.008 |
| Neither SMOTE nor class weights | R2L recall (pp) | −16.7 | −16.5 | −10.1 | −2.0 | −3.4 |
| Neither SMOTE nor class weights | U2R recall (pp) | −11.9 | −19.4 | −13.4 | −29.9 | −11.9 |

**Separate effects of SMOTE and class weights.** Because all four combinations were trained, the effect of each technique can be separated from that of the other. The *main effect* of a technique is the mean change from adding it, averaged over the runs with and without the other technique. The *interaction* is the amount by which the effect of SMOTE changes when class weights are also used. The intervals are 95% t-intervals over the five paired seeds:

| Metric | Effect | Mean [95% CI] | Seed 42 | Seed 43 | Seed 44 | Seed 45 | Seed 46 |
|---|---|---|---|---|---|---|---|
| Macro-F1 | SMOTE (main effect) | −0.002 [−0.013, +0.009] | −0.010 | +0.011 | −0.003 | +0.004 | −0.010 |
| Macro-F1 | Class weights (main effect) | +0.043 [+0.016, +0.070] | +0.049 | +0.024 | +0.058 | +0.068 | +0.018 |
| Macro-F1 | Interaction | −0.045 [−0.102, +0.012] | +0.017 | −0.022 | −0.090 | −0.091 | −0.039 |
| R2L recall (pp) | SMOTE (main effect) | +1.8 [−4.2, +7.9] | +7.2 | +7.1 | −1.4 | −2.0 | −1.7 |
| R2L recall (pp) | Class weights (main effect) | +8.0 [+4.0, +11.9] | +9.6 | +9.4 | +11.6 | +4.1 | +5.2 |
| R2L recall (pp) | Interaction | −1.3 [−15.9, +13.4] | +14.0 | +0.3 | +5.0 | −15.1 | −10.7 |
| U2R recall (pp) | SMOTE (main effect) | +6.0 [−3.0, +15.0] | −2.2 | +17.2 | +2.2 | +5.2 | +7.5 |
| U2R recall (pp) | Class weights (main effect) | +11.3 [+0.3, +22.4] | +14.2 | +2.2 | +11.2 | +24.6 | +4.5 |
| U2R recall (pp) | Interaction | −23.3 [−52.8, +6.2] | −22.4 | +4.5 | −58.2 | −31.3 | −9.0 |

**Class weights** have a positive main effect on all three metrics in every seed: +0.043 macro-F1, +8.0 points of R2L recall and +11.3 points of U2R recall on average, and none of the three intervals contains zero. The U2R interval only just excludes zero. The main effect is an average, however, and does not describe the full configuration alone. When SMOTE is already in use, removing the class weights lowers mean macro-F1 by 0.021 and mean R2L recall by 7.3 points, but not in every seed: in seeds 45 and 46, R2L recall does not fall.

**SMOTE** shows no clear main effect. All three intervals contain zero, and the sign of the effect changes between seeds for every metric. This does not prove that SMOTE has no effect, since the intervals are wide enough to hide a moderate one.

**The interaction** cannot be determined. The class weights are computed after oversampling, so the two techniques are coupled by construction (Section 6.4). The estimated interaction is negative for all three metrics, which would fit two techniques that partly replace each other. All three intervals contain zero, though, and are wide. The data show neither an interaction nor independence.

**Using neither technique** gives lower macro-F1, R2L recall and U2R recall than the full configuration in every seed, with mean losses of 0.042, 9.8 points and 17.3 points. In these runs, handling the imbalance was thus better than ignoring it, and class weights account for the clearest part of the gain. The gain concerns the classification decision only: the full configuration has the lowest mean ROC-AUC of the four.

**Threshold tuning** had no effect on the full configuration, because the validation procedure kept both thresholds at 0.50 in every seed (Section 6.6).

**The variant without SMOTE** has the highest mean macro-F1 (0.637 against 0.613 for the full configuration). This is an observation on the test set and was not used to select a model. The validation data would not have suggested this choice either. The mean validation macro-F1 is 0.885 with neither technique, 0.878 without class weights, 0.853 for the full configuration and 0.798 without SMOTE, which is exactly the reverse of the order on KDDTest+. Under this distribution shift, validation scores are therefore a poor guide for choosing between the configurations.

Three cautions apply. First, the intervals are not corrected for the nine comparisons in the table. With a Bonferroni correction, only the effect of class weights on R2L recall would still exclude zero, and only narrowly: its corrected interval (99.44%, four degrees of freedom) runs from +0.2 to +15.7 percentage points around a mean of +8.0. Second, the seed changes the data split, the SMOTE samples and the initialisation together, so the intervals describe the variation between training runs on this one dataset. They do not include the uncertainty that comes from having only 67 U2R test records. Third, R2L recall in the full configuration varies between 12.7% and 29.0% across seeds, which limits how precisely any effect on it can be measured.

### 9.4 System Integration Test Results

This section reports two sets of tests that must be kept apart. The **original demonstration** of March 2026 ran in a cluster with 2 vCPUs and 4 GB, an earlier model and the alert rules that could not be evaluated (Section 8.3); its tool versions are only partly known (Section 9.1). The **cluster test of 26 December 2026** repeated the scenarios with the seed 42 model, tested the corrected outage alerts, and ran in a new cluster with newer versions. Its raw output is kept in `tests/e2e/results/2026-12-26/`. The response engine ran in dry-run mode in both.

**ML service inference in Kubernetes** (original demonstration, earlier model; ML service port-forwarded to localhost; hand-built feature vectors):

| Synthetic Flow | Protocol | src_bytes | service | Predicted Label | Confidence | is_anomaly |
|---|---|---|---|---|---|---|
| Normal HTTP GET | tcp | 232 | http | normal | 0.9965 | false |
| Neptune SYN flood | tcp | 0 | private | dos | 1.0000 | true |
| Portsweep probe | tcp | 0 | ecr_i | probe | 0.9969 | true |

All three flows produced correct classifications with high confidence. The Neptune SYN flood (confidence=1.0000) is expected: neptune is the most common DoS attack in NSL-KDD and produces a very distinctive signature (many SYN connections with `flag=S0`, zero `dst_bytes`).

**Alert → Response pipeline** (original demonstration; response engine port-forwarded, dry-run mode):

| Source | Input | Policy Match | Action Logged | Metrics |
|---|---|---|---|---|
| Falco | priority=CRITICAL | Rule 2: Falco CRITICAL → ISOLATE | NetworkPolicy ids-isolate-victim-pod | alerts=1, actions=1 |
| Falco | priority=EMERGENCY | Rule 1: Falco EMERGENCY → KILL | Delete pod victim-pod | alerts=2, actions=2 |
| ML | dos, conf=1.00 | Rule 5: dos ≥0.80 → ISOLATE | NetworkPolicy ids-isolate-victim-pod | alerts=3, actions=3 |
| ML | probe, conf=0.997 | Rule 6: probe ≥0.80 → LOG | Log entry only | alerts=4, actions=4 |
| ML | r2l, conf=0.88 | Rule 4: r2l ≥0.70 → KILL | Delete pod breach-pod | alerts=5, actions=5 |
| ML | u2r, conf=0.95 | Rule 3: u2r ≥0.70 → KILL | Delete pod root-pod | alerts=6, actions=6 |
| ML | normal | Dropped (not anomalous) | — | — |

Rule numbers refer to the order of the rules in the built-in default policy (Section 7.4). The final metrics endpoint response read `ids_alerts_total{source="all"} = 10, ids_actions_total = 10, ids_errors_total = 0`, although the table lists only six alerts. The counters are kept in the engine's memory and count every alert since the process started, but which requests made up the other four was not recorded, so the difference cannot be explained, and these counter values support no conclusion. The counter increases per scenario run are taken from the cluster test of December 2026 below.

**Eight-scenario demonstration** (original demonstration: scenarios 1–4 in the minikube cluster; for scenarios 5–8 the table gives the predictions of the seed 42 model, obtained from the inference API running locally, outside Kubernetes):

| # | Scenario | Detection Layer | Simulated Attack | Rule / ML Label | Priority / Confidence | Response Action |
|---|---|---|---|---|---|---|
| 1 | Sensitive file read | Falco (default rule set) | `cat /etc/shadow` inside pod | Read sensitive file untrusted | WARNING | LOG (default action) |
| 2 | New binary in container | Falco (default rule set) | `apk add curl` inside pod | Drop and execute new binary in container | CRITICAL | ISOLATE (dry-run) |
| 3 | Shell spawn | Falco | `kubectl exec -- sh -c "whoami"` | None recorded (see Section 5.4) | — | — |
| 4 | Container escape attempt | None (payload injected into the response engine) | Hand-written Falco-format POST to `/webhook/falco` | "Write to /proc/1/mem" (name only) | EMERGENCY | KILL (dry-run) |
| 5 | DoS SYN flood | ML classifier | Hand-built neptune feature vector | `dos` | 0.999996 | ISOLATE (dry-run) if `dos` ≥ 0.80 |
| 6 | Network probe / port scan | ML classifier | Median profile of portsweep training records | `probe` | 0.99994 | LOG if `probe` ≥ 0.80 |
| 7 | Remote-to-local (R2L) | ML classifier | Median profile of guess_passwd training records (telnet) | `r2l` | 0.99961 | KILL (dry-run) if `r2l` ≥ 0.70 |
| 8 | Privilege escalation (U2R) | ML classifier | Median profile of buffer_overflow training records | `u2r` | 0.99996 | KILL (dry-run) if `u2r` ≥ 0.70 |

The demo script states that each run produces +4 Falco alerts, +4 ML alerts, +8 actions and 0 errors in Grafana. This is wrong. Four events accepted by Falcosidekick (one from scenario 1, three from scenario 2, see below) plus the injected scenario-4 payload give five Falco alerts at the response engine, not four. The cluster test confirms this: each of its two runs raised the counters by 5 Falco alerts, 4 ML alerts, 9 actions and 0 errors.

**Note on scenarios 5–8.** Each ML scenario sends one feature vector to `/classify` and forwards the model's own predicted label and confidence to `/webhook/ml`. No live traffic is involved. In an earlier version of the demo, the hand-built vectors for scenarios 6–8 were misclassified, and the scripts posted the expected label instead of the prediction. Since commit `ab3a154`, scenarios 6–8 instead use the median feature profile of the corresponding training records (portsweep, guess_passwd and buffer_overflow). This change has a methodological consequence. A median profile of training records is a prototypical in-distribution example, so classifying it correctly shows that the service handles such input as intended. It says little about detection performance, which is measured on the held-out test sets in Section 9.2. The labels and confidences in the table were obtained by sending the feature vectors of the four scripts to `/classify` on a local instance of the inference API. The response engine was not involved in this test, so the last column states the action that the default policy prescribes for the predicted label. In the cluster test, scenarios 5–8 ran end to end with the rebuilt image. The service returned the same labels and confidences, and the response engine logged exactly these actions.

Falcosidekick reported 4 events accepted and 4 successful webhook calls for the Falco scenarios. Scenario 2 produces three alerts from a single `apk add`, because the package transaction executes several newly written binaries. All four of these alerts came from Falco's default rule set (Section 5.4).

**Observability verification** (original demonstration):

| Component | Health Status | Verified Evidence |
|---|---|---|
| Prometheus | UP | 5 of 6 scrape targets up: Prometheus itself, the ML service, the response engine and two annotation-discovered pods. The `falcosidekick` target was down, because Falco had not yet been deployed when this was checked, and its target name did not match the chart's service name (Section 8.1). Judging from its configuration, Prometheus had loaded none of its own alert rules (Section 8.1) |
| Grafana | UP | IDS Overview dashboard renders with the eight panels of that version. Grafana's provisioning API returned the five alert rules; their state was not recorded. Because of a configuration error they could not be evaluated and, as reproduced afterwards, must have fired permanently, so they are not evidence that alerting worked (Section 8.3) |
| Elasticsearch | UP (yellow) | `/_cluster/health` → status=yellow (single-node, no replicas) |
| Kibana | UP | Data views `ids-logs-*` (99 docs), `ml-events-*` (1 doc) confirmed |
| Fluent Bit | UP | DaemonSet 1/1 ready; container logs flowing to Logstash |
| Logstash | UP | Pipeline processed ML event; enriched document indexed in Elasticsearch |

**Alerting test of the corrected configuration** (26 December 2026). The corrected alert rules of Section 8.3 were tested outside the cluster in two ways. First, the Prometheus rules passed unit tests with `promtool` 2.50.0, which evaluates them with their real timings in simulated time. Second, Prometheus 2.50.0 and Grafana 10.4.0 were run locally on the development PC against simulated endpoints for Falco, Falcosidekick, the ML service and the response engine, with shortened evaluation intervals. No alert fired while all endpoints were healthy, and each of the eight Grafana rules fired when its failure was simulated and cleared when the failure ended. Because the intervals were shortened, the run says nothing about alert delays in the cluster, and no times from it are reported. The test did not cover Kubernetes, pod discovery, the real Falco and its metrics endpoint, or the new Falco version with the demonstration scenarios. These gaps were partly closed by the cluster test below.

**Cluster test, 26 December 2026.** The test ran on a new single-node minikube cluster with the versions listed in Section 9.1. Falco was installed with the command shared by `scripts/setup.sh` and the Makefile (Section 5.3), and the IDS chart deployed the ML service and the response engine. Four results follow.

*Deployed model.* The script `tests/e2e/verify_deployed_model.py` sent a sample of 3,267 `KDDTest+` records to the deployed service: all 67 U2R records and 800 of each other class, chosen with a fixed seed. For all 3,267 records the service returned the same label as the saved predictions of the seed 42 run. The largest difference in a class probability was 2.74 × 10⁻⁶. The deployed service is therefore the evaluated seed 42 model.

*Scenarios.* The eight scenarios ran end to end twice. Both runs gave identical results:

| # | Falco alerts | ML label and confidence | Engine decision (dry-run) |
|---|---|---|---|
| 1 | 1 × "Read sensitive file untrusted", WARNING | — | LOG (default action: no policy rule matches) |
| 2 | 3 × "Drop and execute new binary in container", CRITICAL | — | ISOLATE, three times |
| 3 | none | — | none |
| 4 | none (payload posted by the script) | — | KILL |
| 5 | — | `dos`, 0.999996 | ISOLATE |
| 6 | — | `probe`, 0.99994 | LOG |
| 7 | — | `r2l`, 0.99961 | KILL |
| 8 | — | `u2r`, 0.99996 | KILL |

Each run raised the engine's counters by 5 Falco alerts, 4 ML alerts, 9 actions and 0 errors. Before the first run, the counters already stood at 3 Falco alerts and 3 actions; these were the three false alarms described in Section 5.4.

*Monitoring.* Before and after the tests, all scrape targets were up, including the `falco` target found by pod discovery and the `falcosidekick` target. All six Prometheus rules and all eight Grafana rules were inactive, so no rule fired while the system was healthy. Falco's event counter `falcosecurity_scap_n_evts_total` rose throughout: it stood at 57,893 at the first check and at 1,669,137 at the last, which was read from a newer Falco pod after the outage tests had restarted Falco. Falco reported version 0.45.2 and no dropped events (the five-minute rate of `falcosecurity_scap_n_drops_total` was 0 at both checks).

*Outage alerts.* `tests/e2e/observability_outage.sh` stops Falco (by moving its DaemonSet to a node label that no node has) and then Falcosidekick (by scaling it to zero), and polls Prometheus and Grafana every 5 seconds until each alert fires. It then restarts the component and waits until the alert clears. The test passed in three of three runs. The times below are seconds from stopping the component until the alert was seen as firing:

| Alert | Run 1 | Run 2 | Run 3 |
|---|---|---|---|
| Falco Down, Prometheus (`IDSFalcoDown`) | 102 | 77 | 77 |
| Falco Down, Grafana | 113 | 102 | 87 |
| Falcosidekick Down, Prometheus (`IDSFalcosidekickDown`) | 83 | 92 | 77 |
| Falcosidekick Down, Grafana | 129 | 118 | 123 |

After the restart, every alert cleared, the Prometheus alerts 31 to 41 seconds and the Grafana alerts 56 to 62 seconds after the start command. The delays are consistent with the configuration: a 15-second scrape interval, a 1-minute pending period in each rule, and Grafana's 1-minute evaluation interval. They are three runs on one single-node cluster, measured to within the 5-second polling interval, and do not describe other clusters. Run 1 was made before the logging stack was installed, runs 2 and 3 with it running. The other alert rules were not tested in the cluster: the rules for a Falco that receives no events, for the ML service and the response engine, and for high alert rates.

*Logging and deployment observations.* All nine engine decisions of the second scenario run were found in Elasticsearch. Those of the first run were not, because Fluent Bit was started after it and does not read log lines written before it starts. The documents contained each log line only as one unparsed text field, because Fluent Bit's `docker` parser does not fit the containerd log format of this node (Section 8.4). Fields such as `action` can therefore not be filtered in Kibana. On its first start, Logstash's API on port 9600 returned empty replies, so the pod never became ready; a restart fixed this, and the cause is unknown. The Fluent Bit image had to be loaded into the cluster by hand, because its manifest sets `imagePullPolicy: Never`. Finally, the `ids-system` namespace, which the IDS Helm chart created, carried no Pod Security label (Section 10.3).

### 9.5 Latency and Overhead

**ML inference latency** was measured in the cluster test with `tests/e2e/verify_deployed_model.py`, against the deployed seed 42 model. The script sent requests one after another for a fixed time, after five warm-up requests, through a `kubectl port-forward` from the Windows host. It timed each round trip on the client and computed the service's mean inference time from the service's own timer in `/metrics`, which covers preprocessing and the forward pass but not HTTP handling (Section 6.8). Falco, the monitoring stack and the logging stack were not yet installed at that point.

| Endpoint | Requests | Round trip p50 | p95 | p99 | Service time, mean |
|---|---|---|---|---|---|
| `/classify` (one vector) | 833 | 15.2 ms | 35.4 ms | 42.7 ms | 8.0 ms |
| `/classify/batch` (64 vectors) | 40 | 374.0 ms | 429.7 ms | 480.7 ms | 360.2 ms |

These figures are slower than the ones given in earlier drafts of this thesis (a median of 4.2 ms and a 99th percentile of 11.0 ms for single requests). Those figures have no recorded source and were interpolated from the service's coarse latency histogram, so the two sets cannot be compared directly, and they are not reported here. The difference between the round trip and the service time includes HTTP handling and the port-forward, a hop that a client inside the cluster would not have. The cause of the tail latency was not investigated. Even so, a single classification takes well under the 2-second window over which NSL-KDD's time-based features are aggregated, so per-request inference would not be the bottleneck of a live pipeline.

**Batch inference**: The `/classify/batch` endpoint accepts up to 64 vectors. The current implementation preprocesses them together but calls the model separately for each vector. Batching therefore spreads the cost of preprocessing and HTTP handling over the batch, but not the cost of the forward pass. The measurement agrees with this: a batch of 64 took 360.2 ms of service time, about 5.6 ms per vector, compared with 8.0 ms for a single request. Passing the whole batch through the model in one call would be a simple improvement.

**Falco detection delay** was not benchmarked, but the cluster test gives eight observations. For the alerts of scenarios 1 and 2 in both runs, the time from the system call (the event timestamp in Falco's alert) to receipt by the response engine (the engine's log timestamp) was between 1.2 and 58.1 ms. Both timestamps come from the clock of the same node. Eight samples on a single-node test cluster are an observation, not a benchmark. **Falco's overhead** (CPU and memory) was not measured.

**Response engine overhead** was not measured either. The engine exposes alert, action and error counters but no latency metric.

---

## 10. Discussion

### 10.1 Limitations

**Dataset recency and domain mismatch**: NSL-KDD was constructed from 1999-era simulated network traffic in a controlled military LAN environment. Modern container workloads use fundamentally different protocols (HTTP/2, gRPC, mTLS, WebSocket) and exhibit different traffic patterns (high connection rate, small payloads, short durations). Modern attacks exploit container-specific vectors (container escapes, supply-chain compromises, API server abuse) that have no representation in NSL-KDD's 39 attack sub-types. The `EbpfToNslKddMapper` specifies a best-effort translation from kernel events to NSL-KDD features, but it is not connected to live telemetry and its fidelity has not been validated (Section 6.9). This is the single largest limitation of the ML component.

**Weak R2L detection**: The FT-Transformer detects on average only 23.1% of R2L records, and XGBoost 13.2%. Unseen sub-types are missed almost completely, but most of the missed records belong to sub-types that do occur in training (Section 9.2). More training data for the unseen sub-types would therefore solve only part of the problem. The known sub-types would also need more, and more varied, training examples. An unsupervised anomaly detection layer (e.g., an autoencoder trained on normal traffic) could complement the classifier, but whether it would catch these attacks is open, since most missed R2L records resemble normal traffic closely enough to be classified as normal.

**Dry-run mode and untested responses**: All response actions in this thesis ran in dry-run mode (Section 7.6). No NetworkPolicy was created, no pod was deleted and no node was cordoned. The response engine has no automated tests. Its API calls were checked only by reading the code, and that reading found defects that dry-run mode hides:
- the ISOLATE pod selector matches no pod created by a Deployment;
- ISOLATE fails when repeated for the same pod;
- KILL does not use the Eviction API, and a controller recreates the deleted pod;
- CORDON does not drain the node.

These defects are described in Section 7.5. Before automated responses are enabled, the engine needs tests against a real API server (for example with the `envtest` framework or a disposable cluster) and the safeguards listed in Section 10.3.

**eBPF layer not operational**: The custom eBPF probes were never compiled, loaded or run (Section 4). Their compilation failed in the demonstration environment because of a `bpftool` version mismatch. Beyond that, the loader cannot load them: its BCC back-end does not attach the libbpf-style programs, and its libbpf back-end is not implemented. Even if loaded, the probes would not provide what the ML layer needs: the connect probe reads the socket before the kernel fills it in, and nothing captures byte counts or connection termination. In the demonstration, Falco's `modern_ebpf` driver provides kernel-level telemetry for rule-based detection. No component provides connection-level telemetry for the ML layer.

**Repeated runs do not re-trigger Falco alerts**: During repeated test sessions, the same action in a long-lived attacker pod raised a Falco alert the first time but not on later runs. The cause was not established, and two explanations were not separated. One is throttling in the Falco → Falcosidekick output path. The other is the rule semantics: Falco's "Drop and execute new binary in container" rule fires only when the executed file was written after the container started, so a second `apk add curl` in the same pod, with curl already installed, executes no new binary. The demo script therefore recreates the attacker pod before each run (`demo/run_all_scenarios.sh`). For evaluation, this means alert counts depend on container state and must be measured from a fresh container.

**Alerting only partly verified in the cluster**: During the demonstration, the Grafana alert rules could not be evaluated and must have fired permanently, and Prometheus would have loaded none of its own rules, so no failure would have been reported. Both were established afterwards from the configuration and a local reproduction, not observed during the demonstration (Sections 8.1 and 8.3). In the cluster test of December 2026, the corrected alerts for an outage of Falco or Falcosidekick fired and cleared in three of three runs (Section 9.4). The rules for a Falco that receives no events, for the ML service, the response engine and high alert rates were not triggered in the cluster. No rule covers the logging pipeline, and no notification channel is configured.

**Logging pipeline on containerd**: On a node that runs containerd, Fluent Bit's `docker` parser leaves each log line unparsed, so the response engine's decisions reach Elasticsearch but cannot be filtered by field (Section 8.4). In the cluster test, Logstash also needed one restart before it became ready, for an unknown reason (Section 9.4).

**Single-node cluster**: The minikube demo runs on a single node. Multi-node scenarios introduce additional complexity that is not demonstrated: CORDON actions affect global node scheduling; NetworkPolicies must be evaluated per-namespace with potentially different policies; Falco runs as a DaemonSet, so alerts from all nodes converge on the response engine, and running more than one engine replica would require deduplicating actions across replicas; and Prometheus federation or Thanos is required for cluster-wide metrics aggregation.

**Payload-level features**: NSL-KDD's content features (`num_failed_logins`, `root_shell`, `num_root`, `num_file_creations`, …) are derived from the connection payload and from host activity. Connection-level probes cannot observe them, so the `EbpfToNslKddMapper` replaces them with constants (Section 6.9). These are exactly the features that characterise R2L password guessing and U2R attacks, so live detection of these classes would be weaker than the benchmark results suggest.

### 10.2 Threats to Validity

**Internal validity** (whether the observed differences are caused by the models and techniques being compared):
- **Few seeds.** Every configuration was run with five seeds, and R2L recall varies strongly between them (Section 9.3). The ablation intervals are therefore wide, and they are not corrected for multiple comparisons. An effect that was not detected may still exist.
- **Small rare classes.** Validation contains eight U2R records and the test set 67. Early stopping is therefore noisy, and results for U2R are highly uncertain.
- **No hyperparameter search.** All models use fixed hyperparameters. A systematic search could change the ranking of the FT-Transformer and XGBoost.
- **Coupled techniques.** SMOTE changes the class weights (Section 6.4). The 2×2 design separates their main effects, but the interaction is too uncertain to show whether they act independently. The main effects are averages over runs with and without the other technique and do not describe one specific configuration.
- **Preprocessing before the split.** The encoder and scaler are fitted on all of `KDDTrain+`, including the validation records. This may make validation scores slightly optimistic but does not involve the test set.

**External validity** (whether results generalise beyond NSL-KDD and the demo cluster): The macro-F1 and recall figures are specific to NSL-KDD's class distribution and attack composition. On a different dataset (CICIDS-2017, UNSW-NB15), the same architecture with the same techniques might produce different relative rankings. The live system results (classification confidence, response latency) are specific to the minikube single-node environment with simulated traffic; production cluster results would differ based on actual traffic volume, hardware, and Kubernetes version.

**Construct validity** (whether macro-F1 and recall correctly measure the system's security value): Macro-F1 treats all classes equally, which is appropriate for comparing models but does not reflect the asymmetric costs of different misclassification types. A missed U2R attack (false negative) has much greater security impact than a false positive (normal traffic classified as attack). An expected-cost metric that weights errors by their security consequences would better reflect operational value. This is identified as future work.

### 10.3 Security of the IDS Itself

An IDS with automated response is itself a privileged, security-critical system. Anyone who can influence its inputs can make it act. This section analyses the prototype as an attack target. The attacker considered is the one assumed in Section 3.5: code execution inside one container of the cluster, with ordinary network access to other in-cluster Services.

**1. Forged alerts through the unauthenticated webhooks.** This is the most serious weakness. Both webhooks accept any well-formed JSON from any client that can reach the engine's Service. Three facts in the code combine here:
- the engine holds cluster-wide permission to delete pods and create NetworkPolicies (Section 7.7);
- `/webhook/ml` copies the payload's `priority`, `pod_name` and `namespace` fields into the alert;
- policy rules do not check the alert source (Section 7.4).

As a result, a single request such as

```json
POST http://ids-response-engine.ids-system:9000/webhook/ml
{"ml_label": "dos", "priority": "EMERGENCY",
 "pod_name": "<any pod>", "namespace": "kube-system"}
```

matches rule 1 of the default policy and makes the engine delete an arbitrary pod in any namespace, including the IDS's own pods and the cluster's system components. Forged CRITICAL alerts isolate pods in the same way. The webhook thus turns the response engine into a confused deputy: an attacker with a foothold in any pod gains a cluster-wide denial-of-service capability, which the IDS was meant to prevent. Dry-run mode masked this in the demonstration. The following mitigations are needed, roughly in order of importance:
- authenticate both webhooks, with mutual TLS or a shared secret sent as a header (Falcosidekick's webhook output can add custom headers);
- restrict ingress to the engine with a NetworkPolicy that admits only Falcosidekick and the component that forwards ML results;
- bind each policy rule to its alert source, and ignore `priority` on the ML path;
- refuse actions against protected namespaces (`kube-system`, the IDS namespace) and against the IDS's own workloads;
- replace the ClusterRole with namespaced Roles for the namespaces the engine is meant to protect.

**2. Alert flooding and response amplification.** The engine has no rate limiting, no deduplication and no notion of an incident. An attacker who can trigger a rule repeatedly, or who sends forged alerts, generates one API call, one log document and one counter increment per alert. The consequences:
- repeated ISOLATE requests fail with `AlreadyExists` and inflate the error count;
- the Grafana "Sustained High Alert Rate" rule (more than 0.05 alerts per second over five minutes) fires and stays firing while the flood lasts, so it cannot draw attention to real alerts within the flood. In the demonstration, this rule could not be evaluated and must have fired permanently anyway, because of the configuration error described in Section 8.3;
- the Elasticsearch volume grows without bound.

A flood also gives the attacker cover, because an analyst facing hundreds of identical alerts is unlikely to notice a single different one. Deleting a pod owned by a controller, finally, only causes it to be recreated. An attacker who controls the trigger can therefore make the engine kill and restart a workload repeatedly.

**3. Evasion of Falco.** Most custom rules identify tools by process name (`proc.name`), and several exempt processes by name (`falco`, `prometheus`, `strace`, `gdb`, …). Copying a binary under a different name, or under an exempted one, evades these rules. Rule 5 is ineffective in its current form (Section 5.2), and rule 2 applies only to privileged containers. More generally, Falco can drop kernel events under load. The deployment's `syscall_event_drops` setting logs and alerts on drops, but does not prevent them. Operations performed through interfaces that bypass the monitored system calls can also escape detection; I/O submitted through `io_uring` is an example: in April 2025, a proof-of-concept rootkit that works only through `io_uring` was reported to go undetected by Falco and by Tetragon's sample policies, because they rely on system-call hooks [Schendel, 2025]. Sysdig responded with a Falco rule for `io_uring` setup and announced native visibility of `io_uring` operations [Clark, 2025]. Whether the Falco version deployed here detects such activity was not tested. Finally, an attacker who gains root on a node can stop or blind Falco on that node. During the demonstration, the monitoring stack had no alert for a Falco or Falcosidekick outage, and its alert rules did not work at all (Section 8.3), so *no Falco alerts* was indistinguishable from *no attacks*. The corrected configuration adds rules for a Falco or Falcosidekick outage and for a Falco that receives no kernel events. In the cluster test, the alerts for an outage of Falco and of Falcosidekick fired within 77 to 129 seconds in three of three runs; the rule for a Falco that receives no events was not triggered there (Section 9.4). An attacker with root on the node could still disable Falco's rules while leaving its process and metrics intact.

**4. Adversarial machine learning.** The ML path is exposed in three ways.
- **Evasion.** An attacker who controls their own traffic controls most of the features the mapper would observe: duration, byte counts, destination port and therefore `service`, and connection timing. They can shape that traffic to be classified as `normal`. Evasion attacks on machine learning classifiers are well studied [Biggio & Roli, 2018]. Pierazzi et al. [2020] formalise evasion in the problem space, where the attacker must change real objects rather than feature vectors, and Apruzzese et al. [2022] analyse which evasion attacks against network intrusion detectors are realistic for an attacker.
- **Probing and model extraction.** The inference API is unauthenticated, so any client in the cluster can query `/classify` without limit. It can use the answers to search for evasive inputs or to approximate the model.
- **Resource exhaustion.** The same open API allows a client to exhaust the service's CPU with batch requests.

Data poisoning is not a concern for the current offline training on NSL-KDD. It would become one if the model were retrained on traffic observed in the cluster. Arp et al. [2022] count an inappropriate threat model, one that ignores attacks on the learning system itself such as poisoning and evasion, among ten common pitfalls of machine learning in security.

**5. Hardening of the supporting stack.** The demonstration deployment has the following weaknesses:
- Elasticsearch runs with security disabled;
- Grafana has a fixed admin password (`ids-admin`) set as a plain environment variable in its manifest, and anonymous access is enabled;
- traffic between the IDS components is unencrypted;
- Kubernetes does not block privileged pods in the `ids-system` namespace. Falco needs privileged pods and shares this namespace with the other components, so `k8s/manifests/namespace.yaml` enforces only the `privileged` Pod Security Standard and merely warns and audits against `restricted`. Anyone who can create pods in the namespace can therefore start a privileged pod and take over the node. This is acceptable only for a test cluster. The committed version of the manifest enforced `restricted`, which, judging from the manifests, would have rejected Falco and also the other components, since none of them sets a seccomp profile or drops all capabilities. This was not tested. According to the deployment notes, the demonstration cluster's namespace was created by the IDS Helm chart, whose namespace template sets no Pod Security label, and not from `namespace.yaml`; the namespace's labels were not checked. In the cluster test of December 2026, the namespace created by the chart carried no Pod Security label.

A production deployment would need Kubernetes Secrets (or an external secret store), Elasticsearch authentication with TLS, Grafana without anonymous access, and mTLS between the components. Falco would run in a namespace of its own, and the other components would be hardened to meet the `restricted` standard (a seccomp profile, all capabilities dropped), so that `restricted` could be enforced on `ids-system`. Kubernetes audit logging of the engine's service account would record every action the IDS takes.

None of these weaknesses was exploited or measured in this work. They follow from the code and the deployment manifests. Weaknesses 1 and 2 are design defects, not missing hardening, and they must be fixed before automated responses can be enabled outside dry-run mode.

### 10.4 Comparison with Related Systems

**Commercial tools** (for example Aqua Security, Sysdig Secure and Prisma Cloud): These are closed-source, so their detection models cannot be inspected, retrained or evaluated on an open benchmark. The source code of this thesis's system, including the training and evaluation scripts (`ml/training/experiments.py` and `make_tables.py`), is kept in the project's Git repository and can be rerun with the five seeds. At the time of writing, this version of the code has not yet been published. It was not compared with any commercial product.

**Academic NIDS papers**: Much of the ML-based NIDS literature evaluates classifiers offline on benchmark datasets, a practice that Arp et al. [2022] list as the pitfall of lab-only evaluation. The classifier of this thesis is also evaluated only offline, on NSL-KDD. Its contribution over this literature is therefore not a live evaluation but the deployment around the classifier: an inference service in a Kubernetes cluster whose predictions the demonstration scripts forward to a response engine. Its evaluation protocol, with test sets kept out of all training decisions, five seeds and paired tests, also avoids the data-snooping pitfall that Arp et al. describe.

**Container anomaly detection research**: KubAnomaly [Tien et al., 2019] applies neural-network classifiers to system-call, I/O and network data collected from containers in Kubernetes. It observes the containers directly, whereas the classifier of this thesis was trained on NSL-KDD connection features and has not yet received live input (Section 6.9). The contributions of this thesis lie elsewhere: the response path and the multi-seed evaluation of imbalance handling.

**Falco alone**: Falco provides rule-based detection over kernel events. The ML layer is intended to complement it with network-level detection for traffic that matches no rule. In the current prototype, however, the ML layer receives no live traffic (Section 6.9), so this complementary coverage is a design goal that was not demonstrated.

**Tracee, Tetragon and KubeArmor**: Tracee [Aqua Security, n.d.] is an eBPF-based runtime security and forensics tool. Tetragon [Cilium, n.d.] combines eBPF-based observability with enforcement inside the kernel, for example by terminating the offending process. KubeArmor [KubeArmor, n.d.] restricts workloads through Linux security modules. None of them includes a supervised network-traffic classifier. The response engine of this thesis acts at a different level: it responds through the Kubernetes API (NetworkPolicy, pod deletion) rather than inside the kernel, which is slower and coarser but works without kernel enforcement features.

**NeuVector and Kubescape**: Both are open-source and learn the normal behaviour of workloads. NeuVector learns allowed network connections and processes and can block deviations [NeuVector, n.d.], and Kubescape's node agent raises alerts when behaviour departs from a learned application profile [Kubescape, n.d.]. They learn a baseline for each workload, whereas this thesis trains a supervised classifier on labelled attack data. Both approaches have their own weaknesses: a learned baseline flags any unfamiliar behaviour, and a supervised classifier can only recognise attack types similar to those in its training data.

---

## 11. Conclusion and Future Work

### 11.1 Conclusion

This thesis presented the design, implementation, and evaluation of a five-layer runtime Intrusion Detection and Response System for Kubernetes. Open-source tools already provide rule-based detection (Falco), in-kernel enforcement (Tetragon, KubeArmor) and learned behaviour baselines (NeuVector, Kubescape), with automated blocking in NeuVector (Sections 2.6 and 10.4). The system of this thesis adds a supervised network-traffic classifier with an open training pipeline, connected to rule-based detection, a Kubernetes-native response engine and standard monitoring tools. Its Layers 2 to 5 are deployed with Helm charts and Kubernetes manifests in a single-node minikube cluster; Layer 1 is a design prototype.

The architecture is guided by four principles — cloud-native integration, defence in depth, observability by design, and graduated response — and realises them through five layers: a design prototype of custom eBPF probes for kernel telemetry, Falco for behavioural rule-based detection, an FT-Transformer ML classifier for network traffic classification, a Go response engine for Kubernetes-native response (tested in dry-run mode), and an ELK + Prometheus/Grafana observability stack. Objective 5 is met only in part. Metrics and logs are collected, but the alert rules did not work during the demonstration. In a later single-node test cluster, the corrected rules raised and cleared alerts for outages of Falco and of Falcosidekick in three of three runs, so the objective is met for these two components in that cluster. It is not met for the logging stack, which has no availability alerts and whose log lines were left unparsed on containerd, nor for notifications, which are not configured, and the other six rules were not triggered in the cluster (Sections 8.3, 8.4 and 9.4).

The three research questions from Section 1.3 can be answered as follows.

**RQ1 (model choice): no, not compared with XGBoost; yes, compared with Random Forest.** Under a leak-free, multi-seed protocol, no significant macro-F1 difference was detected between the FT-Transformer (0.613 ± 0.012) and XGBoost (0.628 ± 0.006). The FT-Transformer was significantly better than Random Forest (0.513 ± 0.010) in every seed. Compared with XGBoost, it showed higher recall on DoS and, unevenly across seeds, on R2L, but lower recall on Probe, more false alarms and a far higher training cost. No difference in U2R recall was detected. On this benchmark there is therefore no reason to prefer it for overall detection quality. It is an alternative with a different error profile, and its value depends on the relative cost of missed attacks and false alarms.

**RQ2 (class imbalance): class weights helped, no clear effect of SMOTE was detected, and threshold tuning changed nothing.** In the 2×2 ablation over five seeds, class weights had a positive main effect in every seed, on average +0.043 macro-F1, +8.0 percentage points of R2L recall and +11.3 points of U2R recall. The U2R result is borderline and rests on only 67 test records. For SMOTE, all intervals contain zero, which does not prove that it has no effect. Whether the two techniques interact could not be determined. Threshold tuning, examined only on the full configuration, left every prediction unchanged. The evidence comes from five seeds on one dataset, and the intervals are not corrected for multiple comparisons. None of the techniques solved the underlying problem: the full configuration still detects only 23.1% of R2L records on average.

**RQ3 (system integration): partially.** The components could be combined into a prototype in a single-node minikube cluster, and the path from a Falco detection to a response decision works. Falco's default rules detected two live container actions (a read of `/etc/shadow` and the execution of a newly installed binary), and the alerts reached the response engine through Falcosidekick. A third action, a shell started with `kubectl exec`, was not detected. The ML service classified hand-built feature vectors, and the demonstration scripts forwarded its predictions to the response engine. In every scenario that produced an alert, the response engine selected the action that its policy prescribes, or its default action where no rule matched, and logged it in dry-run mode. In a later cluster test, all eight scenarios ran end to end twice with the seed 42 model, with identical results (Section 9.4). Prometheus and Grafana provide real-time metrics, and Fluent Bit with the ELK stack aggregates and indexes the logs. The Grafana alert rules, however, did not work during the demonstration: because of a configuration error, all five could not be evaluated and must have fired permanently, as established afterwards from the configuration and a local reproduction (Section 8.3). In the later cluster test, the corrected alerts for an outage of Falco and of Falcosidekick worked; the other corrected rules were not triggered there.

Four gaps separate this prototype from automated response to live traffic:
- **No live input to the ML layer.** The custom eBPF probes never ran, the feature mapper is not connected, and no component forwards predictions to the response engine. Even with these parts in place, 18 of the 41 features would be constants (Section 6.9).
- **Untested responses.** No action was executed against the Kubernetes API, and reading the code revealed defects that dry-run mode hides (Section 7.5).
- **Unauthenticated webhooks.** Any pod that can reach the response engine could trigger its actions with a forged alert (Section 10.3).
- **Unevaluated detection rules.** The custom Falco rules were not loaded, and neither their coverage nor their false-positive rate was measured (Section 5.4).

The first gap is missing functionality. The second and third must be closed before automated response is enabled at all, and the fourth before the custom rules can be relied on. The work therefore demonstrates that the layers can be integrated, not that the system protects a cluster.

### 11.2 Future Work

**1. Making Layer 1 operational and closing the live ML loop**: Implement a libbpf loader and compile the probes on a native Linux host or with a current `bpftool`. Fix the connect probe by reading the socket in a kretprobe, and add connection-lifetime tracking through the `sock:inet_sock_set_state` tracepoint, following BCC's `tcplife`, to obtain duration, byte counts and termination state. Apply the syscall filter in the kernel, resolve cgroup IDs to pods, and connect the loader's output to the `EbpfToNslKddMapper`. Add a component that forwards anomalous predictions to the response engine, which only the demonstration scripts do at present. Then measure the training/serving skew on labelled live traffic. This would close the gap between training on NSL-KDD's simulated 1999-era traffic and deployment on modern container flows.

**2. Modern dataset retraining**: Retrain the classifier on CICIDS-2017, UNSW-NB15, or CICIDS-2018, which include modern attack types (web application attacks, cryptomining, IoT botnet, API abuse) more representative of container workloads. The FT-Transformer architecture requires no changes; only the feature preprocessing pipeline needs to be adapted to the new dataset's feature schema.

**3. Unsupervised anomaly detection layer**: Add an autoencoder trained on normal traffic as a complementary detection layer. Attack types that the supervised classifier has never seen could then be flagged if they produce a high reconstruction error. Whether this works for R2L, where most missed records are classified as normal, would have to be tested. The two classifiers' outputs could be combined through an ensemble policy in the response engine.

**4. Federated learning for multi-tenant clusters**: In multi-tenant Kubernetes clusters (e.g., a cloud provider offering managed Kubernetes to multiple customers), individual tenants cannot share raw traffic logs due to privacy concerns. Federated learning would allow each tenant to train a local model update on their own traffic, with a central aggregator combining updates (via FedAvg or similar) without accessing raw data. This could improve model quality by pooling experience across tenants while maintaining data isolation.

**5. LLM-assisted rule generation**: Large language models could be used to automatically generate Falco rules from natural-language threat descriptions (e.g., "a container that reads SSH private keys and then establishes an outbound connection") or from observed attack patterns in the Kibana/Elasticsearch attack log. This would reduce the manual effort required to maintain the Falco rule set as new attack techniques emerge.

**6. Production hardening and multi-node support**: Authenticate the response engine's webhooks and restrict access to them with a NetworkPolicy. Bind policy rules to their alert source, and add deduplication and rate limiting. Fix the ISOLATE pod selector and the KILL semantics, and test the engine against a real API server (Sections 7.5 and 10.3). Implement mTLS for all inter-service communication using cert-manager, rotate credentials via Kubernetes Secrets, enable Elasticsearch X-Pack security, scope response engine RBAC to the minimum necessary set, add an exclusion list to prevent the response engine from targeting IDS pods, and extend the deployment to a multi-node cluster with Thanos for federated Prometheus metrics. Extend the outage test `tests/e2e/observability_outage.sh` to the remaining alert rules (a Falco that receives no events, the ML service, the response engine and high alert rates), parse containerd logs in Fluent Bit with its `cri` parser, add availability alerts for Elasticsearch, Logstash, Kibana and Fluent Bit, and configure and test a notification channel.

**7. Loading and evaluating the custom Falco rules**: Load `custom_rules.yaml` into the Falco deployment through the chart's `customRules` value, and keep a single copy of the rules in the repository. Fix the defects identified in Section 5.2, most importantly the source-port condition of rule 5. Then evaluate each rule with a minimal reproducing action, measure its false-positive rate on a representative benign workload, and measure the latency from system call to webhook delivery.

---

## 12. References

Anderson, J. P. (1980). *Computer security threat monitoring and surveillance* [Technical report]. James P. Anderson Co., Fort Washington, PA.

Apruzzese, G., Andreolini, M., Ferretti, L., Marchetti, M., & Colajanni, M. (2022). Modeling realistic adversarial attacks against network intrusion detection systems. *Digital Threats: Research and Practice*, 3(3), Article 31.

Aqua Security. (n.d.). *Tracee* [Computer software]. GitHub. Retrieved December 26, 2026, from https://github.com/aquasecurity/tracee

Arp, D., Quiring, E., Pendlebury, F., Warnecke, A., Pierazzi, F., Wressnegger, C., Cavallaro, L., & Rieck, K. (2022). Dos and don'ts of machine learning in computer security. In *Proceedings of the 31st USENIX Security Symposium* (pp. 3971–3988). USENIX Association.

Axelsson, S. (2000). The base-rate fallacy and the difficulty of intrusion detection. *ACM Transactions on Information and System Security*, 3(3), 186–205. https://doi.org/10.1145/357830.357849

Batista, G. E. A. P. A., Prati, R. C., & Monard, M. C. (2004). A study of the behavior of several methods for balancing machine learning training data. *ACM SIGKDD Explorations Newsletter*, 6(1), 20–29. https://doi.org/10.1145/1007730.1007735

Biggio, B., & Roli, F. (2018). Wild patterns: Ten years after the rise of adversarial machine learning. *Pattern Recognition*, 84, 317–331. https://doi.org/10.1016/j.patcog.2018.07.023

Breiman, L. (2001). Random forests. *Machine Learning*, 45(1), 5–32. https://doi.org/10.1023/A:1010933404324

Chawla, N. V., Bowyer, K. W., Hall, L. O., & Kegelmeyer, W. P. (2002). SMOTE: Synthetic minority over-sampling technique. *Journal of Artificial Intelligence Research*, 16, 321–357. https://doi.org/10.1613/jair.953

Chen, T., & Guestrin, C. (2016). XGBoost: A scalable tree boosting system. In *Proceedings of the 22nd ACM SIGKDD International Conference on Knowledge Discovery and Data Mining* (pp. 785–794). ACM. https://doi.org/10.1145/2939672.2939785

Cilium. (n.d.). *Tetragon* [Computer software]. GitHub. Retrieved December 26, 2026, from https://github.com/cilium/tetragon. Enforcement modes described at https://tetragon.cilium.io/docs/concepts/enforcement/

Clark, M. (2025, April 25). *Detecting and mitigating io_uring abuse for malware evasion*. Sysdig. https://www.sysdig.com/blog/detecting-and-mitigating-io-uring-abuse-for-malware-evasion

CNCF. (2024, February 29). *Cloud Native Computing Foundation announces Falco graduation* [Press release]. https://www.cncf.io/announcements/2024/02/29/cloud-native-computing-foundation-announces-falco-graduation/

CNCF. (2025, April 1). *CNCF research reveals how cloud native technology is reshaping global business and innovation* [Press release on the CNCF annual survey 2024]. https://www.cncf.io/announcements/2025/04/01/cncf-research-reveals-how-cloud-native-technology-is-reshaping-global-business-and-innovation/. Full report: *Cloud Native 2024: Approaching a decade of code, cloud, and change*, https://www.cncf.io/reports/cncf-annual-survey-2024/

Cortes, C., & Vapnik, V. (1995). Support-vector networks. *Machine Learning*, 20(3), 273–297. https://doi.org/10.1007/BF00994018

Denning, D. E. (1987). An intrusion-detection model. *IEEE Transactions on Software Engineering*, SE-13(2), 222–232. https://doi.org/10.1109/TSE.1987.232894

Efron, B., & Tibshirani, R. J. (1993). *An introduction to the bootstrap* (Monographs on Statistics and Applied Probability, Vol. 57). Chapman & Hall.

Elkan, C. (2001). The foundations of cost-sensitive learning. In *Proceedings of the 17th International Joint Conference on Artificial Intelligence (IJCAI-01)* (pp. 973–977).

Engelen, G., Rimmer, V., & Joosen, W. (2021). Troubleshooting an intrusion detection dataset: The CICIDS2017 case study. In *2021 IEEE Security and Privacy Workshops (SPW)* (pp. 7–12). IEEE. https://doi.org/10.1109/SPW53761.2021.00009

Falco Project. (n.d.-a). *Falco* [Computer software]. GitHub. Retrieved December 26, 2026, from https://github.com/falcosecurity/falco

Falco Project. (n.d.-b). *Kernel events* [Documentation]. Retrieved December 26, 2026, from https://falco.org/docs/concepts/event-sources/kernel/

Falco Project. (n.d.-c). *Falcosidekick* [Computer software]. GitHub. Retrieved December 26, 2026, from https://github.com/falcosecurity/falcosidekick

Falco Project. (n.d.-d). *Falco releases* [Release notes; 0.44.0: "drop legacy BPF probe", #3796]. GitHub. Retrieved December 26, 2026, from https://github.com/falcosecurity/falco/releases

Falco Project. (n.d.-e). *falco Helm chart, version 9.2.2* [Chart.yaml: appVersion 0.45.2]. GitHub. Retrieved December 26, 2026, from https://github.com/falcosecurity/charts/blob/falco-9.2.2/charts/falco/Chart.yaml

Falco Project. (2026). *fix(metrics): Snapshot inspector metrics on event thread* (Pull request #4022; merged October 12, 2026, released in Falco 0.45.1) [Computer software]. GitHub. https://github.com/falcosecurity/falco/pull/4022

Gorishniy, Y., Rubachev, I., Khrulkov, V., & Babenko, A. (2021). Revisiting deep learning models for tabular data. In *Advances in Neural Information Processing Systems 34* (pp. 18932–18943).

Han, H., Wang, W.-Y., & Mao, B.-H. (2005). Borderline-SMOTE: A new over-sampling method in imbalanced data sets learning. In *Advances in Intelligent Computing (ICIC 2005)*, Lecture Notes in Computer Science, Vol. 3644 (pp. 878–887). Springer. https://doi.org/10.1007/11538059_91

He, H., Bai, Y., Garcia, E. A., & Li, S. (2008). ADASYN: Adaptive synthetic sampling approach for imbalanced learning. In *2008 IEEE International Joint Conference on Neural Networks* (pp. 1322–1328). IEEE. https://doi.org/10.1109/IJCNN.2008.4633969

Høiland-Jørgensen, T., Brouer, J. D., Borkmann, D., Fastabend, J., Herbert, T., Ahern, D., & Miller, D. (2018). The eXpress data path: Fast programmable packet processing in the operating system kernel. In *Proceedings of the 14th International Conference on emerging Networking EXperiments and Technologies (CoNEXT '18)* (pp. 54–66). ACM. https://doi.org/10.1145/3281411.3281443

Khraisat, A., Gondal, I., Vamplew, P., & Kamruzzaman, J. (2019). Survey of intrusion detection systems: Techniques, datasets and challenges. *Cybersecurity*, 2, Article 20. https://doi.org/10.1186/s42400-019-0038-7

KubeArmor. (n.d.). *KubeArmor* [Computer software]. GitHub. Retrieved December 26, 2026, from https://github.com/kubearmor/KubeArmor

Kubernetes. (n.d.). *Pod security policies* [Documentation]. Retrieved December 26, 2026, from https://kubernetes.io/docs/concepts/security/pod-security-policy/

Kubernetes Authors. (n.d.). *minikube releases* [Release notes; v1.32.0, 2023-11-08: default and newest Kubernetes v1.28.3; v1.38.1, 2026-02-19: support for Kubernetes v1.35.1]. GitHub. Retrieved December 26, 2026, from https://github.com/kubernetes/minikube/releases

Kubescape. (n.d.). *Kubescape node agent* [Computer software]. GitHub. Retrieved December 26, 2026, from https://github.com/kubescape/node-agent

Linux kernel documentation. (n.d.). *sysfs-kernel-btf* [ABI documentation]. Retrieved December 26, 2026, from https://kernel.org/doc/Documentation/ABI/testing/sysfs-kernel-btf

Linux man-pages. (n.d.). *bpf(2): Linux manual page*. Retrieved December 26, 2026, from https://man7.org/linux/man-pages/man2/bpf.2.html

Lippmann, R. P., Fried, D. J., Graf, I., Haines, J. W., Kendall, K. R., McClung, D., Weber, D., Webster, S. E., Wyschogrod, D., Cunningham, R. K., & Zissman, M. A. (2000a). Evaluating intrusion detection systems: The 1998 DARPA off-line intrusion detection evaluation. In *Proceedings of the 2000 DARPA Information Survivability Conference and Exposition (DISCEX)*, Vol. 2 (pp. 12–26). IEEE Computer Society Press.

Lippmann, R., Haines, J. W., Fried, D. J., Korba, J., & Das, K. (2000b). The 1999 DARPA off-line intrusion detection evaluation. *Computer Networks*, 34(4), 579–595.

Loshchilov, I., & Hutter, F. (2019). Decoupled weight decay regularization. In *International Conference on Learning Representations (ICLR 2019)*. arXiv:1711.05101. https://arxiv.org/abs/1711.05101

McHugh, J. (2000). Testing intrusion detection systems: A critique of the 1998 and 1999 DARPA intrusion detection system evaluations as performed by Lincoln Laboratory. *ACM Transactions on Information and System Security*, 3(4), 262–294. https://doi.org/10.1145/382912.382923

McNemar, Q. (1947). Note on the sampling error of the difference between correlated proportions or percentages. *Psychometrika*, 12(2), 153–157. https://doi.org/10.1007/BF02295996

Mirsky, Y., Doitshman, T., Elovici, Y., & Shabtai, A. (2018). Kitsune: An ensemble of autoencoders for online network intrusion detection. In *Proceedings of the Network and Distributed System Security Symposium (NDSS 2018)*. https://doi.org/10.14722/ndss.2018.23204

Moustafa, N., & Slay, J. (2015). UNSW-NB15: A comprehensive data set for network intrusion detection systems (UNSW-NB15 network data set). In *2015 Military Communications and Information Systems Conference (MilCIS)* (pp. 1–6). IEEE.

Nakryiko, A. (2020). *BPF CO-RE (Compile Once – Run Everywhere)*. Retrieved December 26, 2026, from https://nakryiko.com/posts/bpf-portability-and-co-re/

NeuVector. (n.d.). *Modes: Discover, Monitor, Protect* [Documentation]. Retrieved December 26, 2026, from https://open-docs.neuvector.com/policy/modes. Source code: https://github.com/neuvector/neuvector

Pierazzi, F., Pendlebury, F., Cortellazzi, J., & Cavallaro, L. (2020). Intriguing properties of adversarial ML attacks in the problem space. In *2020 IEEE Symposium on Security and Privacy* (pp. 1332–1349). IEEE. https://doi.org/10.1109/SP40000.2020.00073

Rybczyńska, M. (2019, July 31). Bounded loops in BPF for the 5.3 kernel. *LWN.net*. https://lwn.net/Articles/794934/

Schendel, A. (2025, April 24). *io_uring is back, this time as a rootkit*. ARMO. https://www.armosec.io/blog/io_uring-rootkit-bypasses-linux-security/

Sharafaldin, I., Habibi Lashkari, A., & Ghorbani, A. A. (2018). Toward generating a new intrusion detection dataset and intrusion traffic characterization. In *Proceedings of the 4th International Conference on Information Systems Security and Privacy (ICISSP)* (pp. 108–116). SciTePress. https://doi.org/10.5220/0006639801080116

Smith, L. N., & Topin, N. (2019). Super-convergence: Very fast training of neural networks using large learning rates. In *Artificial Intelligence and Machine Learning for Multi-Domain Operations Applications*, Proc. SPIE 11006, 1100612. https://doi.org/10.1117/12.2520589

Tavallaee, M., Bagheri, E., Lu, W., & Ghorbani, A. A. (2009). A detailed analysis of the KDD CUP 99 data set. In *2009 IEEE Symposium on Computational Intelligence for Security and Defense Applications (CISDA)* (pp. 1–6). IEEE. https://doi.org/10.1109/CISDA.2009.5356528

Tien, C.-W., Huang, T.-Y., Tien, C.-W., Huang, T.-C., & Kuo, S.-Y. (2019). KubAnomaly: Anomaly detection for the Docker orchestration platform with neural network approaches. *Engineering Reports*, *1*(5), Article e12080. https://doi.org/10.1002/eng2.12080

---

## Appendix A: Falco Rule Listing

This appendix reproduces the custom rule file `falco/rules/custom_rules.yaml` in full, without its header comment. The conditions use the macros `spawned_process`, `open_read`, `open_write` and `outbound` from Falco's default rule file, which must be loaded first (Section 5.1). Section 5.4 explains that these rules were not loaded in the demonstration cluster.

```yaml
# ------------------------------------------------------------
# Macros (reusable predicates)
# ------------------------------------------------------------

- macro: container
  condition: container.id != host

- macro: sensitive_files
  condition: >
    fd.name startswith /etc/shadow or
    fd.name startswith /etc/passwd or
    fd.name startswith /root/.ssh or
    fd.name startswith /proc/1/mem or
    fd.name startswith /var/run/docker.sock or
    fd.name startswith /run/containerd/containerd.sock

- macro: privileged_container
  condition: container.privileged = true

- macro: shell_binaries
  condition: >
    proc.name in (bash, sh, zsh, dash, fish, ksh,
                  tcsh, ash, rbash, busybox)

- macro: package_managers
  condition: >
    proc.name in (apt, apt-get, yum, dnf, apk,
                  pip, pip3, npm, gem, cargo)

- macro: network_tool
  condition: >
    proc.name in (nmap, nc, netcat, ncat, curl, wget,
                  masscan, socat, ssh, scp, rsync)

- macro: known_safe_containers
  condition: >
    container.image.repository in (
      "gcr.io/google_containers/pause",
      "k8s.gcr.io/pause"
    )

# ------------------------------------------------------------
# Lists
# ------------------------------------------------------------

- list: high_risk_syscalls
  items: [ptrace, process_vm_readv, process_vm_writev, unshare,
          setns, keyctl, add_key, request_key]

- list: mining_keywords
  items: [xmrig, minerd, cpuminer, ethminer, claymore,
          monero, stratum+tcp, stratum+ssl]

# ------------------------------------------------------------
# RULE 1: Shell Spawned in Container
# Detects: attacker gaining interactive shell access
# ------------------------------------------------------------

- rule: Shell Spawned in Container
  desc: >
    A shell binary was spawned inside a container. This is suspicious
    in production workloads that should not require interactive shells.
  condition: >
    spawned_process
    and container
    and shell_binaries
    and not proc.pname in (entrypoint, init, tini, s6-svscan)
  output: >
    Shell spawned in container
    (pod=%k8s.pod.name ns=%k8s.ns.name image=%container.image.repository
     shell=%proc.name pid=%proc.pid parent=%proc.pname cmdline=%proc.cmdline)
  priority: WARNING
  tags: [shell, container, T1059.004]

# ------------------------------------------------------------
# RULE 2: Privileged Container Executing Network Tool
# Detects: lateral movement / reconnaissance from privileged pod
# ------------------------------------------------------------

- rule: Privileged Container Running Network Scanner
  desc: >
    A network scanning or tunneling tool was executed inside a privileged
    container, which may indicate lateral movement or reconnaissance.
  condition: >
    spawned_process
    and container
    and privileged_container
    and network_tool
  output: >
    Network tool in privileged container
    (pod=%k8s.pod.name ns=%k8s.ns.name image=%container.image.repository
     tool=%proc.name cmdline=%proc.cmdline user=%user.name)
  priority: CRITICAL
  tags: [network, privileged, lateral-movement, T1046]

# ------------------------------------------------------------
# RULE 3: Access to Sensitive Host Files
# Detects: container escape / credential theft
# ------------------------------------------------------------

- rule: Read Sensitive File Untrusted
  desc: >
    A process inside a container is reading sensitive host files such as
    /etc/shadow, /proc/1/mem, or the Docker socket. Indicates escape attempt.
  condition: >
    open_read
    and container
    and sensitive_files
    and not proc.name in (falco, falcosidekick)
  output: >
    Sensitive file read in container
    (pod=%k8s.pod.name ns=%k8s.ns.name file=%fd.name
     proc=%proc.name cmdline=%proc.cmdline user=%user.name)
  priority: CRITICAL
  tags: [file-access, container-escape, T1552.004]

# ------------------------------------------------------------
# RULE 4: Container Escape via /proc/1/mem Write
# Detects: direct memory write for privilege escalation
# ------------------------------------------------------------

- rule: Write to /proc/1/mem
  desc: >
    A process is attempting to write to /proc/1/mem, a classic container
    escape technique that overwrites init process memory.
  condition: >
    open_write
    and fd.name = /proc/1/mem
  output: >
    Write attempt to /proc/1/mem detected
    (pod=%k8s.pod.name ns=%k8s.ns.name
     proc=%proc.name pid=%proc.pid user=%user.name)
  priority: EMERGENCY
  tags: [container-escape, memory-write, T1611]

# ------------------------------------------------------------
# RULE 5: Unexpected outbound connection on high port
# Detects: reverse shell / C2 callback
# ------------------------------------------------------------

- rule: Unexpected Outbound Connection (Reverse Shell Indicator)
  desc: >
    A process inside a container is establishing a new outbound TCP connection
    to an unusual destination port. May indicate reverse shell or C2 beacon.
  condition: >
    outbound
    and container
    and fd.sport > 1024
    and not (proc.name in (curl, wget) and fd.dport in (80, 443))
    and not proc.name in (prometheus, node_exporter, falco)
  output: >
    Unexpected outbound connection from container
    (pod=%k8s.pod.name ns=%k8s.ns.name proc=%proc.name
     src=%fd.cip:%fd.sport dst=%fd.sip:%fd.dport)
  priority: WARNING
  tags: [network, reverse-shell, c2, T1071]

# ------------------------------------------------------------
# RULE 6: Crypto-mining Process Detected
# Detects: resource abuse / cryptojacking
# ------------------------------------------------------------

- rule: Crypto Mining Activity Detected
  desc: >
    A process name or command-line argument matches known crypto-mining
    tools or pool connection strings.
  condition: >
    spawned_process
    and (
      proc.name in (mining_keywords)
      or proc.cmdline contains "stratum+"
      or proc.cmdline contains "--donate-level"
    )
  output: >
    Crypto mining detected
    (pod=%k8s.pod.name ns=%k8s.ns.name proc=%proc.name
     cmdline=%proc.cmdline container=%container.id)
  priority: ALERT
  tags: [cryptomining, resource-abuse, T1496]

# ------------------------------------------------------------
# RULE 7: Package Manager Execution in Container
# Detects: runtime software installation (supply chain risk)
# ------------------------------------------------------------

- rule: Package Manager Executed in Running Container
  desc: >
    A package manager was executed inside a running container.
    Production images should be immutable; this indicates a backdoor
    installation or supply-chain attack.
  condition: >
    spawned_process
    and container
    and package_managers
  output: >
    Package manager executed in container
    (pod=%k8s.pod.name ns=%k8s.ns.name image=%container.image.repository
     manager=%proc.name cmdline=%proc.cmdline)
  priority: ERROR
  tags: [package-manager, supply-chain, T1072]

# ------------------------------------------------------------
# RULE 8: Ptrace Anti-Debug / Injection
# Detects: ptrace-based process injection or debugging
# ------------------------------------------------------------

- rule: Ptrace Used in Container
  desc: >
    The ptrace syscall was invoked inside a container. Legitimate use is
    rare in production; this may indicate process injection or debugging.
  condition: >
    syscall.type = ptrace
    and container
    and not proc.name in (strace, gdb, lldb)
  output: >
    ptrace in container
    (pod=%k8s.pod.name ns=%k8s.ns.name proc=%proc.name
     pid=%proc.pid target_pid=%evt.arg.pid)
  priority: CRITICAL
  tags: [ptrace, injection, T1055]
```

---

## Appendix B: Model Hyperparameters

Configuration of the full FT-Transformer in the experiments of Section 9 (`ml/training/config.yaml`):

| Parameter | Value | Notes |
|---|---|---|
| `d_token` | 192 | Token dimension |
| `n_blocks` | 3 | Transformer blocks |
| `n_heads` | 8 | Attention heads (24 dimensions per head) |
| `ffn_factor` | 1.333 | Feed-forward hidden size: int(192 × 1.333) = 255 |
| `dropout` | 0.1 | Feed-forward network only |
| Input features | 41 | 38 numerical, 3 categorical |
| Classes | 5 | normal, dos, probe, r2l, u2r |
| `epochs` | 30 | Upper bound |
| `patience` | 5 | Early stopping on validation macro-F1 |
| `batch_size` | 512 | |
| `lr` | 1e-3 | Maximum of the one-cycle schedule (10% warm-up) |
| `weight_decay` | 1e-5 | AdamW |
| Gradient clipping | 1.0 | Maximum norm |
| `val_frac` | 0.15 | Stratified validation split of `KDDTrain+` |
| `smote_max_per_class` | 10,000 | Classes below this size are raised to it (k = 5) |
| Threshold grid | 0.05–0.50 | Step 0.05; R2L and U2R only; F2 score on validation data |
| Seeds | 42–46 | All models and ablation variants |

**Baselines**:

| Model | Parameters |
|---|---|
| XGBoost | 500 trees, `max_depth` 6, `learning_rate` 0.05, `subsample` 0.8, `colsample_bytree` 0.8, `tree_method` hist, balanced sample weights |
| Random Forest | 300 trees, `class_weight` balanced, other parameters at scikit-learn defaults |

---

## Appendix C: Key Kubernetes Resources

**Namespace**: `ids-system` — all IDS components deployed here.

**Services**:

| Service | ClusterIP Port | Target Port | Protocol |
|---|---|---|---|
| ids-ml-service | 8000 | 8000 | TCP |
| ids-response-engine | 9000 | 9000 | TCP |
| prometheus | 9090 | 9090 | TCP |
| grafana | 3000 | 3000 | TCP |
| elasticsearch | 9200 | 9200 | TCP |
| logstash | 5044/5001/5045/5046 | same | TCP/HTTP |
| kibana | 5601 | 5601 | TCP |

**Helm Chart** (`k8s/helm/ids-system/`): Top-level chart with sub-charts for ml-service and response-engine. Override values for minikube in `values-minikube.yaml`:

```yaml
mlService:
  image:
    pullPolicy: Never      # Use locally loaded image
  modelVolume:
    type: none             # Model baked into image
responseEngine:
  config:
    dryRun: true           # Safe demo mode
falco:
  enabled: false           # Installed separately via falcosecurity/falco
prometheus:
  enabled: false           # Installed as plain manifest
grafana:
  enabled: false           # Installed as plain manifest
```

**Deploy command**:
```bash
helm install ids-system k8s/helm/ids-system \
  -f k8s/helm/ids-system/values-minikube.yaml \
  --create-namespace --namespace ids-system
```

---

*Approximate word count: 12,500 words. Formatted with figures, tables, and appendices: approximately 45–50 pages.*
