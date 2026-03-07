# Threat Model

**Project:** Runtime Intrusion Detection and Response System for Cloud-Native Container Environments
**Framework:** STRIDE + MITRE ATT&CK for Containers (v13)
**Document version:** 1.0

---

## 1. System Overview (Security Perspective)

The system monitors Kubernetes workloads by attaching eBPF probes at the kernel level,
analysing behavioural patterns with a fine-tuned ML model and Falco rule engine, and
automatically responding to confirmed threats via the Kubernetes API.

**Trust boundaries:**

```
[UNTRUSTED]                 [SEMI-TRUSTED]           [TRUSTED]
Container workloads   ──>   Kubernetes API server   ──>   eBPF kernel probes
External network      ──>   Falco alert pipeline    ──>   Response engine (RBAC-scoped)
Container images      ──>   ML inference service    ──>   Prometheus/Grafana
```

---

## 2. Asset Inventory

| Asset | Sensitivity | Impact if Compromised |
|-------|------------|----------------------|
| Running container workloads | High | Data breach, lateral movement |
| Kubernetes secrets | Critical | Full cluster compromise |
| eBPF probe binaries | High | Detection bypass |
| Falco rules config | High | Detection evasion via rule manipulation |
| ML model weights | Medium | Adversarial evasion of ML detection |
| Response engine ServiceAccount | Critical | Unauthorised pod deletion |
| Elasticsearch (alert logs) | High | Log tampering / evidence destruction |
| NSL-KDD training data pipeline | Medium | Model poisoning |

---

## 3. Attacker Profiles

### Profile A — External Attacker (Network Threat)
- **Entry:** Exploits a publicly exposed service (web app, API) inside a pod
- **Goal:** Lateral movement, data exfiltration, cryptomining
- **Sophistication:** Medium. Uses off-the-shelf tools (netcat, nmap, xmrig)
- **Detectable via:** Falco network rules, NSL-KDD DoS/Probe/R2L detection

### Profile B — Insider / Compromised Developer
- **Entry:** Has `kubectl exec` access or CI/CD pipeline access
- **Goal:** Deploy backdoored image, exfiltrate secrets
- **Sophistication:** High. Knows the cluster topology
- **Detectable via:** Package manager rule, shell spawn rule, syscall anomaly

### Profile C — Supply Chain Attacker
- **Entry:** Injects malicious code into a base image or dependency
- **Goal:** Persistence, privilege escalation via U2R attack
- **Sophistication:** High. Malicious behaviour activates at runtime
- **Detectable via:** execve anomalies, ptrace rule, NSL-KDD U2R classifier

### Profile D — Container Escape Attacker
- **Entry:** Exploits a kernel vulnerability or privileged container misconfiguration
- **Goal:** Escape container namespace, gain host root
- **Sophistication:** Very High. Requires kernel exploit
- **Detectable via:** /proc/1/mem write rule (EMERGENCY), unshare/setns syscalls

### Profile E — ML Adversary (Research / Thesis Focus)
- **Entry:** Crafts network traffic or syscall sequences designed to evade the ML model
- **Goal:** Bypass the FT-Transformer classifier while performing a real attack
- **Sophistication:** Very High. Requires knowledge of model internals
- **Mitigation:** Multi-layer detection (Falco catches even evasion attempts);
  adversarial robustness testing is an explicit thesis evaluation item

---

## 4. Attack Surface Analysis

### 4.1 Container Runtime Surface

| Attack vector | Technique | MITRE ID | Detection layer |
|---------------|-----------|---------|----------------|
| Shell access via exec | Spawn bash/sh in container | T1059.004 | Falco L2 |
| Remote code execution | execve of unexpected binary | T1203 | eBPF L1 + Falco L2 |
| Container escape via privileged pod | Mount host filesystem, read /etc/shadow | T1611 | Falco L2 (EMERGENCY) |
| Container escape via /proc/1/mem | Direct kernel memory write | T1611 | Falco L2 (EMERGENCY) |
| Privilege escalation | setuid/setgid, ptrace injection | T1055, T1548 | eBPF L1 + Falco L2 |
| Namespace escape | unshare, setns syscalls | T1611 | eBPF L1 |
| Cryptomining | xmrig, stratum+ process/connection | T1496 | Falco L2 + ML L3 |
| Backdoor installation | apt/pip in running container | T1072 | Falco L2 |

### 4.2 Network Surface (NSL-KDD Threat Categories)

| NSL-KDD Class | Attack Examples | MITRE ID | ML Detection |
|---------------|-----------------|---------|-------------|
| DoS | neptune, smurf, teardrop, apache2 | T1498, T1499 | FT-Transformer (high confidence) |
| Probe | nmap, ipsweep, portsweep, satan | T1046 | FT-Transformer + Falco network rule |
| R2L | guess_passwd, ftp_write, imap | T1110, T1021 | FT-Transformer (threshold-tuned) |
| U2R | buffer_overflow, rootkit, sqlattack | T1068, T1055 | FT-Transformer (SMOTE + threshold) |

### 4.3 IDS System Surface (Attacks on the Detector)

| Target | Attack | Mitigation |
|--------|--------|-----------|
| eBPF probe | Container kills the probe process | eBPF runs in kernel space — cannot be killed from userspace |
| Falco rules | Attacker modifies ConfigMap | ConfigMap is read-only; admission controller blocks write |
| ML model | Adversarial network traffic to evade classifier | Multi-layer detection; Falco rules do not depend on ML |
| Response engine | Privilege escalation on the engine pod | Distroless image; scoped RBAC; no shell in container |
| Alert logs | Log tampering to cover tracks | Logs sent to Elasticsearch immediately on generation |

### 4.4 Data Pipeline Surface

| Attack | Description | Mitigation |
|--------|-------------|-----------|
| Model poisoning | Inject mislabeled records into NSL-KDD training pipeline | Training data is offline; checksums verified before training |
| Checkpoint substitution | Replace ft_transformer.pt with backdoored weights | Model file is loaded from a read-only K8s volume |
| Inference API abuse | Flood /classify endpoint to degrade response engine | Rate limiting on FastAPI; Prometheus alert on latency spike |

---

## 5. STRIDE Analysis

| Threat | Category | Component | Mitigation |
|--------|----------|-----------|-----------|
| Spoof Falco alert source | Spoofing | Falcosidekick webhook | mTLS between Falco and response engine |
| Tamper with alert stream | Tampering | Elasticsearch | Append-only index policy |
| Deny-of-service on ML API | DoS | FastAPI inference | Rate limiting, horizontal scaling |
| Escalate via response engine RBAC | Elevation of Privilege | K8s ServiceAccount | Principle of least privilege; no cluster-admin |
| Bypass eBPF detection | Tampering | eBPF probes | Kernel-space execution; BTF CO-RE makes bypass harder |
| Exfiltrate model weights | Information Disclosure | ml/models/ volume | Read-only volume mount; no external access |

---

## 6. Detection Goals

### 6.1 Primary Goals (must detect)
1. Shell spawned inside a production container (zero false negatives target)
2. Container escape attempt (privilege escalation via kernel exploit or /proc/1/mem)
3. High-confidence malicious network behaviour (DoS, brute-force)
4. Crypto-mining process execution

### 6.2 Secondary Goals (should detect with threshold tuning)
5. U2R attacks (buffer overflow, rootkit) — rare class; detected via SMOTE + threshold
6. R2L attacks (credential theft, ftp_write) — threshold tuned for recall
7. Low-and-slow Probe scanning — count-based NSL-KDD window features

### 6.3 Aspirational Goals (thesis evaluation items)
8. Novel attacks not in NSL-KDD training set — test on KDDTest+ novel subtypes
9. Adversarial evasion attempts — adversarial robustness evaluation chapter

---

## 7. Out of Scope

The following are explicitly out of scope for this thesis:

| Item | Reason |
|------|--------|
| Full DPI (deep packet inspection) for R2L content features | Requires kernel module + TLS interception; beyond thesis timeline |
| Windows container environments | eBPF is Linux-specific |
| Multi-cluster federation | Single-cluster architecture by design |
| Encrypted C2 traffic decryption | Requires TLS MITM proxy |
| Firmware / hardware attacks | Below kernel scope |
| Compliance / GDPR | Not a security engineering concern here |

---

## 8. Residual Risk

| Risk | Likelihood | Impact | Mitigation Status |
|------|-----------|--------|------------------|
| Zero-day kernel exploit bypasses eBPF | Low | Critical | Partially mitigated: eBPF attaches at tracepoints, not exploitable from userspace |
| ML model evaded by crafted traffic | Medium | High | Multi-layer: Falco rules run independently of ML |
| False positive kills a legitimate pod | Medium | High | Default action is ISOLATE (not KILL); KILL requires EMERGENCY priority |
| U2R missed due to extreme class imbalance | Medium | High | SMOTE + threshold tuning; monitored by recall_u2r metric |
