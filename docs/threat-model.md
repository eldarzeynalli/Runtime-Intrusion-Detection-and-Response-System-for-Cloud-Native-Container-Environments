# Threat Model

**Project:** Runtime Intrusion Detection and Response System for Cloud-Native Container Environments
**Framework:** STRIDE + MITRE ATT&CK for Containers (v13)
**Document version:** 1.1, 30 December 2026. Separates protections that exist from planned ones

---

## 1. System Overview (Security Perspective)

The system is a research prototype. Falco watches the system calls of Kubernetes workloads, an
FT-Transformer classifies network connections, and a response engine decides on an action through
the Kubernetes API. Three limits matter for this threat model:

- The custom eBPF probes (L1) are a design prototype and never ran. They protect nothing today.
- The ML service (L3) receives no live traffic. It was tested with prepared feature vectors.
- The response engine was tested in dry-run mode only, and its webhooks have no authentication.

**Do not run the engine outside dry-run mode in its current form** (Section 4.3).

**Trust boundaries:**

| Zone | Contents |
|------|----------|
| Untrusted | Container workloads, container images, external network traffic |
| Trusted, but reachable from any pod | Response engine webhooks, ML service, monitoring and logging services |
| Trusted | Node kernel, Falco, Kubernetes API server |

The middle zone is the main weakness: no NetworkPolicy or authentication separates these services
from the untrusted workloads.

---

## 2. Asset Inventory

| Asset | Sensitivity | Impact if Compromised |
|-------|------------|----------------------|
| Running container workloads | High | Data breach, lateral movement |
| Kubernetes secrets | Critical | Full cluster compromise |
| Response engine webhooks | Critical | Forged alerts can delete any pod |
| Falco rules config | High | Detection evasion via rule manipulation |
| ML model weights | Medium | Adversarial evasion of ML detection |
| Response engine ServiceAccount | Critical | Unauthorised pod deletion |
| Elasticsearch (alert logs) | High | Log tampering / evidence destruction |
| NSL-KDD training data pipeline | Low | Model poisoning; training is offline on a fixed public dataset |

---

## 3. Attacker Profiles

### Profile A — External Attacker (Network Threat)
- **Entry:** Exploits a publicly exposed service (web app, API) inside a pod
- **Goal:** Lateral movement, data exfiltration, cryptomining
- **Sophistication:** Medium. Uses off-the-shelf tools (netcat, nmap, xmrig)
- **Relevant detections:** Falco rules; ML classes DoS, Probe and R2L once live traffic is connected

### Profile B — Insider / Compromised Developer
- **Entry:** Has `kubectl exec` access or CI/CD pipeline access
- **Goal:** Deploy backdoored image, exfiltrate secrets
- **Sophistication:** High. Knows the cluster topology
- **Relevant detections:** Custom rules for package managers and shells (not loaded in the tests)

### Profile C — Supply Chain Attacker
- **Entry:** Injects malicious code into a base image or dependency
- **Goal:** Persistence, privilege escalation via U2R attack
- **Sophistication:** High. Malicious behaviour activates at runtime
- **Relevant detections:** Falco's default rule for new binaries; custom ptrace rule (not loaded)

### Profile D — Container Escape Attacker
- **Entry:** Exploits a kernel vulnerability or privileged container misconfiguration
- **Goal:** Escape container namespace, gain host root
- **Sophistication:** Very High. Requires kernel exploit
- **Relevant detections:** Custom rule for writes to /proc/1/mem (not loaded; never triggered by a real
  event)

### Profile E — ML Adversary
- **Entry:** Crafts network traffic with feature values designed to evade the ML model
- **Goal:** Bypass the FT-Transformer classifier while performing a real attack
- **Sophistication:** Very High. Requires knowledge of model internals
- **Mitigation:** None in the ML layer. Falco rules do not depend on the model, but they cover other
  behaviour. Adversarial robustness was not tested.

### Profile F — Attacker with a Foothold in Any Pod
- **Entry:** Code execution in one container, with normal network access inside the cluster
- **Goal:** Use the response engine to delete or isolate other pods
- **Sophistication:** Low. One HTTP request is enough
- **Mitigation:** None yet, apart from running the engine in dry-run mode

---

## 4. Attack Surface Analysis

### 4.1 Container Runtime Surface

| Attack vector | Technique | MITRE ID | Detection | Tested in the cluster |
|---------------|-----------|---------|-----------|-----------------------|
| Read of /etc/shadow | Credential access | T1003.008 | Falco default rule | Detected |
| New binary installed and run | Tool transfer | T1105 | Falco default rule | Detected |
| Shell access via exec | Spawn bash/sh in container | T1059.004 | Custom rule 1, not loaded | Not detected |
| Container escape via /proc/1/mem | Write to the memory of PID 1 | T1611 | Custom rule 4, not loaded | Alert was injected, not detected |
| Process injection | ptrace | T1055.008 | Custom rule 8, not loaded | Not tested |
| Cryptomining | xmrig, stratum+ command lines | T1496 | Custom rule 6, not loaded | Not tested |
| Package manager in container | apt, pip | T1105 | Custom rule 7, not loaded | Not tested |
| Namespace escape | unshare, setns | T1611 | No custom rule | Not tested |

Most custom rules match process names, so a renamed binary evades them. Falco can also lose events
under heavy load.

### 4.2 Network Surface (NSL-KDD Threat Categories)

| NSL-KDD Class | Attack Examples | MITRE ID | Recall on KDDTest+ (five seeds) |
|---------------|-----------------|---------|---------------------------------|
| DoS | neptune, smurf, teardrop, apache2 | T1498, T1499 | 82.4 ± 2.0 % |
| Probe | nmap, ipsweep, portsweep, satan | T1046 | 65.1 ± 3.0 % |
| R2L | guess_passwd, ftp_write, imap | T1110 | 23.1 ± 7.7 % |
| U2R | buffer_overflow, rootkit, sqlattack | T1068 | 35.2 ± 7.0 % |

The model misses most R2L and U2R attacks and flags 7.8 % of normal records. These figures come from
a benchmark of simulated traffic and do not show how well it would work on cluster traffic.

### 4.3 IDS System Surface (Attacks on the Detector)

| Target | Attack | Exists today | Needed |
|--------|--------|--------------|--------|
| Response engine webhooks | Forged alert deletes any pod in any namespace | Dry-run mode only | Authentication, NetworkPolicy, rules bound to their alert source, protected namespaces |
| Response engine | Flood of alerts | 1 MB limit per request | Rate limiting, deduplication |
| Response engine pod | Takeover of the pod | Image without a shell, non-root user, no cluster-admin | Namespaced roles instead of a ClusterRole |
| Falco | Evasion by renaming binaries or avoiding monitored system calls | Outage alert, tested in the cluster | Rules that do not depend on process names |
| ML model | Traffic shaped to look normal; unlimited queries to `/classify` | None | Authentication, rate limiting, robustness tests |
| Alert logs | Tampering in Elasticsearch | Logs are shipped off the pod | Elasticsearch authentication and TLS |
| Grafana | Login with the fixed password in the manifest; anonymous access | None | Kubernetes Secret, no anonymous access |
| `ids-system` namespace | Start of a privileged pod | Warnings only, because Falco needs privileges | Separate namespace for Falco |

**Forged alerts are the most serious weakness.** The webhooks accept JSON from any client that can
reach them, the policy does not check where an alert came from, and the engine may delete pods in all
namespaces. Section 10.3 of the thesis explains the attack and the fixes in detail.

### 4.4 Data Pipeline Surface

| Attack | Description | Status |
|--------|-------------|--------|
| Model poisoning | Mislabelled records in the training data | Not a concern for offline training on NSL-KDD; the files are not verified by checksum |
| Checkpoint substitution | `ft_transformer.pt` replaced with backdoored weights | The model is part of the image or on a read-only volume; its integrity is not verified |
| Inference API abuse | Flood of `/classify` requests | At most 64 records per batch request; no rate limiting and no latency alert |

---

## 5. STRIDE Analysis

| Threat | Category | Component | Exists today | Planned |
|--------|----------|-----------|--------------|---------|
| Forged alert | Spoofing | Engine webhooks | None | mTLS or shared secret |
| Changed or deleted alert logs | Tampering | Elasticsearch | None; security is disabled | Authentication, TLS, restricted roles |
| Action without a trace | Repudiation | Response engine | Each decision is logged | Kubernetes audit log |
| Read access to alerts and model output | Information disclosure | Service traffic | None; traffic is unencrypted | mTLS |
| Overload of the ML API or engine | Denial of service | FastAPI, webhooks | Request size limits | Rate limiting |
| Misuse of the engine's permissions | Elevation of privilege | ServiceAccount | No cluster-admin, no access to Secrets | Namespaced roles |

---

## 6. Detection Goals

The goals below were set at the start of the project. The last column shows what was reached.

| # | Goal | Result |
|---|------|--------|
| 1 | Shell spawned inside a container | Not reached: not detected in the cluster test |
| 2 | Container escape attempt | Not shown: the alert was injected by the demo script |
| 3 | DoS and brute-force traffic | DoS: 82.4 % recall on KDDTest+. Password guessing (`guess_passwd`): 10.7 %. No live traffic |
| 4 | Crypto-mining process | Not tested |
| 5 | U2R attacks | 35.2 % recall on KDDTest+ (67 test records) |
| 6 | R2L attacks | 23.1 % recall on KDDTest+ |
| 7 | Probe scanning | 65.1 % recall on KDDTest+; slow scans were not tested separately |
| 8 | Attack sub-types unseen in training | Recall: DoS 27.2 %, Probe 41.9 %, R2L 0.1 %, U2R 31.3 % |
| 9 | Adversarial evasion | Not tested |

---

## 7. Out of Scope

The following are explicitly out of scope for this thesis:

| Item | Reason |
|------|--------|
| Full DPI (deep packet inspection) for R2L content features | Requires payload inspection and TLS interception; beyond thesis timeline |
| Windows container environments | eBPF is Linux-specific |
| Multi-cluster federation | Single-cluster architecture by design |
| Encrypted C2 traffic decryption | Requires TLS MITM proxy |
| Firmware / hardware attacks | Below kernel scope |
| Compliance / GDPR | Not a security engineering concern here |

---

## 8. Residual Risk

| Risk | Likelihood | Impact | Status |
|------|-----------|--------|--------|
| Forged alert deletes pods outside dry-run mode | High | Critical | Open; run the engine in dry-run mode only |
| False positive deletes a legitimate pod outside dry-run mode | High | High | Open. The default policy uses KILL for EMERGENCY alerts and for R2L and U2R results from 0.70 confidence. Alerts without a matching rule are only logged |
| Attack avoids Falco's rules | Medium | High | Open; the custom rules were not evaluated |
| Kernel exploit disables monitoring on the node | Low | Critical | Open; a compromised kernel can hide events from Falco |
| ML model evaded by crafted traffic | Medium | High | Open; not tested |
| R2L and U2R attacks missed | High | High | Open; class weights help, but most of these attacks are still missed |
