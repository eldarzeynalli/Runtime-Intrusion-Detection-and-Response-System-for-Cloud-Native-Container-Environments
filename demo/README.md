# IDS Demo Scripts

Quick reference for demonstrating the full IDS system.

## How to Run

```bash
# Step 1 — always run this first (starts port-forwards, checks health)
bash demo/00_setup.sh

# Step 2 — run all scenarios in one go
bash demo/run_all_scenarios.sh

# OR run individual scenarios
bash demo/01_falco_sensitive_file.sh
bash demo/02_falco_new_binary.sh
# ...etc
```

## Scenario Summary

| Script | Attack | Layer | Priority | Response |
|---|---|---|---|---|
| 01 | Read /etc/shadow | Falco | WARNING | LOG |
| 02 | Install curl (new binary) | Falco | CRITICAL | ISOLATE |
| 03 | Spawn shell in container | Falco | WARNING | LOG |
| 04 | Container escape attempt | Falco | EMERGENCY | KILL |
| 05 | Neptune SYN flood (DoS) | ML | — | ISOLATE |
| 06 | Port scan (Probe) | ML | — | LOG |
| 07 | FTP brute force (R2L) | ML | — | KILL |
| 08 | Privilege escalation (U2R) | ML | — | KILL |

## What to Watch

| Tool | URL | What to look for |
|---|---|---|
| Grafana | http://localhost:3001 | Counters climbing after each scenario |
| Kibana | http://localhost:5602 | Filter: `kubernetes.container_name : ids-response-engine` |

## Kibana Log Fields

Expand any document and look for:
- `log` — the raw action message (`[DRY RUN] Would apply NetworkPolicy...`)
- `log_processed.action` — ISOLATE / KILL / LOG
- `log_processed.caller` — which Go file handled it
