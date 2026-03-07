#!/usr/bin/env bash
# =============================================================================
# SCENARIO 4 — Falco: Container Escape (EMERGENCY → KILL)
# Simulates: Falcosidekick forwarding an EMERGENCY alert to the response engine
# Layer:      Falco (behavioral rule)
# Rule:       "Write to /proc/1/mem"
# Priority:   EMERGENCY
# Response:   KILL (pod immediately deleted, GracePeriodSeconds=0)
# =============================================================================

RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'
CYAN='\033[0;36m'; BOLD='\033[1m'; NC='\033[0m'

ENGINE_URL="http://localhost:9099"

echo -e "\n${CYAN}${BOLD}══════════════════════════════════════════${NC}"
echo -e "${CYAN}${BOLD}  SCENARIO 4 — Container Escape Attempt${NC}"
echo -e "${RED}${BOLD}  ⚡ EMERGENCY — KILL response${NC}"
echo -e "${CYAN}${BOLD}══════════════════════════════════════════${NC}"
echo ""
echo -e "${BOLD}Real-world meaning:${NC}"
echo -e "  The most dangerous container attack: the attacker writes"
echo -e "  directly to /proc/1/mem — the memory of the host's init"
echo -e "  process (PID 1). This overwrites code running on the host"
echo -e "  itself, escaping the container boundary entirely."
echo -e "  If successful the attacker owns the entire Kubernetes node"
echo -e "  and every container running on it."
echo ""
echo -e "${BOLD}Detection layer:${NC}  Falco → Falcosidekick → Response Engine"
echo -e "${BOLD}Rule triggered:${NC}   Write to /proc/1/mem"
echo -e "${BOLD}Priority:${NC}         ${RED}EMERGENCY${NC} — highest severity"
echo -e "${BOLD}Expected response:${NC} KILL — pod deleted immediately, no grace period"
echo ""
echo -e "${RED}This is the most severe alert in the system.${NC}"
echo -e "Injecting EMERGENCY alert in 3 seconds... (watch Grafana)"
sleep 3

echo -e "\n${RED}▶ Sending Falco EMERGENCY alert to response engine${NC}\n"

# This is exactly the JSON payload Falcosidekick sends to the response engine
# when a Falco EMERGENCY rule fires in production
curl -s -X POST "$ENGINE_URL/webhook/falco" \
  -H "Content-Type: application/json" \
  -d '{
    "rule": "Write to /proc/1/mem",
    "priority": "Emergency",
    "output": "EMERGENCY Write to /proc/1/mem (pod=attacker ns=ids-system proc=sh)",
    "output_fields": {
      "k8s.pod.name": "attacker",
      "k8s.ns.name": "ids-system",
      "proc.name": "sh",
      "user.name": "root"
    },
    "source": "falco",
    "time": "'$(date -u +%Y-%m-%dT%H:%M:%S.000000000Z)'"
  }' && echo "Alert sent"

sleep 3
echo -e "\n${GREEN}✔ Done. Check:${NC}"
echo -e "  • Grafana  → Falco Alerts + Actions both went up"
echo -e "  • Kibana   → log: [DRY RUN] Would delete pod attacker"
echo -e "  • Kibana   → action: KILL, reason: Falco EMERGENCY"
echo ""
