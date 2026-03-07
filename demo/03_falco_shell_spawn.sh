#!/usr/bin/env bash
# =============================================================================
# SCENARIO 3 — Falco: Shell Spawned Inside Container
# Simulates: attacker opens an interactive shell inside a running container
# Layer:      Falco (behavioral rule)
# Rule:       "Container Shell Spawn"
# Priority:   WARNING
# Response:   LOG
# =============================================================================

RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'
CYAN='\033[0;36m'; BOLD='\033[1m'; NC='\033[0m'

echo -e "\n${CYAN}${BOLD}══════════════════════════════════════════${NC}"
echo -e "${CYAN}${BOLD}  SCENARIO 3 — Shell Spawn in Container${NC}"
echo -e "${CYAN}${BOLD}══════════════════════════════════════════${NC}"
echo ""
echo -e "${BOLD}Real-world meaning:${NC}"
echo -e "  Production containers should never have an interactive"
echo -e "  shell running inside them. A shell appearing inside a"
echo -e "  running container almost always means an attacker has"
echo -e "  gained access and is manually exploring the system."
echo ""
echo -e "${BOLD}Detection layer:${NC}  Falco"
echo -e "${BOLD}Rule triggered:${NC}   Container Shell Spawn"
echo -e "${BOLD}Priority:${NC}         ${YELLOW}WARNING${NC}"
echo -e "${BOLD}Expected response:${NC} LOG"
echo ""
echo -e "Firing attack in 3 seconds..."
sleep 3

echo -e "\n${YELLOW}▶ Spawning shell inside attacker pod${NC}\n"
kubectl exec -n ids-system attacker -- sh -c "whoami && hostname && echo shell_test_complete"
echo ""

sleep 3
echo -e "${GREEN}✔ Done. Check:${NC}"
echo -e "  • Grafana  → Falco Alerts counter went up"
echo -e "  • Kibana   → WARNING level entry from ids-response-engine"
echo ""
