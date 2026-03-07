#!/usr/bin/env bash
# =============================================================================
# SCENARIO 1 — Falco: Read Sensitive File
# Simulates: attacker reads /etc/shadow to steal password hashes
# Layer:      Falco (behavioral rule)
# Rule:       "Read sensitive file untrusted"
# Priority:   WARNING
# Response:   LOG (monitor only)
# =============================================================================

RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'
CYAN='\033[0;36m'; BOLD='\033[1m'; NC='\033[0m'

echo -e "\n${CYAN}${BOLD}══════════════════════════════════════════${NC}"
echo -e "${CYAN}${BOLD}  SCENARIO 1 — Sensitive File Read${NC}"
echo -e "${CYAN}${BOLD}══════════════════════════════════════════${NC}"
echo ""
echo -e "${BOLD}Real-world meaning:${NC}"
echo -e "  An attacker who got inside a container tries to read"
echo -e "  /etc/shadow — the Linux password file — to steal"
echo -e "  credential hashes and crack them offline."
echo ""
echo -e "${BOLD}Detection layer:${NC}  Falco (kernel syscall monitoring)"
echo -e "${BOLD}Rule triggered:${NC}   Read sensitive file untrusted"
echo -e "${BOLD}Priority:${NC}         ${YELLOW}WARNING${NC}"
echo -e "${BOLD}Expected response:${NC} LOG (monitor, no automated action)"
echo ""
echo -e "Firing attack in 3 seconds... (watch Grafana)"
sleep 3

echo -e "\n${YELLOW}▶ Executing: cat /etc/shadow inside attacker pod${NC}\n"
kubectl exec -n ids-system attacker -- cat /etc/shadow 2>/dev/null
echo ""

sleep 3
echo -e "${GREEN}✔ Done. Check:${NC}"
echo -e "  • Grafana  → Falco Alerts counter went up by 1"
echo -e "  • Kibana   → filter ids-response-engine, look for WARNING log entry"
echo ""
