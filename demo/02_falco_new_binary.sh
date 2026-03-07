#!/usr/bin/env bash
# =============================================================================
# SCENARIO 2 — Falco: Drop and Execute New Binary
# Simulates: attacker installs hacking tool (curl) inside container
# Layer:      Falco (behavioral rule)
# Rule:       "Drop and execute new binary in container"
# Priority:   CRITICAL
# Response:   ISOLATE (NetworkPolicy deny-all applied to pod)
# =============================================================================

RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'
CYAN='\033[0;36m'; BOLD='\033[1m'; NC='\033[0m'

echo -e "\n${CYAN}${BOLD}══════════════════════════════════════════${NC}"
echo -e "${CYAN}${BOLD}  SCENARIO 2 — New Binary in Container${NC}"
echo -e "${CYAN}${BOLD}══════════════════════════════════════════${NC}"
echo ""
echo -e "${BOLD}Real-world meaning:${NC}"
echo -e "  After getting inside a container, an attacker installs"
echo -e "  tools (curl, nmap, netcat) to reach external servers,"
echo -e "  download malware, or scan the internal network."
echo -e "  A new binary written then immediately executed is a"
echo -e "  near-certain indicator of malicious activity."
echo ""
echo -e "${BOLD}Detection layer:${NC}  Falco (EXE_WRITABLE flag on execve syscall)"
echo -e "${BOLD}Rule triggered:${NC}   Drop and execute new binary in container"
echo -e "${BOLD}Priority:${NC}         ${RED}CRITICAL${NC}"
echo -e "${BOLD}Expected response:${NC} ISOLATE — NetworkPolicy cuts all network access"
echo ""
echo -e "Firing attack in 3 seconds... (watch Grafana)"
sleep 3

echo -e "\n${RED}▶ Executing: apk add curl inside attacker pod${NC}\n"
kubectl exec -n ids-system attacker -- apk add --no-cache curl 2>&1 | tail -3
echo ""

sleep 3
echo -e "${GREEN}✔ Done. Check:${NC}"
echo -e "  • Grafana  → Total Alerts + Actions both went up"
echo -e "  • Kibana   → log field shows: [DRY RUN] Would apply NetworkPolicy ids-isolate-attacker"
echo -e "  • Kibana   → action field shows: ISOLATE"
echo ""
