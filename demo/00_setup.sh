#!/usr/bin/env bash
# =============================================================================
# DEMO SETUP — run this first before any scenario
# Starts all port-forwards and verifies every component is healthy
# =============================================================================

RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'
CYAN='\033[0;36m'; BOLD='\033[1m'; NC='\033[0m'

banner() { echo -e "\n${CYAN}${BOLD}══════════════════════════════════════════${NC}"; echo -e "${CYAN}${BOLD}  $1${NC}"; echo -e "${CYAN}${BOLD}══════════════════════════════════════════${NC}\n"; }
ok()     { echo -e "  ${GREEN}✔${NC}  $1"; }
warn()   { echo -e "  ${YELLOW}⚠${NC}  $1"; }
fail()   { echo -e "  ${RED}✘${NC}  $1"; }

banner "IDS Demo Setup"

# ── Kill existing port-forwards ───────────────────────────────────────────────
echo -e "${BOLD}Cleaning up old port-forwards...${NC}"
pkill -f "kubectl port-forward" 2>/dev/null; sleep 1

# ── Start port-forwards ───────────────────────────────────────────────────────
echo -e "${BOLD}Starting port-forwards...${NC}"
kubectl port-forward -n ids-system svc/grafana              3001:3000 > /dev/null 2>&1 &
kubectl port-forward -n ids-system svc/kibana               5602:5601 > /dev/null 2>&1 &
kubectl port-forward -n ids-system svc/ids-ml-service       8098:8000 > /dev/null 2>&1 &
kubectl port-forward -n ids-system svc/ids-response-engine  9099:9000 > /dev/null 2>&1 &
sleep 4

# ── Check all pods running ────────────────────────────────────────────────────
echo -e "\n${BOLD}Checking pod health...${NC}"
PODS=("ids-ml-service" "ids-response-engine" "falco" "grafana" "kibana" "elasticsearch" "prometheus")
ALL_OK=true
for pod in "${PODS[@]}"; do
    STATUS=$(kubectl get pods -n ids-system --no-headers 2>/dev/null | grep "^$pod" | awk '{print $3}' | head -1)
    if [[ "$STATUS" == "Running" ]]; then
        ok "$pod → Running"
    else
        fail "$pod → $STATUS"
        ALL_OK=false
    fi
done

# ── Check service endpoints ───────────────────────────────────────────────────
echo -e "\n${BOLD}Checking service endpoints...${NC}"
ML_HEALTH=$(curl -s http://localhost:8098/health 2>/dev/null | python -c "import sys,json; d=json.load(sys.stdin); print(d.get('status','?'))" 2>/dev/null)
if [[ "$ML_HEALTH" == "ok" ]]; then
    ok "ML Service  → http://localhost:8098  (model loaded)"
else
    fail "ML Service  → not reachable"
fi

ENGINE=$(curl -s -o /dev/null -w "%{http_code}" http://localhost:9099/metrics 2>/dev/null)
if [[ "$ENGINE" == "200" ]]; then
    ok "Response Engine → http://localhost:9099"
else
    fail "Response Engine → not reachable"
fi

# ── Create attacker pod if not exists ─────────────────────────────────────────
echo -e "\n${BOLD}Preparing attacker pod...${NC}"
kubectl delete pod attacker -n ids-system --force 2>/dev/null; sleep 2
kubectl run attacker --image=alpine:3.19 -n ids-system --restart=Never -- sleep 3600 > /dev/null 2>&1
sleep 6
STATUS=$(kubectl get pod attacker -n ids-system --no-headers 2>/dev/null | awk '{print $3}')
if [[ "$STATUS" == "Running" ]]; then
    ok "attacker pod ready (fresh)"
else
    warn "attacker pod status: $STATUS — wait a few seconds and retry"
fi

# ── Summary ───────────────────────────────────────────────────────────────────
echo ""
banner "Open These in Your Browser"
echo -e "  ${BOLD}Grafana${NC}  →  http://localhost:3001  (admin / ids-admin)"
echo -e "  ${BOLD}Kibana${NC}   →  http://localhost:5602"
echo ""
echo -e "  In Kibana: Discover → IDS Container Logs"
echo -e "  Filter:    ${CYAN}kubernetes.container_name : ids-response-engine${NC}"
echo -e "  Time:      Last 1 hour"
echo ""
if $ALL_OK; then
    echo -e "${GREEN}${BOLD}  Setup complete. Ready to run scenarios.${NC}"
else
    echo -e "${YELLOW}${BOLD}  Setup done with warnings. Check failed pods above.${NC}"
fi
echo ""
