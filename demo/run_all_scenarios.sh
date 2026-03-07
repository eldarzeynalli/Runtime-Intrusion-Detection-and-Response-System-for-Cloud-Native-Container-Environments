#!/usr/bin/env bash
# =============================================================================
# FULL DEMO — runs all 8 scenarios in sequence
# Shows every detection layer, every priority level, every response action
# =============================================================================

RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'
CYAN='\033[0;36m'; BOLD='\033[1m'; NC='\033[0m'

DEMO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PAUSE=8  # seconds between scenarios (increase if you want more time to check Grafana)

banner() {
  echo ""
  echo -e "${CYAN}${BOLD}╔══════════════════════════════════════════════════════╗${NC}"
  echo -e "${CYAN}${BOLD}║  $1${NC}"
  echo -e "${CYAN}${BOLD}╚══════════════════════════════════════════════════════╝${NC}"
  echo ""
}

wait_for_next() {
  echo ""
  echo -e "${YELLOW}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
  echo -e "${YELLOW}  Next scenario in ${PAUSE}s — check Grafana & Kibana now${NC}"
  echo -e "${YELLOW}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
  sleep $PAUSE
}

# ── Header ────────────────────────────────────────────────────────────────────
clear
banner "IDS Full Demo — All 8 Attack Scenarios"
echo -e "  This demo exercises every detection layer, every alert"
echo -e "  priority level, and every automated response action."
echo ""
echo -e "  ${BOLD}Detection layers:${NC}  Falco (behavioral) + ML (network)"
echo -e "  ${BOLD}Priority levels:${NC}   NOTICE → WARNING → ERROR → CRITICAL → EMERGENCY"
echo -e "  ${BOLD}Response actions:${NC}  LOG → ISOLATE → KILL"
echo ""
echo -e "  ${BOLD}Keep these open:${NC}"
echo -e "    Grafana →  http://localhost:3001  (watch numbers climb)"
echo -e "    Kibana  →  http://localhost:5602  (see alert details)"
echo -e "    Kibana filter: kubernetes.container_name : ids-response-engine"
echo ""
echo -e "  Starting in 10 seconds..."
sleep 10

# ── Fresh attacker pod ────────────────────────────────────────────────────────
# Always recreate the attacker pod so Falco sees a brand-new container ID.
# Without this, Falco's rate-limiter suppresses repeated identical events on
# the same container when the demo is run multiple times in the same session.
echo -e "${YELLOW}▶ Recreating attacker pod (fresh container ID for Falco)...${NC}"
kubectl delete pod attacker -n ids-system --grace-period=0 --force 2>/dev/null; sleep 2
kubectl run attacker -n ids-system --image=alpine:3.19 --restart=Never \
  --labels="app=attacker" --command -- sleep 3600 2>/dev/null
echo -n "  Waiting for pod to be Running"
for i in $(seq 1 20); do
  STATUS=$(kubectl get pod attacker -n ids-system --no-headers 2>/dev/null | awk '{print $3}')
  if [ "$STATUS" = "Running" ]; then
    echo -e " ${GREEN}✔${NC}"
    break
  fi
  echo -n "."
  sleep 2
done
echo ""

# ── Run all scenarios ─────────────────────────────────────────────────────────
banner "SCENARIO 1/8 — Falco: Sensitive File Read (WARNING → LOG)"
bash "$DEMO_DIR/01_falco_sensitive_file.sh"
wait_for_next

banner "SCENARIO 2/8 — Falco: New Binary in Container (CRITICAL → ISOLATE)"
bash "$DEMO_DIR/02_falco_new_binary.sh"
wait_for_next

banner "SCENARIO 3/8 — Falco: Shell Spawn (WARNING → LOG)"
bash "$DEMO_DIR/03_falco_shell_spawn.sh"
wait_for_next

banner "SCENARIO 4/8 — Falco: Namespace Escape Attempt (EMERGENCY → KILL)"
bash "$DEMO_DIR/04_falco_namespace_escape.sh"
wait_for_next

banner "SCENARIO 5/8 — ML: DoS SYN Flood (dos → ISOLATE)"
bash "$DEMO_DIR/05_ml_dos.sh"
wait_for_next

banner "SCENARIO 6/8 — ML: Network Probe / Port Scan (probe → LOG)"
bash "$DEMO_DIR/06_ml_probe.sh"
wait_for_next

banner "SCENARIO 7/8 — ML: Remote-to-Local Attack (r2l → KILL)"
bash "$DEMO_DIR/07_ml_r2l.sh"
wait_for_next

banner "SCENARIO 8/8 — ML: Privilege Escalation U2R (u2r → KILL)"
bash "$DEMO_DIR/08_ml_u2r.sh"

# ── Final summary ─────────────────────────────────────────────────────────────
sleep 3
banner "Demo Complete — Final State"

echo -e "  ${BOLD}Expected Grafana totals after all 8 scenarios:${NC}"
echo ""
echo -e "  Falco Alerts   →  4  (scenarios 1-4)"
echo -e "  ML Anomalies   →  4  (scenarios 5-8)"
echo -e "  Total Alerts   →  8+"
echo -e "  Actions taken  →  6  (ISOLATE×2, KILL×3, LOG×3 = no action counted)"
echo -e "  Errors         →  0"
echo ""
echo -e "  ${BOLD}Response breakdown:${NC}"
echo -e "    LOG      — Scenarios 1, 3, 6    (low severity / recon only)"
echo -e "    ISOLATE  — Scenarios 2, 5       (network cut, pod preserved)"
echo -e "    KILL     — Scenarios 4, 7, 8    (immediate pod deletion)"
echo ""
echo -e "${GREEN}${BOLD}  All 5 detection rule priorities demonstrated.${NC}"
echo -e "${GREEN}${BOLD}  All 4 ML attack classes demonstrated.${NC}"
echo -e "${GREEN}${BOLD}  All 3 response actions demonstrated.${NC}"
echo ""
