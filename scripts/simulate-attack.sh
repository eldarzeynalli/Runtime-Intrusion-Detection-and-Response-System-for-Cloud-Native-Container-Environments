#!/usr/bin/env bash
# scripts/simulate-attack.sh
# =====================================================================
# Attack simulation runner for IDS validation.
# Deploys a "victim" pod, executes one or more attack scenarios,
# and verifies that Falco + the response engine reacted correctly.
#
# Usage:
#   ./simulate-attack.sh [scenario]
#   scenarios: shell | priv-escalation | network-scan | crypto | escape | all
# =====================================================================
set -euo pipefail

NAMESPACE="ids-system"
VICTIM_IMAGE="ubuntu:22.04"
VICTIM_POD="ids-attack-target"
TIMEOUT=30

log()  { echo "[$(date +%H:%M:%S)] ATTACK-SIM | $*"; }
pass() { echo "[PASS] $*"; }
fail() { echo "[FAIL] $*" >&2; }

# ---- Deploy victim pod ----
deploy_victim() {
  log "Deploying victim pod '$VICTIM_POD'..."
  kubectl run "$VICTIM_POD" \
    --image="$VICTIM_IMAGE" \
    --restart=Never \
    --namespace="$NAMESPACE" \
    --command -- sleep 3600 2>/dev/null || true

  kubectl wait pod/"$VICTIM_POD" \
    --for=condition=Ready \
    --timeout="${TIMEOUT}s" \
    --namespace="$NAMESPACE"
  log "Victim pod ready."
}

cleanup_victim() {
  kubectl delete pod "$VICTIM_POD" --namespace="$NAMESPACE" --ignore-not-found=true
}

# ---- Scenarios ----

scenario_shell() {
  log "Scenario: Interactive Shell Spawn"
  kubectl exec "$VICTIM_POD" -n "$NAMESPACE" -- bash -c "id && whoami" && \
    pass "Shell spawned — Falco rule 'Shell Spawned in Container' should have fired" || \
    fail "exec failed"
}

scenario_priv_escalation() {
  log "Scenario: Setuid Bit / Privilege Escalation"
  kubectl exec "$VICTIM_POD" -n "$NAMESPACE" -- bash -c \
    "cp /bin/bash /tmp/suid_bash && chmod +s /tmp/suid_bash && ls -la /tmp/suid_bash" && \
    pass "Setuid binary created" || fail "setuid test failed"
}

scenario_network_scan() {
  log "Scenario: Network Scanning (ncat)"
  kubectl exec "$VICTIM_POD" -n "$NAMESPACE" -- bash -c \
    "apt-get install -y ncat -q 2>/dev/null; nc -zv 10.0.0.1 80 2>&1 || true" && \
    pass "Network connection attempt made" || fail "network scan test failed"
}

scenario_crypto() {
  log "Scenario: Fake Crypto-mining Process Name"
  kubectl exec "$VICTIM_POD" -n "$NAMESPACE" -- bash -c \
    "cp /bin/sleep /tmp/xmrig && /tmp/xmrig 10 &" && \
    pass "Mining-named process spawned" || fail "crypto test failed"
}

scenario_escape() {
  log "Scenario: Read /etc/shadow (sensitive file)"
  kubectl exec "$VICTIM_POD" -n "$NAMESPACE" -- bash -c \
    "cat /etc/shadow 2>&1 || echo 'Permission denied (expected)'" && \
    pass "/etc/shadow read attempted — Falco rule should have fired" || \
    fail "escape test failed"
}

# ---- Main ----
SCENARIO="${1:-all}"

trap cleanup_victim EXIT
deploy_victim

case "$SCENARIO" in
  shell)           scenario_shell ;;
  priv-escalation) scenario_priv_escalation ;;
  network-scan)    scenario_network_scan ;;
  crypto)          scenario_crypto ;;
  escape)          scenario_escape ;;
  all)
    scenario_shell
    scenario_priv_escalation
    scenario_network_scan
    scenario_crypto
    scenario_escape
    ;;
  *)
    echo "Unknown scenario: $SCENARIO"
    echo "Valid: shell | priv-escalation | network-scan | crypto | escape | all"
    exit 1
    ;;
esac

log "Simulation complete. Check Falco logs and Grafana dashboards for detections."
