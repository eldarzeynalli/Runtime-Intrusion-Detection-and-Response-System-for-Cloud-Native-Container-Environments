#!/usr/bin/env bash
# =============================================================================
# Objective 5 test: does an outage of the detection layer raise an alert?
#
# For Falco and for Falcosidekick: check it is UP, stop it, time how long the
# Prometheus and Grafana alerts take to fire, start it again, and check that
# the alerts clear. The component is restarted even if the test is interrupted.
#
# Runtime attacks are NOT detected while Falco is stopped: test cluster only.
#
# Usage: bash tests/e2e/observability_outage.sh | tee outage-test.log
# =============================================================================
set -uo pipefail

NS=ids-system
PROM=http://localhost:9091
GRAF=http://localhost:3002
TIMEOUT=${TIMEOUT:-420}   # seconds to wait for each state change
POLL=${POLL:-5}
FAILED=0
PIDS=()

log()  { echo "[$(date '+%Y-%m-%d %H:%M:%S')] $*"; }
fail() { log "FAIL  $*"; FAILED=1; }

# True if a PromQL query returns at least one series.
prom() {
    curl -s --max-time 5 --data-urlencode "query=$1" "$PROM/api/v1/query" | grep -q '"result":\[{'
}
prom_firing() { prom "ALERTS{alertname=\"$1\",alertstate=\"firing\"}"; }
# Alerts Grafana is currently sending (anonymous Viewer access).
graf_reachable() { curl -s --max-time 5 "$GRAF/api/alertmanager/grafana/api/v2/alerts" | grep -q '^\['; }
graf_firing() {
    curl -s --max-time 5 "$GRAF/api/alertmanager/grafana/api/v2/alerts" | grep -qF "\"alertname\":\"$1\""
}

# wait_for <description> <yes|no> <command...>: waits until the command
# succeeds (yes) or fails (no), and reports the time since START.
wait_for() {
    local what=$1 want=$2; shift 2
    local t0=$SECONDS
    while (( SECONDS - t0 < TIMEOUT )); do
        if "$@"; then [[ $want == yes ]] && { log "OK    $what after $((SECONDS - START)) s"; return 0; }
        else          [[ $want == no  ]] && { log "OK    $what after $((SECONDS - START)) s"; return 0; }
        fi
        sleep "$POLL"
    done
    fail "$what: not within $TIMEOUT s"
    return 1
}

# A node selector that matches no node removes the DaemonSet's pods.
falco_selector() {
    kubectl patch daemonset falco -n $NS -p \
        "{\"spec\":{\"template\":{\"spec\":{\"nodeSelector\":{\"ids-test-falco-stopped\":$1}}}}}" > /dev/null
}
falco_stop()     { falco_selector '"true"'; }
falco_start()    { falco_selector null; }
sidekick_stop()  { kubectl scale deployment falco-falcosidekick -n $NS --replicas=0 > /dev/null; }
sidekick_start() { kubectl scale deployment falco-falcosidekick -n $NS --replicas="$REPLICAS" > /dev/null; }

RESTORE=""
cleanup() {
    if [[ -n $RESTORE ]]; then log "Restoring: $RESTORE"; $RESTORE || log "RESTORE FAILED, run it by hand"; fi
    (( ${#PIDS[@]} )) && kill "${PIDS[@]}" 2>/dev/null
}
trap cleanup EXIT
trap 'exit 130' INT TERM

outage_test() {   # <name> <stop> <start> <up query> <prometheus alert> <grafana alert>
    local name=$1 stop=$2 start=$3 up=$4 palert=$5 galert=$6
    log "=== $name ==="
    if ! prom "$up"; then fail "$name is not UP in Prometheus, test skipped"; return; fi
    log "OK    $name is UP"
    if prom_firing "$palert" || graf_firing "$galert"; then
        fail "the $name alert is already firing, test skipped"; return
    fi

    log "Stopping $name"
    RESTORE=$start; START=$SECONDS
    if ! $stop; then fail "could not stop $name"; return; fi
    wait_for "Prometheus alert $palert fired" yes prom_firing "$palert"
    wait_for "Grafana alert '$galert' fired"  yes graf_firing "$galert"

    log "Starting $name"
    START=$SECONDS
    if ! $start; then fail "could not start $name"; return; fi
    RESTORE=""
    wait_for "$name is UP again"              yes prom "$up"
    wait_for "Prometheus alert $palert cleared" no prom_firing "$palert"
    wait_for "Grafana alert '$galert' cleared"  no graf_firing "$galert"
}

kubectl port-forward -n $NS svc/prometheus 9091:9090 > /dev/null 2>&1 & PIDS+=($!)
kubectl port-forward -n $NS svc/grafana    3002:3000 > /dev/null 2>&1 & PIDS+=($!)
sleep "$POLL"
prom 'up{job="prometheus"} == 1' || { fail "Prometheus not reachable"; exit 1; }
graf_reachable                   || { fail "Grafana alerts not readable"; exit 1; }
REPLICAS=$(kubectl get deployment falco-falcosidekick -n $NS -o jsonpath='{.spec.replicas}')
[[ $REPLICAS =~ ^[1-9][0-9]*$ ]] || { fail "Falcosidekick deployment not found or scaled to 0"; exit 1; }

log "Falco: $(kubectl get daemonset falco -n $NS -o jsonpath='{.spec.template.spec.containers[0].image}')"
# The "no events" alert depends on this metric, so check that it exists and moves.
if prom 'rate(falcosecurity_scap_n_evts_total{job="falco"}[5m]) > 0'; then
    log "OK    Falco reports kernel events"
else
    fail "Falco reports no kernel events (metric missing or flat)"
fi

outage_test Falco falco_stop falco_start 'min(up{job="falco"}) == 1' \
    IDSFalcoDown '[IDS] Falco Down'
outage_test Falcosidekick sidekick_stop sidekick_start 'up{job="falcosidekick"} == 1' \
    IDSFalcosidekickDown '[IDS] Falcosidekick Down'

if (( FAILED )); then log "RESULT: FAILED"; else log "RESULT: PASSED"; fi
exit $FAILED
