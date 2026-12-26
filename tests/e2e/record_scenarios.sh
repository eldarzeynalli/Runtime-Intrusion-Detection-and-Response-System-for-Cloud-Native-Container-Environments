#!/usr/bin/env bash
# =============================================================================
# Runs the eight demo scenarios and records, for each one, what Falco and the
# response engine logged and how the engine's counters changed.
#
# The engine must run in dry-run mode (checked below).
# Usage: bash tests/e2e/record_scenarios.sh | tee scenarios.log
# =============================================================================
set -uo pipefail
NS=ids-system
DEMO="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../demo" && pwd)"
SETTLE=${SETTLE:-10}   # seconds to let alerts arrive after a scenario
PIDS=()
trap '(( ${#PIDS[@]} )) && kill "${PIDS[@]}" 2>/dev/null' EXIT

counters() { curl -s --max-time 5 http://localhost:9099/metrics | grep -E '^ids_[a-z_]+(\{| )' | tr '\n' ' '; }

kubectl get deployment ids-response-engine -n $NS -o jsonpath='{.spec.template.spec.containers[0].args}' \
    | grep -q -- '--dry-run' || { echo "Engine is not in dry-run mode, stopping."; exit 1; }

kubectl port-forward -n $NS svc/ids-ml-service      8098:8000 > /dev/null 2>&1 & PIDS+=($!)
kubectl port-forward -n $NS svc/ids-response-engine 9099:9000 > /dev/null 2>&1 & PIDS+=($!)

# A fresh pod, as in run_all_scenarios.sh, so that Falco sees a new container.
kubectl delete pod attacker -n $NS --ignore-not-found --grace-period=0 --force > /dev/null 2>&1
kubectl run attacker -n $NS --image=alpine:3.19 --restart=Never --labels=app=attacker \
    --command -- sleep 3600 > /dev/null
kubectl wait -n $NS --for=condition=Ready pod/attacker --timeout=90s
sleep "$SETTLE"

echo "Started $(date '+%Y-%m-%d %H:%M:%S %Z')"
echo "Counters at start: $(counters)"
for script in "$DEMO"/0[1-8]_*.sh; do
    echo; echo "=== $(basename "$script")"
    since=$(date -u +%Y-%m-%dT%H:%M:%SZ)
    bash "$script" 2>&1 | sed 's/\x1b\[[0-9;]*m//g' | grep -E '^ *(Label|Confidence):|Alert sent' | sed 's/^ */  ML or script: /'
    sleep "$SETTLE"
    kubectl logs -n $NS daemonset/falco -c falco --since-time="$since" 2>/dev/null \
        | grep -E 'Emergency|Alert|Critical|Error|Warning|Notice|"priority"' | sed 's/^/  falco:  /'
    kubectl logs -n $NS deployment/ids-response-engine --since-time="$since" 2>/dev/null | sed 's/^/  engine: /'
    echo "  counters: $(counters)"
done
echo; echo "Finished $(date '+%Y-%m-%d %H:%M:%S %Z')"
echo "Falcosidekick:"
kubectl logs -n $NS -l app.kubernetes.io/name=falcosidekick --tail=60 --prefix=false | grep -iE 'webhook|POST' | sort | uniq -c
