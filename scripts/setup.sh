#!/usr/bin/env bash
# scripts/setup.sh
# =====================================================================
# Bootstrap the IDS development environment.
# Run once after cloning the repository.
# Assumes: Docker, kubectl, helm, minikube, Python ≥ 3.10, Go ≥ 1.22
# =====================================================================
set -euo pipefail

CLUSTER_NAME="ids-cluster"
NAMESPACE="ids-system"

log()  { echo "[$(date +%H:%M:%S)] $*"; }
die()  { echo "[ERROR] $*" >&2; exit 1; }

# ---- Prerequisites check ----
for cmd in docker kubectl helm minikube python3 go; do
  command -v "$cmd" &>/dev/null || die "$cmd not found in PATH"
done

log "All prerequisites found."

# ---- Python virtualenv ----
log "Setting up Python virtualenv for ML component..."
python3 -m venv ml/.venv
# shellcheck source=/dev/null
source ml/.venv/bin/activate
pip install --upgrade pip -q
pip install -r ml/requirements.txt -q
deactivate
log "Python environment ready."

# ---- Go dependencies ----
log "Downloading Go modules for response engine..."
(cd response-engine && go mod download)
log "Go modules ready."

# ---- minikube cluster ----
if minikube status --profile "$CLUSTER_NAME" &>/dev/null; then
  log "Cluster '$CLUSTER_NAME' already running — skipping creation."
else
  log "Starting minikube cluster '$CLUSTER_NAME'..."
  minikube start --profile "$CLUSTER_NAME" \
    --driver=docker \
    --cpus=4 \
    --memory=8192 \
    --kubernetes-version=v1.29.0 \
    --addons=metrics-server,ingress
fi

kubectl config use-context "$CLUSTER_NAME"

# ---- Namespace ----
kubectl apply -f k8s/manifests/namespace.yaml

# ---- Falco via Helm ----
log "Installing Falco..."
helm repo add falcosecurity https://falcosecurity.github.io/charts --force-update
helm repo update
# Same namespace, release name and chart version as documented in the values file.
# --wait makes the script fail if the Falco pods do not become ready.
helm upgrade --install falco falcosecurity/falco --version 9.2.2 \
  --namespace "$NAMESPACE" \
  -f k8s/helm/falco-values.yaml \
  --wait --timeout 5m

log "Setup complete. Run 'make deploy' to deploy IDS components."
