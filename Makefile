# =============================================================================
# IDS System — Unified Makefile
# All commands are documented; run `make help` to list them.
# =============================================================================

CLUSTER_NAME   := ids-cluster
NAMESPACE      := ids-system
KUBECONFIG     ?= ~/.kube/config
REGISTRY       ?= localhost:5000
IMAGE_TAG      ?= dev

.PHONY: help bootstrap-k8s deploy teardown finetune simulate-attacks \
        test-unit test-integration test-e2e lint build-images push-images \
        logs clean

# ---------------------------------------------------------------------------
help:
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | \
	  awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-22s\033[0m %s\n", $$1, $$2}'

# ---------------------------------------------------------------------------
bootstrap-k8s: ## Spin up minikube cluster and install Falco via Helm
	minikube start --profile $(CLUSTER_NAME) --driver=docker \
	  --cpus=4 --memory=8g --kubernetes-version=v1.29.0
	kubectl create namespace $(NAMESPACE) --dry-run=client -o yaml | kubectl apply -f -
	helm repo add falcosecurity https://falcosecurity.github.io/charts
	helm repo update
	helm upgrade --install falco falcosecurity/falco --version 9.2.2 \
	  --namespace $(NAMESPACE) \
	  -f k8s/helm/falco-values.yaml \
	  --wait --timeout 5m

deploy: ## Deploy all components to the cluster
	kubectl apply -f k8s/manifests/namespace.yaml
	kubectl apply -f k8s/manifests/falco/
	kubectl apply -f k8s/manifests/monitoring/
	kubectl apply -f k8s/manifests/ml-service/
	kubectl apply -f k8s/manifests/response-engine/

teardown: ## Destroy the minikube cluster
	minikube delete --profile $(CLUSTER_NAME)

# ---------------------------------------------------------------------------
finetune: ## Run the ML fine-tuning pipeline
	cd ml && pip install -r requirements.txt -q
	cd ml && python training/finetune.py --config training/config.yaml

# ---------------------------------------------------------------------------
simulate-attacks: ## Run all scripted attack simulations
	bash scripts/simulate-attack.sh all

# ---------------------------------------------------------------------------
test-unit: ## Run unit tests
	cd response-engine && go test ./... -v -count=1
	cd ml && python -m pytest tests/unit/ -v

test-integration: ## Run integration tests
	cd ml && python -m pytest tests/integration/ -v

test-e2e: ## Run end-to-end tests against a live cluster
	bash tests/e2e/run.sh

lint: ## Lint all source code
	cd response-engine && golangci-lint run ./...
	cd ml && python -m flake8 . --max-line-length=100
	cd ebpf && python -m flake8 loader/ --max-line-length=100

# ---------------------------------------------------------------------------
build-images: ## Build all Docker images
	docker build -t $(REGISTRY)/ids-ml-service:$(IMAGE_TAG)       ml/
	docker build -t $(REGISTRY)/ids-response-engine:$(IMAGE_TAG)  response-engine/
	docker build -t $(REGISTRY)/ids-ebpf-loader:$(IMAGE_TAG)      ebpf/

push-images: build-images ## Push images to registry
	docker push $(REGISTRY)/ids-ml-service:$(IMAGE_TAG)
	docker push $(REGISTRY)/ids-response-engine:$(IMAGE_TAG)
	docker push $(REGISTRY)/ids-ebpf-loader:$(IMAGE_TAG)

# ---------------------------------------------------------------------------
logs: ## Tail logs for all running pods in the IDS namespace
	kubectl logs -n $(NAMESPACE) -l app=ids --all-containers=true -f

clean: ## Remove generated artifacts and caches
	find . -type d -name __pycache__ -exec rm -rf {} + 2>/dev/null || true
	find . -name "*.pyc" -delete 2>/dev/null || true
	cd response-engine && go clean ./... 2>/dev/null || true
	rm -rf ml/models/fine_tuned/checkpoints 2>/dev/null || true
