SHELL := /bin/bash
GOARCH := $(shell go env GOARCH)
KIND_CLUSTER := talam-demo
NAMESPACE := talam-system
BINARIES := talam-agent talam-server talam-operator talam-mesh-mcp talamctl
IMAGES := talam-agent talam-server talam-operator talam-mesh-mcp
VERSION ?= dev
LDFLAGS := -s -w -X github.com/nirvanagit/talam/internal/version.Version=$(VERSION)
# Every cluster command names the kind context explicitly, so `make deploy`
# can never land in whatever cluster the current kubectl context points at.
KUBECTL := kubectl --context kind-$(KIND_CLUSTER)

.PHONY: build build-arch release-manifests test vet lint \
	kind-up kind-down istio-install \
	deploy demo scenarios verify \
	up down logs-server logs-agent \
	clean

## --- Build & test (no cluster required) -----------------------------------

build: ## Compile all binaries to bin/linux_$(GOARCH)/ (what the cluster runs)
	@$(MAKE) --no-print-directory build-arch ARCH=$(GOARCH)

build-arch:
	@mkdir -p bin/linux_$(ARCH)
	@for b in $(BINARIES); do \
		echo "building $$b (linux/$(ARCH), $(VERSION))..."; \
		GOOS=linux GOARCH=$(ARCH) CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o bin/linux_$(ARCH)/$$b ./cmd/$$b; \
	done

release-manifests: ## Render dist/talam-install.yaml for VERSION (e.g. make release-manifests VERSION=v0.1.0)
	./scripts/render-install.sh $(VERSION) dist

test: ## Run unit tests (fixture-based, no cluster required)
	go test ./...

vet:
	go vet ./...

lint: vet test

## --- Local cluster lifecycle -----------------------------------------------

kind-up: ## Create the local kind cluster (idempotent)
	@if kind get clusters 2>/dev/null | grep -qx $(KIND_CLUSTER); then \
		echo "kind cluster $(KIND_CLUSTER) already exists"; \
	else \
		kind create cluster --name $(KIND_CLUSTER) --config scripts/kind-config.yaml; \
	fi
	$(KUBECTL) cluster-info

istio-install: ## Install Istio (demo profile) into the kind cluster
	./scripts/istio-install.sh $(KIND_CLUSTER)

kind-down: ## Delete the local kind cluster
	kind delete cluster --name $(KIND_CLUSTER)

## --- Deploy talam + demo workload -------------------------------------------

kind-load: build ## Build container images from bin/ and load them into kind
	@for i in $(IMAGES); do \
		docker build -f docker/Dockerfile --build-arg BINARY=$$i --build-arg TARGETARCH=$(GOARCH) -t $$i:local . || exit 1; \
	done
	kind load docker-image $(foreach i,$(IMAGES),$(i):local) --name $(KIND_CLUSTER)

deploy: kind-load ## Install CRDs and deploy operator + server + mesh-mcp (agent comes from the operator reconciling MeshDiagnostics)
	$(KUBECTL) apply -f deploy/crds/
	$(KUBECTL) apply -f deploy/namespace.yaml
	$(KUBECTL) apply -f deploy/operator/rbac.yaml
	$(KUBECTL) apply -f deploy/operator/deployment.yaml
	$(KUBECTL) apply -f deploy/server/rbac.yaml
	$(KUBECTL) apply -f deploy/server/deployment.yaml
	$(KUBECTL) apply -f deploy/mesh-mcp/rbac.yaml
	$(KUBECTL) apply -f deploy/mesh-mcp/deployment.yaml
	@if [ -n "$$ANTHROPIC_API_KEY" ]; then \
		$(KUBECTL) -n $(NAMESPACE) create secret generic talam-llm-credentials \
			--from-literal=apiKey=$$ANTHROPIC_API_KEY --dry-run=client -o yaml | $(KUBECTL) apply -f -; \
		$(KUBECTL) apply -f deploy/server/modelbinding-sample.yaml; \
	else \
		echo ""; \
		echo "!! ANTHROPIC_API_KEY not set. The in-cluster talam-server image has no claude CLI"; \
		echo "!! (that fallback only works when talam-server runs on the host — see README), so"; \
		echo "!! LLM calls will fail until you either:"; \
		echo "!!   export ANTHROPIC_API_KEY=... && make deploy   # re-run with a real key, or"; \
		echo "!!   kubectl apply -f deploy/server/modelbinding-sample.yaml  # after creating"; \
		echo "!!     the talam-llm-credentials secret yourself against a running cluster."; \
		echo ""; \
	fi
	$(KUBECTL) -n $(NAMESPACE) rollout status deployment/talam-server --timeout=120s
	$(KUBECTL) -n $(NAMESPACE) rollout status deployment/talam-operator --timeout=120s
	$(KUBECTL) -n $(NAMESPACE) rollout status deployment/talam-mesh-mcp --timeout=120s
	$(KUBECTL) apply -f deploy/mesh-mcp/mcpserver-sample.yaml
	$(KUBECTL) apply -f deploy/policies/baseline.yaml
	$(KUBECTL) apply -f deploy/operator/meshdiagnostics-sample.yaml

demo: ## Deploy the intentionally-broken demo mesh (docs: orphaned subset + dangling host)
	$(KUBECTL) apply -f deploy/demo/httpbin.yaml
	$(KUBECTL) -n demo rollout status deployment/httpbin-v1 --timeout=120s
	$(KUBECTL) apply -f deploy/demo/broken-mesh.yaml

scenarios: ## Apply the real-world misconfiguration lab (deploy/scenarios) and show each failure from a client
	KIND_CLUSTER=$(KIND_CLUSTER) ./scripts/scenarios.sh

verify: ## Poll talam-server until it reports incidents with a real LLM explanation
	KIND_CLUSTER=$(KIND_CLUSTER) ./scripts/verify.sh

up: kind-up istio-install deploy demo verify ## Full local stand-up: cluster, istio, talam, broken demo mesh, verify end-to-end

down: kind-down ## Tear down the local kind cluster

## --- Convenience ------------------------------------------------------------

logs-server:
	$(KUBECTL) -n $(NAMESPACE) logs deploy/talam-server -f

logs-agent:
	$(KUBECTL) -n $(NAMESPACE) logs deploy/talam-agent-kind-local -f

port-forward: ## Expose the dashboard at http://localhost:8443
	$(KUBECTL) -n $(NAMESPACE) port-forward svc/talam-server 8443:8443

clean:
	rm -rf bin dist talam-server-store.json

help:
	@grep -E '^[a-zA-Z_-]+:.*## ' $(MAKEFILE_LIST) | sed 's/:.*## /|/' | sort | awk -F'|' '{printf "  %-16s %s\n", $$1, $$2}'
