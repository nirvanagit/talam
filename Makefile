SHELL := /bin/bash
GOARCH := $(shell go env GOARCH)
KIND_CLUSTER := talam-demo
NAMESPACE := talam-system
BINARIES := talam-agent talam-server talam-operator talamctl
IMAGES := talam-agent talam-server talam-operator
VERSION ?= dev
LDFLAGS := -s -w -X github.com/nirvanagit/talam/internal/version.Version=$(VERSION)
# Every cluster command names the kind context explicitly, so `make deploy`
# can never land in whatever cluster the current kubectl context points at.
KUBECTL := kubectl --context kind-$(KIND_CLUSTER)

.PHONY: build build-arch release-manifests test vet lint proto proto-check proto-breaking proto-tools talamctl-host \
	kind-up kind-down istio-install \
	deploy demo scenarios verify \
	up down logs-server logs-agent \
	website website-serve docs-diagrams \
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

talamctl-host: ## Build talamctl for this machine into bin-host/ (make deploy uses it for credentials)
	@mkdir -p bin-host
	go build -trimpath -ldflags "$(LDFLAGS)" -o bin-host/talamctl ./cmd/talamctl

## --- Protocol (Telltale, ADR-0010) -------------------------------------------
# Pinned generator versions, installed with `go install` into bin/tools.
# Changing one changes the generated code: run `make proto` and commit it.
BUF_VERSION := v1.76.0
PROTOC_GEN_GO_VERSION := v1.36.12
PROTOC_GEN_GO_GRPC_VERSION := v1.6.2
TOOLS := $(CURDIR)/bin/tools

$(TOOLS)/.buf-$(BUF_VERSION):
	@mkdir -p $(TOOLS)
	GOBIN=$(TOOLS) go install github.com/bufbuild/buf/cmd/buf@$(BUF_VERSION)
	@touch $@
$(TOOLS)/.protoc-gen-go-$(PROTOC_GEN_GO_VERSION):
	@mkdir -p $(TOOLS)
	GOBIN=$(TOOLS) go install google.golang.org/protobuf/cmd/protoc-gen-go@$(PROTOC_GEN_GO_VERSION)
	@touch $@
$(TOOLS)/.protoc-gen-go-grpc-$(PROTOC_GEN_GO_GRPC_VERSION):
	@mkdir -p $(TOOLS)
	GOBIN=$(TOOLS) go install google.golang.org/grpc/cmd/protoc-gen-go-grpc@$(PROTOC_GEN_GO_GRPC_VERSION)
	@touch $@

proto-tools: $(TOOLS)/.buf-$(BUF_VERSION) $(TOOLS)/.protoc-gen-go-$(PROTOC_GEN_GO_VERSION) $(TOOLS)/.protoc-gen-go-grpc-$(PROTOC_GEN_GO_GRPC_VERSION)

proto: proto-tools ## Lint api/telltale/v1/telltale.proto and regenerate its Go code
	$(TOOLS)/buf lint
	$(TOOLS)/buf generate

proto-check: proto ## Fail if the committed generated code isn't what `make proto` produces
	@if [ -n "$$(git status --porcelain -- api/telltale)" ]; then \
		echo "api/telltale is out of date with telltale.proto; run make proto and commit:"; \
		git status --porcelain -- api/telltale; git diff -- api/telltale | head -50; exit 1; \
	fi

# The base may predate the protocol (nothing to compare with then).
PROTO_BASE ?= origin/main
proto-breaking: $(TOOLS)/.buf-$(BUF_VERSION) ## Fail if telltale.proto breaks compatibility with PROTO_BASE
	@git rev-parse --verify --quiet "$(PROTO_BASE)^{commit}" >/dev/null || { echo "$(PROTO_BASE) not found; fetch it first"; exit 1; }
	@if git cat-file -e "$(PROTO_BASE):api/telltale/v1/telltale.proto" 2>/dev/null; then \
		dir=$$(mktemp -d) && trap 'rm -rf "$$dir"' EXIT && \
		git archive "$(PROTO_BASE)" api buf.yaml | tar -x -C "$$dir" && \
		$(TOOLS)/buf breaking --against "$$dir" && echo "telltale.proto is compatible with $(PROTO_BASE)"; \
	else echo "$(PROTO_BASE) has no telltale.proto; nothing to compare"; fi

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

deploy: kind-load talamctl-host ## Install CRDs and deploy operator + server (agent comes from the operator reconciling TalamAgent)
	$(KUBECTL) apply -f deploy/crds/
	$(KUBECTL) apply -f deploy/namespace.yaml
	KIND_CLUSTER=$(KIND_CLUSTER) NAMESPACE=$(NAMESPACE) ./scripts/telltale-credentials.sh
	$(KUBECTL) apply -f deploy/operator/rbac.yaml
	$(KUBECTL) apply -f deploy/operator/deployment.yaml
	$(KUBECTL) apply -f deploy/server/rbac.yaml
	$(KUBECTL) apply -f deploy/server/deployment.yaml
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
	@# Images are always tagged :local, so an unchanged Deployment wouldn't
	@# run the build just loaded: restart them.
	$(KUBECTL) -n $(NAMESPACE) rollout restart deployment/talam-server deployment/talam-operator
	$(KUBECTL) -n $(NAMESPACE) rollout status deployment/talam-server --timeout=120s
	$(KUBECTL) -n $(NAMESPACE) rollout status deployment/talam-operator --timeout=120s
	$(KUBECTL) apply -f deploy/policies/baseline.yaml
	$(KUBECTL) apply -f deploy/operator/talamagent-sample.yaml
	$(KUBECTL) -n $(NAMESPACE) delete pod -l talam.dev/component=agent --ignore-not-found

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

port-forward: ## Expose the console at https://localhost:8443 (sign in with the token in .telltale/api-admin.token)
	$(KUBECTL) -n $(NAMESPACE) port-forward svc/talam-server 8443:8443

## --- Website and its documentation -------------------------------------------

website: ## Build the project website with the documentation into _site/; fails on a broken link
	go -C tools/docsite run . -out $(CURDIR)/_site

website-serve: website ## Build the website and show it at http://localhost:8000/talam/
	go -C tools/docsite run . -serve $(CURDIR)/_site

docs-diagrams: ## Draw the documentation's Mermaid diagrams for the website, after changing one
	./tools/docsite/draw.sh

clean:
	rm -rf bin bin-host dist _site talam-server-store.json

help:
	@grep -E '^[a-zA-Z_-]+:.*## ' $(MAKEFILE_LIST) | sed 's/:.*## /|/' | sort | awk -F'|' '{printf "  %-16s %s\n", $$1, $$2}'
