# CRDs

**Related:** reads [`ADR-0005`](../decisions/0005-crd-native-incidents-and-resolutions.md), [`ADR-0006`](../decisions/0006-mcp-evidence-enrichment.md), [`../components/operator/README.md`](../components/operator/README.md), [`../components/server/README.md`](../components/server/README.md), [`../concepts/remediation-flow.md`](../concepts/remediation-flow.md), [`../concepts/finding-and-incident.md`](../concepts/finding-and-incident.md); read by [`../components/operator/README.md`](../components/operator/README.md), [`../components/agent/README.md`](../components/agent/README.md), [`../components/server/README.md`](../components/server/README.md), [`../components/mesh-mcp/README.md`](../components/mesh-mcp/README.md), [`../concepts/object-model.md`](../concepts/object-model.md)

| Resource | Owner | Purpose |
|---|---|---|
| `TalamAgent` | [Operator](../components/operator/README.md) | Cluster-scoped config: where the agent reports and with which credentials, scan interval, analyzers, upgrade policy. Its status shows whether the agent is connected. |
| `ModelBinding` | [Server](../components/server/README.md) | Namespaced config: which LLM provider/model backs the [LLM gateway](../components/server/README.md#llm-provider-interface) — the Kubernetes-native alternative to setting the provider via environment variables. |
| `MCPServer` | [Server](../components/server/README.md) | Namespaced config: registers an MCP endpoint the deterministic [evidence-enrichment step](../components/mesh-mcp/README.md) can call — see [ADR-0006](../decisions/0006-mcp-evidence-enrichment.md). |
| `TalamPolicy` | [Server](../components/server/README.md) | Namespaced config on the server's cluster: one control admins require, checked by every agent it selects — see [ADR-0011](../decisions/0011-mesh-policies-and-compliance.md). |

## TalamAgent

```yaml
apiVersion: talam.dev/v1alpha1
kind: TalamAgent
metadata:
  name: default
spec:
  meshBackend: istio
  scanInterval: 5m
  telltale:
    address: talam-server.platform.svc:9443
    credentialsSecret: talam-agent-credentials
    # serverName: talam.example.com   # when the certificate's name differs from the address's host
  analyzers:
    enabled: ["*"]
    disabled: ["serviceentry.unused"]
  upgradePolicy: auto-patch
```

`analyzers.enabled` / `analyzers.disabled` reference analyzer IDs from [`analyzer-catalog.md`](analyzer-catalog.md).

`telltale` is required. The agent reports findings and compliance, and receives its policy set, over [Telltale](../decisions/0010-telltale-agent-server-protocol.md) at `address`. `credentialsSecret` names a Secret in `talam-system` with two keys: `token`, the cluster's bearer token, and `ca.crt`, the CA that signed the server's certificate. The operator mounts it read-only into the agent. [Install](../install.md#2-create-the-credentials) shows how to create it.

The operator writes `status.agentHealthy` and `status.message`. The agent writes these conditions:

| Condition | Meaning |
|---|---|
| `Connected` | The agent has an open stream to talam-server. When `False`, `message` is the last error. |
| `Superseded` | Another agent connected with this cluster's token, so this one waits before it tries again. Two agents are running for one cluster. |
| `ReportsAccepted` | `False` when talam-server refused the agent's latest report; `message` has the server's reason. |

Only a running agent can update these. While it isn't running, the operator sets `Connected` to `Unknown`; the other two keep their last value.

## ModelBinding

```yaml
apiVersion: talam.dev/v1alpha1
kind: ModelBinding
metadata:
  name: default
  namespace: talam-system
spec:
  provider: anthropic       # anthropic | openai-compatible | claude-cli
  model: claude-sonnet-5
  apiKeySecretRef:
    name: talam-llm-credentials
    key: apiKey
```

talam-server polls the `ModelBinding` named in its `--model-binding-name` flag (default `default`) in its own namespace every 30s and rebuilds its provider on change — editing `spec.model` or `spec.provider` live-switches the model the fleet uses, no server restart required. `provider: openai-compatible` additionally requires `spec.baseURL`, for pointing talam at a self-hosted model on air-gapped clusters. `provider: claude-cli` shells out to a local `claude` binary in talam-server's own environment and is a local-dev convenience, not a cluster deployment target (implemented in `internal/server/llm`).

If no `ModelBinding` is found (e.g. no Kubernetes access, or running talam-server outside a cluster per [`../components/server/README.md`](../components/server/README.md)), the server falls back to `ANTHROPIC_API_KEY`/`TALAM_LLM_MODEL` environment variables, then to a local `claude` CLI if one is on `PATH`.

talam-server's Role can read only the Secrets it names: `talam-llm-credentials` and `mesh-mcp-credentials`. For an `apiKeySecretRef` or `authSecretRef` with another name, add that name to `resourceNames` in `deploy/server/rbac.yaml`.

## MCPServer

```yaml
apiVersion: talam.dev/v1alpha1
kind: MCPServer
metadata:
  name: mesh
  namespace: talam-system
spec:
  toolset: mesh   # metrics | kubernetes | mesh | custom
  endpoint: http://talam-mesh-mcp.talam-system.svc:9090
  authSecretRef:      # optional
    name: mesh-mcp-credentials
    key: token
```

talam-server polls every `MCPServer` in its own namespace every 30s, connects, and makes it available — keyed by `spec.toolset` — to the deterministic enrichment table in `internal/server/enrich` that runs before every Explain/Propose call. See [ADR-0006](../decisions/0006-mcp-evidence-enrichment.md) for why that table decides which tools to call, never the LLM, and [`../components/mesh-mcp/README.md`](../components/mesh-mcp/README.md) for the one MCP server this repo builds and owns (`toolset: mesh`) versus off-the-shelf ones (`metrics`, `kubernetes`) expected to be registered by URL.

## TalamPolicy

```yaml
apiVersion: talam.dev/v1alpha1
kind: TalamPolicy
metadata:
  name: mtls-strict
  namespace: talam-system        # talam-server's namespace
spec:
  title: Mutual TLS is STRICT everywhere
  severity: Critical             # Critical | Warning | Info; default Warning
  check:
    id: istio.mtls.strict        # see policy-catalog.md
    params: { rootNamespace: istio-system }
  clusters: { names: [prod-east] }        # omit for every cluster
  namespaces:
    matchLabels: { tier: app }            # omit for every namespace
    exclude: [istio-system]               # omit for kube-system, kube-public, kube-node-lease; [] for none
  exemptions:
    - namespace: legacy-billing           # kind + name narrow it to one resource
      reason: Plaintext client until the Q2 migration
      approvedBy: mesh-admins
      expires: "2027-04-01T00:00:00Z"
  raiseIncident: true            # also open an incident per violation
```

talam-server polls every `TalamPolicy` in its own namespace every 30s. A policy it can't parse (missing `check.id`, an exemption without `reason`, `approvedBy` or `expires`) is left out of every policy set and listed under `invalid` in `GET /v1/policies` and in the console; the rest still apply. Check parameters are validated by the agent, which owns the checks, and an invalid one shows up as an `Error` result. The checks are listed in [`policy-catalog.md`](policy-catalog.md); the semantics are in [`../concepts/policy-and-compliance.md`](../concepts/policy-and-compliance.md). Baseline policies: [`deploy/policies/baseline.yaml`](../../deploy/policies/baseline.yaml).

## Incidents and proposals aren't CRDs

`MeshIncident` and `MeshResolution`, which mirrored the server's incidents and proposals into each cluster in v0.1, are removed ([ADR-0010](../decisions/0010-telltale-agent-server-protocol.md)). Read incidents in the console, with `talamctl`, or from the REST API. A system that applies fixes [claims them over the REST API](../concepts/remediation-flow.md#hand-off-to-the-system-that-applies-the-fix).
