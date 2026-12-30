# CRDs

_Read this page on the [talam website](https://nirvanagit.github.io/talam/docs/api/crds/)._

**Related:** reads [`ADR-0005`](../decisions/0005-crd-native-incidents-and-resolutions.md), [`ADR-0006`](../decisions/0006-mcp-evidence-enrichment.md), [`../components/operator/README.md`](../components/operator/README.md), [`../components/server/README.md`](../components/server/README.md), [`../concepts/remediation-flow.md`](../concepts/remediation-flow.md), [`../concepts/finding-and-incident.md`](../concepts/finding-and-incident.md); read by [`../components/operator/README.md`](../components/operator/README.md), [`../components/agent/README.md`](../components/agent/README.md), [`../components/server/README.md`](../components/server/README.md), [`../components/agent/tools.md`](../components/agent/tools.md), [`../concepts/object-model.md`](../concepts/object-model.md)

| Resource | Owner | Purpose |
|---|---|---|
| `TalamAgent` | [Operator](../components/operator/README.md) | Cluster-scoped config: where the agent reports and with which credentials, when it scans, which tools talam-server may call. Its status shows whether the agent is connected. |
| `ModelBinding` | [Server](../components/server/README.md) | Namespaced config: which LLM provider/model backs the [LLM gateway](../components/server/README.md#llm-provider-interface) — the Kubernetes-native alternative to setting the provider via environment variables. |
| `MCPServer` | [Agent](../components/agent/README.md) | Namespaced config, next to the agent: tools of another MCP server in the cluster that the agent exposes to talam-server ([tools](../components/agent/tools.md)). |
| `TalamPolicy` | [Server](../components/server/README.md) | Namespaced config on the server's cluster: one control admins require, checked by every agent it selects — see [ADR-0011](../decisions/0011-mesh-policies-and-compliance.md). |

## TalamAgent

```yaml
apiVersion: talam.dev/v1alpha1
kind: TalamAgent
metadata:
  name: default
spec:
  scan:                           # optional; default: every 30 seconds
    schedule: "0 6 * * *"         # or an interval of at least 10s, such as 10m
    timeZone: Europe/Berlin       # default: UTC
  telltale:
    address: talam-server.platform.svc:9443
    credentialsSecret: talam-agent-credentials
    # serverName: talam.example.com   # when the certificate's name differs from the address's host
  tools:                          # optional; what talam-server may look at
    enabled: true                 # default
    namespaces: ["shop", "pay"]   # default: any namespace the agent has findings in
    llmFollowUps: false           # default; true lets the LLM choose up to 3 calls per incident
    callsPerMinute: 60            # default
  telemetry:
    enabled: false                # default; true reports who calls whom, from Envoy's counters
```

`telltale` is required. The agent reports findings and compliance, and receives its policy set, over [Telltale](../decisions/0010-telltale-agent-server-protocol.md) at `address`. `credentialsSecret` names a Secret in `talam-system` with two keys: `token`, the cluster's bearer token, and `ca.crt`, the CA that signed the server's certificate. The operator mounts it read-only into the agent. [Install](../install.md#2-create-the-credentials) shows how to create it.

`scan` says when the agent [scans](../cost-and-schedules.md#scan-less-often); it always scans when it starts too. With a schedule that can't be used, the operator says so in `status.message` and leaves the running agent as it is.

`tools` limits the read-only [tools](../components/agent/tools.md) the agent serves to talam-server. The agent enforces it, not the server.

`telemetry.enabled` lets the agent read request counts from the mesh's Envoy proxies, so talam-server can record [unusual traffic](../decisions/0015-traffic-watch.md). It is also what [known bad addresses](../threatfox.md) are found in. A map of who calls whom then leaves the cluster, to talam-server only. If NetworkPolicies restrict traffic to your pods, allow the agent's pod to reach port 15090.

Four older fields, `analyzers`, `meshBackend`, `scanInterval` and `upgradePolicy`, never had an effect. The CRD still accepts them, because `kubectl apply` refuses a file with a field it doesn't know. They go away with the next version of the API, so remove them. If one is set to something else than its old default, `status.message` says that it is ignored.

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
  provider: anthropic       # anthropic | amazon-bedrock | google-vertex | openai-compatible | claude-cli
  model: claude-sonnet-5
  callsPerDay: 100          # most LLM calls in a day, all clusters together; default 100, 0 = none
  schedule: "0 6 * * *"     # optional cron expression; default: ask as soon as an incident opens
  timeZone: Europe/Berlin   # of the schedule and of the day; default UTC
  # region: us-east-1       # amazon-bedrock, google-vertex
  # project: my-project     # google-vertex
  # baseURL: https://...    # openai-compatible, or another address for the provider
  apiKeySecretRef:          # not needed with a cloud role
    name: talam-llm-credentials
    key: apiKey
```

[Choose an LLM provider](../llm-providers.md) shows a complete example for each.

`callsPerDay`, `schedule` and `timeZone` [limit what the LLM costs](../cost-and-schedules.md). If they can't be used, talam-server logs an error and keeps the last valid ones; if there were none since it started, it doesn't ask the LLM at all.

talam-server polls the `ModelBinding` named in its `--model-binding-name` flag (default `default`) in its own namespace every 30s and rebuilds its provider on change — editing `spec.model` or `spec.provider` live-switches the model the fleet uses, no server restart required. `provider: openai-compatible` additionally requires `spec.baseURL`, for pointing talam at a self-hosted model on air-gapped clusters. `provider: claude-cli` shells out to a local `claude` binary in talam-server's own environment and is a local-dev convenience, not a cluster deployment target (implemented in `internal/server/llm`).

If no `ModelBinding` is found (e.g. no Kubernetes access, or running talam-server outside a cluster per [`../components/server/README.md`](../components/server/README.md)), the server falls back to `ANTHROPIC_API_KEY`/`TALAM_LLM_MODEL` environment variables, then to a local `claude` CLI if one is on `PATH`.

talam-server's Role can read one Secret, `talam-llm-credentials`. For an `apiKeySecretRef` with another name, add that name to `resourceNames` in `deploy/server/rbac.yaml`.

## MCPServer

Adds tools from another MCP server in the cluster to [those the agent serves](../components/agent/tools.md). It lives in the agent's namespace, and the agent reads it.

```yaml
apiVersion: talam.dev/v1alpha1
kind: MCPServer
metadata:
  name: metrics                  # its tools appear as metrics/<tool>
  namespace: talam-system
spec:
  endpoint: http://metrics-mcp.monitoring.svc:8080/mcp   # streamable HTTP
  tools: ["query_range"]         # exposed; an empty list exposes nothing
  allowUnscopedCalls: false      # default
  authSecretRef:                 # optional bearer token
    name: talam-mcp-metrics      # must start with talam-mcp-
    key: token                   # default
```

- The tools run with that server's permissions, not the agent's. List only tools that read.
- A call must have a `namespace` argument, which the agent checks as for its own tools. `allowUnscopedCalls: true` also accepts calls without one, unless the `TalamAgent` sets `spec.tools.namespaces`; such a tool can return data about any part of the cluster. So can a tool that takes a query, whatever `namespace` says.
- Tools with names over 128 bytes are ignored.
- The agent doesn't follow redirects and refuses responses over 4 MiB.
- Only the LLM's follow-up calls use these tools, so they have no effect without `spec.tools.llmFollowUps` on the `TalamAgent`.

`status` shows `ready`, `message`, `availableTools` (everything the server offers) and `exposedTools` (what you listed and it has).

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
