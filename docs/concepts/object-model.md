# Object model

**Related:** reads [`ADR-0001`](../decisions/0001-server-agent-operator-split.md), [`ADR-0005`](../decisions/0005-crd-native-incidents-and-resolutions.md), [`ADR-0006`](../decisions/0006-mcp-evidence-enrichment.md), [`ADR-0007`](../decisions/0007-agent-never-applies-remediation.md), [`finding-and-incident.md`](finding-and-incident.md), [`remediation-flow.md`](remediation-flow.md); read by [`../api/crds.md`](../api/crds.md), [`../components/agent/README.md`](../components/agent/README.md), [`../components/server/README.md`](../components/server/README.md), [`../components/mesh-mcp/README.md`](../components/mesh-mcp/README.md)

talam's operating principle: **every piece of state that matters is a Kubernetes object, and every action is a controller reacting to one.** Not a REST call that happens to also update a store, not a message on a queue — an object with a `spec` (desired/observed state) and a `status` (what happened), sitting in etcd, watchable with `kubectl get`, diffable, and reconcilable by exactly one owner. This doc is the map of that object graph: every object, what owns it, what references what, and — for the one place the model isn't fully closed yet — what's proposed to finish it.

This isn't a from-scratch design; it's the pattern [ADR-0005](../decisions/0005-crd-native-incidents-and-resolutions.md) established for incidents and remediation, generalized. Read that ADR first if you haven't — the constraint it exists to satisfy (talam-server never gets Kubernetes credentials into a spoke cluster, full stop) is why the object model has the shape it has, not a REST-first shape with objects bolted on.

## The tagging principle

"Which agent should act on this?" is answered by **where the object lives**, not by a label an agent has to filter on. Each cluster's agent is deployed by that cluster's operator, watching only that cluster's API server — an object created in cluster A's etcd is physically invisible to cluster B's agent. `MeshDiagnostics.spec.clusterName` (reconciled by the operator into the agent's `-cluster` flag) is what names the tag; the cluster boundary is what enforces it. No object in this model needs a `talam.dev/assigned-agent` label, because there's structurally only one agent that could ever see it.

The one place this genuinely widens is [ADR-0004](../decisions/0004-mesh-agnostic-analyzer-interface.md)'s multi-backend future (Linkerd, Cilium-ambient) *if* it ever means more than one agent process sharing one cluster (e.g. one per mesh backend). That's not built and not needed yet — v0.1 is one agent per cluster — but if it happens, a `talam.dev/backend: istio` label on `MeshDiagnostics` and a matching selector on the agent's watch is the natural extension, not a redesign.

## Objects, at a glance

| Object | Scope | Owner (writer) | Created by | Consumed by |
|---|---|---|---|---|
| [`MeshDiagnostics`](#meshdiagnostics) | Cluster | Human (or GitOps) | — | [Operator](../components/operator/README.md) |
| [`MeshFinding`](#meshfinding-proposed) *(proposed)* | Namespace | Agent | Agent's analyzer engine, per scan tick | Agent's own Reporter; `kubectl` |
| [`MeshIncident`](#meshincident) | Namespace | Agent | Agent's [CRDSync](../components/agent/README.md), from talam-server | Agent's IncidentReconciler; `kubectl`; dashboard (via server, not the CR) |
| [`MeshResolution`](#meshresolution) | Namespace | Agent | Agent's CRDSync, from talam-server | Agent's ResolutionReconciler; `kubectl` |
| [`ModelBinding`](#modelbinding) | Namespace | Human (or GitOps) | — | talam-server's LLM gateway |
| [`MCPServer`](#mcpserver) | Namespace | Human (or GitOps) | — | talam-server's evidence-enrichment step |
| [`TalamPolicy`](#talampolicy) | Namespace (server's cluster) | Human (or GitOps) | — | talam-server's policy registry, which sends each agent its policy set |

Everything below "Namespace" scope lives in the same namespace an agent's Deployment does (`talam-system` by default) — there's exactly one tenant per cluster in v0.1, so namespacing these mainly buys clean `kubectl` ergonomics and RBAC scoping, not multi-tenancy.

```mermaid
flowchart TB
    subgraph spoke["one spoke cluster"]
        MD["MeshDiagnostics\n(cluster-scoped)"]
        MF["MeshFinding × N\n(proposed)"]
        MI["MeshIncident"]
        MR["MeshResolution × N"]
        MD -->|"operator reconciles into"| Agent(("talam-agent"))
        Agent -->|"creates/updates,\none per fingerprint"| MF
        Agent -->|"CRDSync creates/updates"| MI
        Agent -->|"CRDSync creates/updates"| MR
        MR -->|"spec.incidentRef"| MI
        MI -->|"status.resolutionRefs\n(computed by IncidentReconciler)"| MR
    end
    subgraph hub["talam-server (in-cluster or standalone)"]
        SInc["Incident\n(REST object)"]
        SProp["RemediationProposal\n(REST object)"]
        MB["ModelBinding\n(if server runs in-cluster)"]
    end
    Agent -->|"reports findings, REST push"| SInc
    SInc -->|"explain + propose"| SProp
    Agent -->|"CRDSync pulls ?cluster=X, REST"| SInc
    Agent -->|"CRDSync pulls ?cluster=X, REST"| SProp
    Agent -->|"applies, reports outcome, REST"| SProp
    MB -.->|"polled"| SProp
```

The two REST arrows crossing the cluster boundary are the *only* non-object interaction in the whole system, and they exist for exactly one reason: talam-server has no credentials into the spoke cluster, so it cannot watch or write an object there even if we wanted it to. Everything on the spoke side of that boundary — detection, correlation status, remediation triggering, remediation outcome — is an object a controller reconciles.

## Object reference

### MeshDiagnostics

Cluster-scoped. The operator's only input; see [`../api/crds.md#meshdiagnostics`](../api/crds.md#meshdiagnostics) for the full schema. Relevant here only for what it *tags*: `spec.clusterName` is the value every `MeshFinding`/`MeshIncident`/`MeshResolution` this cluster's agent creates is implicitly scoped to (by living in this cluster at all), and `spec.serverEndpoint` is where the agent's Reporter and CRDSync both point.

### MeshFinding (proposed)

**Not implemented yet** — the gap this doc exists partly to name. Today, [`Finding`](finding-and-incident.md#finding) data only exists as: (a) an in-memory Go value inside the agent's scan loop, (b) a REST payload the Reporter pushes to talam-server, and (c) denormalized copies embedded in `MeshIncident.spec.findings` once talam-server's correlation and the Sync loop round-trip it back. There is no object a human or a local controller can watch that says "here's what this agent currently sees wrong," independent of talam-server being reachable — which is exactly the property `MeshFinding` was supposed to provide (it's been in [`../api/crds.md`](../api/crds.md) since before any code existed).

Proposed spec:

```go
type MeshFindingSpec struct {
    AnalyzerID  string
    Severity    Severity
    Resource    ResourceRef
    RelatedRefs []ResourceRef
    RawEvidence map[string]any
    DetectedAt  metav1.Time
}
type MeshFindingStatus struct {
    // Empty in v0.1 — a Finding doesn't have its own lifecycle distinct from
    // existing or not. Reserved for a future per-finding LLM explanation
    // that doesn't require correlation into an Incident first.
}
```

Owned and created entirely by the agent's analyzer engine, one object per `Finding.Fingerprint()` (the same fingerprint `internal/server/store.go` already uses), upserted every scan tick, never touching talam-server to exist. The Reporter keeps pushing to talam-server exactly as it does today — `MeshFinding` doesn't replace that transport, it just means the same data is *also* a local object, so `kubectl get meshfindings` works with the cluster fully network-partitioned from talam-server. `MeshIncident.spec.findings` would then plausibly shift from an embedded copy to a `[]LocalObjectReference` into `MeshFinding` objects, removing the one place data is currently duplicated across two objects — a normalization cleanup, not a behavior change.

This is real, scoped, buildable work (analyzer-engine change, RBAC grant, CRD YAML, tests, live validation) — flagging it here rather than building it unprompted; say the word and it's the natural next PR.

### MeshIncident

Namespaced. Full schema and example: [`../api/crds.md#meshincident--meshresolution`](../api/crds.md#meshincident--meshresolution). Agent-owned per [ADR-0005](../decisions/0005-crd-native-incidents-and-resolutions.md): `spec` (fingerprint, findings, firstSeen) and `status.{state,lastSeen,explanation,explainError}` are synced from talam-server's `Incident`; `status.{resolutionRefs,complete}` are computed entirely locally by `IncidentReconciler` from `MeshResolution` objects referencing it — no server round-trip for that half.

### MeshResolution

Namespaced. Full schema: [`../api/crds.md#meshincident--meshresolution`](../api/crds.md#meshincident--meshresolution). The CRD realization of `RemediationProposal`. talam-agent never applies `spec.patch` itself ([ADR-0007](../decisions/0007-agent-never-applies-remediation.md)) — this object is what an external system (GitOps controller, config pipeline, `kubectl` directly) subscribes to and acts on. `spec.approved` mirrors a human's dashboard decision but is advisory only; talam-agent never reads it to decide anything, because it never decides to act. `status.phase` mirrors the server until `status.outcome` goes non-empty — written by whatever external system applied the patch, not by talam — at which point `ResolutionReconciler` owns status exclusively; `status.outcomeReported` tracks whether talam-server has acknowledged the relayed result independently of whether the apply itself succeeded, so a network blip relaying the outcome gets retried without needing the external system to report twice.

### ModelBinding

Namespaced. Full schema: [`../api/crds.md#modelbinding`](../api/crds.md#modelbinding). The odd one out in this table — it's *server*-owned (talam-server polls and reads it, never the agent), and it only exists at all when talam-server runs in-cluster. Included here because it's still the same principle: which LLM backs the fleet is an object, not an environment variable, and changing it is `kubectl apply`, not a restart.

### MCPServer

Namespaced, server-owned like `ModelBinding`. Full schema: [`../api/crds.md#mcpserver`](../api/crds.md#mcpserver). Registers one MCP endpoint — `spec.toolset` tags what kind (`metrics`, `kubernetes`, `mesh`, `custom`) so [`internal/server/enrich`](../components/server/README.md)'s deterministic table can reference "the mesh server" generically. Per [ADR-0006](../decisions/0006-mcp-evidence-enrichment.md), this is the one place talam-server calls *into* a cluster rather than the reverse — see [`../components/mesh-mcp/README.md`](../components/mesh-mcp/README.md) for the purpose-built server this repo runs to be called.

### TalamPolicy

Namespaced, server-owned like `ModelBinding`, and lives on the server's cluster, not the spokes. Full schema: [`../api/crds.md#talampolicy`](../api/crds.md#talampolicy). Declares one control admins require. talam-server computes each cluster's policy set from these objects; agents fetch it, evaluate it, and report compliance. Agents never read a `TalamPolicy` object, only the set the server derives from them, so a spoke cluster needs no access to the server's cluster. See [`policy-and-compliance.md`](policy-and-compliance.md) and [ADR-0011](../decisions/0011-mesh-policies-and-compliance.md).

## Walking one incident end to end

1. Agent's analyzer engine finds an orphaned `DestinationRule` subset. *(Proposed: upserts a `MeshFinding`.)* Reporter pushes it to talam-server.
2. talam-server correlates by fingerprint into an `Incident`, calls the LLM gateway (explain, then propose), stores the result.
3. Agent's `CRDSync` pulls `?cluster=X`, creates a `MeshIncident` (spec = findings, status = explanation) and a `MeshResolution` (spec.approved = false).
4. A human reads the explanation and patch in the dashboard, clicks Approve. talam-server's REST store flips the proposal to `Approved`.
5. Next `CRDSync` tick: `MeshResolution.spec.approved` becomes `true` — advisory metadata only, nothing in talam reconciles on it.
6. Whatever external system is subscribed to `MeshResolution` in that cluster — a GitOps controller, a config pipeline, or a human running `kubectl` — applies the patch on its own, then writes `status.outcome=Applied`, `status.appliedBy`, `status.appliedAt` back onto the object.
7. `ResolutionReconciler` sees `status.outcome` go non-empty, relays it to talam-server, and records the value sent in `status.reportedOutcome`. A transient failure is retried with backoff; a permanent refusal is recorded in `status.relayError`. Neither path touches a mesh resource.
8. `IncidentReconciler` sees the referenced `MeshResolution` has an outcome, sets `MeshIncident.status.complete = true`.
9. Next scan: the orphaned subset is gone, the finding clears, talam-server marks the `Incident` `Resolved` — independently computing the same `Complete` value the CR already has, so `kubectl` and the dashboard never disagree.

Every step past #2 is an object write a controller made in reaction to another object changing, except #6 — the one step in this walk that talam doesn't perform or control at all ([ADR-0007](../decisions/0007-agent-never-applies-remediation.md)). Step 2 and the two REST legs of #3/#7 are the only places this crosses the trust boundary ADR-0001 draws — and they're pull/push REST calls specifically *because* an object can't be watched across a boundary neither side has credentials to cross.
