# Policies and compliance

**Related:** reads [ADR-0011](../decisions/0011-mesh-policies-and-compliance.md), [`analyzer-interface.md`](analyzer-interface.md); read by [`../api/policy-catalog.md`](../api/policy-catalog.md), [`../api/crds.md`](../api/crds.md), [`../components/agent/README.md`](../components/agent/README.md), [`../components/server/README.md`](../components/server/README.md)

An **analyzer** finds something broken. A **policy** states something an admin requires, such as "mTLS is STRICT everywhere", and talam reports whether each cluster's configuration actually enforces it. talam never enforces a policy itself; it audits and reports.

```mermaid
flowchart LR
    Admin(["Mesh admin"])
    TP[("TalamPolicy<br/>server's cluster")]
    Server(["talam-server"])
    Agent(["talam-agent<br/>each cluster"])
    Snap{{"Mesh snapshot<br/>same one analyzers read"}}
    Console["Console:<br/>Compliance view"]
    Inc["Incident<br/>if raiseIncident"]

    Admin -- "kubectl apply" --> TP
    TP -- "read by" --> Server
    Server -- "policy set<br/>for this cluster" --> Agent
    Agent -- "evaluates<br/>checks against" --> Snap
    Agent -- "compliance<br/>report" --> Server
    Server --> Console
    Server -. "violations" .-> Inc

    classDef srv fill:#134e4a,color:#fff,stroke:#075985
    classDef ag fill:#0f766e,color:#fff,stroke:#075985
    classDef crd fill:#fff8dc,stroke:#f59e0b
    classDef k8s fill:#f3f4f6,stroke:#0b1220
    classDef ext fill:#7c3aed,color:#fff,stroke:#5b21b6
    class Server srv
    class Agent ag
    class TP crd
    class Snap,Console,Inc k8s
    class Admin ext
```

## The pieces

**Policy** (`TalamPolicy`, [CRD](../api/crds.md#talampolicy)): one required control. It names a built-in **check** and its parameters, and says which clusters and namespaces are in scope, which exceptions are accepted, and whether violations should open incidents. Policies live in talam-server's namespace, on the server's cluster.

**Check** (`policy.Check` in [`pkg/policy`](../../pkg/policy/types.go)): deterministic Go code that evaluates one kind of policy against a [`MeshSnapshot`](analyzer-interface.md). It mirrors the `Analyzer` interface, with no network or LLM calls, and is tested against fixture snapshots:

```go
type Check interface {
    ID() string                     // e.g. "istio.mtls.strict"
    Backend() mesh.MeshBackend
    ValidateParams(params map[string]any) error
    Evaluate(ctx context.Context, snap *mesh.MeshSnapshot, scope Scope, params map[string]any) ([]Result, error)
}
```

Checks evaluate **effective** configuration, the way the mesh resolves it: a Compliant result means the configuration Istio actually applies enforces the control, not that some matching object exists. Enforcement itself happens in the proxy, so a STRICT namespace still accepts plaintext on a pod with no proxy; pair `istio.mtls.strict` with `istio.workload.in-mesh`. Each check declares which resources it reads; if the agent couldn't list one this scan, the check reports `Error` instead of guessing. The built-in checks are listed in the [policy catalog](../api/policy-catalog.md).

**Policy set**: every policy that selects one cluster, with a content-hash version. The server computes it and pushes it to the agent over Telltale, on connect and whenever it changes.

**Compliance report**: one agent's evaluation of its whole policy set against one snapshot. It holds one **result** per target plus a **summary** per policy. Like a findings report, it replaces the cluster's previous report.

## Result statuses

| Status | Meaning | Counts as compliant? |
|---|---|---|
| `Compliant` | The configuration enforces the control. | Yes |
| `NonCompliant` | It doesn't; the message says why. | No |
| `Exempt` | It doesn't, but an unexpired, attributed exemption accepts that. | Yes, and shown separately |
| `NotApplicable` | Nothing in scope (no namespace matched). | Neither |
| `Error` | Couldn't evaluate: unknown check, bad params, wrong backend, or the check failed. | **No, never** |

A policy's summary is `Error` if any result errored, else `NonCompliant` if any result is, else `Compliant` if anything was checked, else `NotApplicable`.

## Scope

- **Clusters** are selected on the server by name (`spec.clusters.names`; empty means all). An agent only ever receives policies that apply to it.
- **Namespaces** are selected on the agent with `spec.namespaces.matchLabels` and `spec.namespaces.exclude`. If `exclude` is omitted, `kube-system`, `kube-public` and `kube-node-lease` are excluded. Set `exclude: []` to include them.

## Exemptions

An exemption accepts non-compliance for one namespace, or one resource in it (`kind` plus `name`). `reason`, `approvedBy` and `expires` are all required. An expired exemption stops applying on its own, so its results go back to `NonCompliant`: a forgotten review shows up as a failure, never as a permanent waiver.

## From violation to incident

With `raiseIncident: true`, each `NonCompliant` result becomes an incident whose analyzer ID is `policy/<policy name>`. From there it follows the normal path: the LLM explains it and may propose a patch, a human approves, and an external system applies it ([ADR-0007](../decisions/0007-agent-never-applies-remediation.md)).

Policy incidents open and resolve only through compliance reports. A policy whose evaluation errored doesn't resolve its incidents, because it didn't look.

## When the server is unreachable

The agent keeps evaluating the last policy set it received and sends the report when the server is back. Each report names the policy set version it evaluated. The console marks a cluster's report **stale** when that differs from what the server would send the cluster now.

An agent that has never received a set sends nothing, rather than claiming compliance with policies it hasn't seen.

The server, in turn, never sends a policy set until it has read its `TalamPolicy` objects once (until then it sends none, never an empty one), and only a report that evaluated the set it holds now can open or resolve policy incidents. Other reports are kept and shown as stale. See [ADR-0011](../decisions/0011-mesh-policies-and-compliance.md#only-an-evaluation-that-looked-can-close-an-incident).

## What a compliance result does not tell you

Results describe **configuration**, not traffic. A STRICT PeerAuthentication that a proxy hasn't received yet reads as compliant. The `sidecar.xds-drift` analyzer exists for that gap.
