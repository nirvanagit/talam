# Component: operator

**Related:** reads [`ADR-0001`](../../decisions/0001-server-agent-operator-split.md); links to [`../agent/README.md`](../agent/README.md), [`../../api/crds.md`](../../api/crds.md)

The operator is deliberately dumb. It's a standard Kubernetes controller-runtime reconciliation loop whose only responsibility is making the cluster match a [`TalamAgent`](../../api/crds.md#talamagent) custom resource ([ADR-0001](../../decisions/0001-server-agent-operator-split.md)).

## Reconciles

| Reconciles | Responsibility |
|---|---|
| [`TalamAgent`](../../api/crds.md#talamagent) | Top-level CR: which server to report to and with which Telltale credentials, when it scans. The operator mounts the credentials Secret read-only into the agent, which runs as non-root with a read-only root filesystem and no capabilities. It refuses a `TalamAgent` without `spec.telltale` and says so in `status.message`. |
| Agent Deployment | Creates/updates the [talam-agent](../agent/README.md) Deployment, ServiceAccount, and RBAC (ClusterRole scoped to read-only on core + Istio API groups, plus the status of its own `TalamAgent` — see [`../../concepts/security-model.md`](../../concepts/security-model.md)). Every object it creates is owned by its `TalamAgent`, so deleting that object garbage-collects them, including the cluster-wide grant. After an upgrade from v0.1.0 it takes over the objects that a `MeshDiagnostics` of the same name owned; it never takes over an object without its own `talam.dev/managed-by` label. |
| Agent health | Watches agent readiness; flips `TalamAgent.status.agentHealthy`; restarts on crash-loop beyond a backoff threshold. |
| Upgrade rollout | Agents without `spec.agentImage` run the operator's version, so they follow when the operator is upgraded. The release's install file gives the operator that agent image with its digest (`-agent-image`), so the agent runs the exact build that was released. If you change the operator's image yourself instead of applying that file, change `-agent-image` with it, or agents stay on the old version. Without the flag, the operator uses its own release's tag. |

## What it deliberately does not do

The operator never reads mesh diagnostic data and never calls an LLM. That's not an oversight — see [ADR-0001](../../decisions/0001-server-agent-operator-split.md) for why the boundary is drawn here: a bug in the operator can't leak mesh topology or trigger an unwanted remediation, because it has no code path to either.

## Owns

- `TalamAgent` CRD definition — see [`../../api/crds.md#talamagent`](../../api/crds.md#talamagent) for the schema and an example manifest.
