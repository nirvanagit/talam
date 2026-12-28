# Component: agent

**Related:** reads [`ADR-0001`](../../decisions/0001-server-agent-operator-split.md), [`ADR-0005`](../../decisions/0005-crd-native-incidents-and-resolutions.md), [`ADR-0007`](../../decisions/0007-agent-never-applies-remediation.md), [`ADR-0011`](../../decisions/0011-mesh-policies-and-compliance.md), [`../../concepts/analyzer-interface.md`](../../concepts/analyzer-interface.md), [`../../concepts/finding-and-incident.md`](../../concepts/finding-and-incident.md), [`../../concepts/remediation-flow.md`](../../concepts/remediation-flow.md); links to [`../operator/README.md`](../operator/README.md), [`../server/README.md`](../server/README.md), [`../../api/analyzer-catalog.md`](../../api/analyzer-catalog.md), [`../../api/crds.md`](../../api/crds.md#meshincident--meshresolution), [`../../concepts/object-model.md`](../../concepts/object-model.md)

One agent per cluster (not per namespace) keeps the footprint low while still giving each mesh boundary its own credential and blast radius ([`../../concepts/security-model.md`](../../concepts/security-model.md)). The agent runs the analyzer engine locally and ships structured [Findings](../../concepts/finding-and-incident.md), not raw dumps — that keeps the wire format small and keeps raw cluster secrets from ever leaving the cluster.

## Subsystems

| Subsystem | Job |
|---|---|
| Collectors | Kube API watcher (Istio CRDs: VirtualService, DestinationRule, Gateway, PeerAuthentication, AuthorizationPolicy, ServiceEntry, Sidecar), istiod debug/xDS endpoints, Envoy admin API sampling, Prometheus/telemetry query client. |
| Analyzer engine | Runs the registered [`Analyzer`](../../concepts/analyzer-interface.md) set — see [`../../api/analyzer-catalog.md`](../../api/analyzer-catalog.md) for the concrete v0.1 set — against collected state on each scan tick or watch-triggered event; produces `Finding` objects. |
| Policy engine | Evaluates the policy set talam-server pushes over Telltale with the built-in [checks](../../api/policy-catalog.md), against each scan's snapshot and at once when a new set arrives, and sends a compliance report when it changes (and every 5 minutes regardless). Keeps evaluating the last set it received if the server is unreachable. Audits only; never enforces ([ADR-0011](../../decisions/0011-mesh-policies-and-compliance.md)). |
| Local cache | Short-lived in-memory snapshot of mesh state for correlation (e.g. matching a `DestinationRule` subset to live pod labels) — no persistent DB in the agent. |
| Telltale client | Holds one gRPC stream to [talam-server](../server/README.md) ([ADR-0010](../../decisions/0010-telltale-agent-server-protocol.md)): TLS 1.3, verified against the CA in its credentials Secret, with the cluster's bearer token. Sends each scan's complete findings with every analyzer's status (ran, skipped, errored), one report in flight, replaced by a newer scan rather than queued; resends on every new stream and every 5 minutes. Never resends a report the server refused. Reconnects with jittered backoff (1–60 s), waits 5 minutes if another agent for the same cluster superseded it, and reconnects at once when its token Secret changes. Never blocks scanning. |
| CRD Sync | Pulls this cluster's `Incident`/`RemediationProposal` objects from talam-server and mirrors them into local [`MeshIncident`/`MeshResolution`](../../api/crds.md#meshincident--meshresolution) CRs — the only place server state enters the cluster, and it's a pull, never a push ([ADR-0005](../../decisions/0005-crd-native-incidents-and-resolutions.md)). |
| Resolution reconciler | Watches local `MeshResolution` objects for `status.outcome` becoming non-empty — set by whatever **external system** applied the patch, never by the agent itself ([ADR-0007](../../decisions/0007-agent-never-applies-remediation.md)) — and relays it to talam-server (`POST /v1/proposals/{id}/outcome`). It never touches a mesh resource; the agent holds no write RBAC on any Istio CRD. |
| Incident reconciler | Watches local `MeshIncident` objects and rolls up `status.complete` from the `MeshResolution` objects referencing each one (true once every referenced resolution has a non-empty `status.outcome`), entirely locally, no server round-trip needed. |

## Scan cadence

Configurable per analyzer via `Trigger()` — cheap checks like "subset has zero endpoints" run on watch events (near-real-time); expensive checks like full xDS-config-vs-intent diffing run on a longer interval (default 5 min).

## Deployed by

The agent doesn't deploy itself — see [`../operator/README.md`](../operator/README.md) for how it's installed, configured, and kept healthy.
