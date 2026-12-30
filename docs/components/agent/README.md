# Component: agent

**Related:** reads [`ADR-0001`](../../decisions/0001-server-agent-operator-split.md), [`ADR-0007`](../../decisions/0007-agent-never-applies-remediation.md), [`ADR-0010`](../../decisions/0010-telltale-agent-server-protocol.md), [`ADR-0011`](../../decisions/0011-mesh-policies-and-compliance.md), [`ADR-0013`](../../decisions/0013-vulnerability-watch.md), [`ADR-0014`](../../decisions/0014-blast-radius.md), [`../../concepts/analyzer-interface.md`](../../concepts/analyzer-interface.md), [`../../concepts/finding-and-incident.md`](../../concepts/finding-and-incident.md), [`../../concepts/remediation-flow.md`](../../concepts/remediation-flow.md); links to [`../operator/README.md`](../operator/README.md), [`../server/README.md`](../server/README.md), [`../../api/analyzer-catalog.md`](../../api/analyzer-catalog.md), [`../../api/crds.md`](../../api/crds.md#talamagent), [`../../concepts/object-model.md`](../../concepts/object-model.md)

One agent per cluster (not per namespace) keeps the footprint low while still giving each mesh boundary its own credential and blast radius ([`../../concepts/security-model.md`](../../concepts/security-model.md)). The agent runs the analyzer engine locally and ships structured [Findings](../../concepts/finding-and-incident.md), not raw dumps — that keeps the wire format small and keeps raw cluster secrets from ever leaving the cluster.

## Subsystems

| Subsystem | Job |
|---|---|
| Collectors | Kube API watcher (Istio CRDs: VirtualService, DestinationRule, Gateway, PeerAuthentication, AuthorizationPolicy, ServiceEntry, Sidecar), istiod debug/xDS endpoints, Envoy admin API sampling, Prometheus/telemetry query client. |
| Analyzer engine | Runs the registered [`Analyzer`](../../concepts/analyzer-interface.md) set — see [`../../api/analyzer-catalog.md`](../../api/analyzer-catalog.md) for the full list — against collected state on each scan tick or watch-triggered event; produces `Finding` objects. |
| Policy engine | Evaluates the policy set talam-server pushes over Telltale with the built-in [checks](../../api/policy-catalog.md), against each scan's snapshot and at once when a new set arrives, and sends a compliance report when it changes (and every 5 minutes regardless). Keeps evaluating the last set it received if the server is unreachable. Audits only; never enforces ([ADR-0011](../../decisions/0011-mesh-policies-and-compliance.md)). |
| Local cache | Short-lived in-memory snapshot of mesh state for correlation (e.g. matching a `DestinationRule` subset to live pod labels) — no persistent DB in the agent. |
| Inventory | After each scan, reports which mesh versions run: component, image tag, workload and pod count. Also the versions of the API server, of the nodes (with their number, not their names) and of ingress-nginx. Never the image's registry or name, and nothing about other containers. The server compares them with published vulnerabilities ([ADR-0013](../../decisions/0013-vulnerability-watch.md), [ADR-0017](../../decisions/0017-more-vulnerability-sources.md)). |
| Blast radius | After each scan, works out what each workload could reach if it were taken over, from NetworkPolicies, AuthorizationPolicies, PeerAuthentications and pod annotations (`internal/reach`), and reports it. Reads configuration only; it sends no traffic ([ADR-0014](../../decisions/0014-blast-radius.md)). |
| Traffic reader | Off unless `TalamAgent.spec.telemetry.enabled` is set. Every minute reads two request counters from port 15090 of each sidecar and gateway, and reports who called whom, how often, and how many calls were refused or not found. If the mesh's owner has Istio [add the address](../../threatfox.md#also-check-encrypted-calls) of calls to unknown hosts, reports that too. Never paths, headers or bodies ([ADR-0015](../../decisions/0015-traffic-watch.md)). |
| Telltale client | Holds one gRPC stream to [talam-server](../server/README.md) ([ADR-0010](../../decisions/0010-telltale-agent-server-protocol.md)): TLS 1.3, verified against the CA in its credentials Secret, with the cluster's bearer token. It is the agent's only connection to the server. Sends each scan's complete findings with every analyzer's status (ran, skipped, errored), one report in flight, replaced by a newer scan rather than queued; resends on every new stream and every 5 minutes. Resends a report the server refused only once per new stream. Reconnects with jittered backoff (1–60 s), waits 5 minutes if another agent for the same cluster superseded it, and reconnects at once when its token Secret changes. Never blocks scanning. |
| Tools | Serves read-only MCP tools to talam-server over a second stream on the same connection, plus the listed tools of any registered `MCPServer`. Enforces the cluster owner's limits on every call and logs it ([tools](tools.md)). |
| Status reporter | Writes the `Connected`, `Superseded` and `ReportsAccepted` [conditions](../../api/crds.md#talamagent) to the status of its own `TalamAgent`, so `kubectl` shows why a cluster isn't reporting. This and the status of `MCPServer` objects are the agent's only writes to the Kubernetes API. |

## Scan cadence

Configurable per analyzer via `Trigger()` — cheap checks like "subset has zero endpoints" run on watch events (near-real-time); expensive checks like full xDS-config-vs-intent diffing run on a longer interval (default 5 min).

## Deployed by

The agent doesn't deploy itself — see [`../operator/README.md`](../operator/README.md) for how it's installed, configured, and kept healthy.
