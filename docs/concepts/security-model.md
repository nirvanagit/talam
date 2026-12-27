# Security model

**Related:** reads [`ADR-0001`](../decisions/0001-server-agent-operator-split.md), [`ADR-0007`](../decisions/0007-agent-never-applies-remediation.md), [`ADR-0011`](../decisions/0011-mesh-policies-and-compliance.md), [`ADR-0012`](../decisions/0012-fleet-console-and-investigation-trace.md); read by [`../components/agent/README.md`](../components/agent/README.md), [`../components/server/README.md`](../components/server/README.md), [`finding-and-incident.md`](finding-and-incident.md)

The server/agent/operator split ([ADR-0001](../decisions/0001-server-agent-operator-split.md)) exists partly to keep trust boundaries small and legible. These mechanisms enforce it:

## Agent RBAC

The agent's `ClusterRole` is **read-only** (`get`/`list`/`watch`) on core resources and Istio API groups — full stop. Since [ADR-0007](../decisions/0007-agent-never-applies-remediation.md), the agent never applies remediation itself, so it holds no write verb on any mesh resource, not even a scoped one — never `Secret`, never RBAC objects, and now never `DestinationRule`/`VirtualService`/`Gateway`/`ServiceEntry` either. Its only write access is to talam's own CRDs (`MeshIncident`/`MeshResolution`, both status and spec, namespaced to `talam-system`). A compromised or buggy agent cannot mutate mesh configuration; the worst it can do is misreport findings or drop an outcome relay. Defined alongside the agent's Deployment; see [`../components/agent/README.md`](../components/agent/README.md).

## Agent ↔ server transport

**v0.1:** plain HTTP with no authentication. The server accepts any request and trusts the `cluster` field a request claims. Don't expose talam-server beyond a trusted network until this is fixed.

**Planned ([ADR-0010](../decisions/0010-telltale-agent-server-protocol.md)):** the agent opens one gRPC stream to the server, authenticated with a per-cluster bearer token (mTLS later). The server derives the cluster's identity from that credential, never from message contents, so one cluster can't report as another, and a compromised agent's token can be revoked without affecting the rest of the fleet.

## Evidence redaction

Collectors strip `Secret` contents and header/payload bodies before evidence ever reaches the [`Finding.RawEvidence`](finding-and-incident.md#finding) field — only config shape and metadata are eligible to leave the cluster, and only config shape and metadata are what the LLM gateway ever sees.

## Approval audit trail

Every [`RemediationProposal`](remediation-flow.md), its approver identity, and the outcome reported back by whatever external system applied it are retained in the server's history store — remediation is always attributable to a person and a system, not just to "talam." Since talam never executes the apply itself ([ADR-0007](../decisions/0007-agent-never-applies-remediation.md)), a second boundary applies here too: talam's audit trail covers everything up to and including approval and the reported outcome, not the mechanics of the apply itself — that's the subscribing system's own audit responsibility.

## Policies audit, never enforce

A `TalamPolicy` adds no permission anywhere. The agent evaluates policies with the same read-only RBAC its analyzers use (plus `get`/`list`/`watch` on namespaces, for namespace scoping) and reports the result. It never blocks, admits or changes a resource ([ADR-0011](../decisions/0011-mesh-policies-and-compliance.md)). Policy incidents are derived on the server from its own copy of the policy set, so an agent can't choose which violations get escalated, and a findings report can't create or close a policy incident.

## Console: displayed data is untrusted

Resource names from clusters, MCP tool results, LLM output and typed reasons all reach the console, and any of them can be written by someone other than the viewer. The console builds the page with `textContent` only, a test forbids HTML-parsing APIs in its code, and it is served with a Content-Security-Policy that allows no inline script or style, no third-party loads and no framing ([ADR-0012](../decisions/0012-fleet-console-and-investigation-trace.md)). Injected markup is shown as text and could not run even if it reached the page.

The investigation trace stores and serves the prompts and MCP tool results behind each incident, which talam previously sent to the LLM and dropped. That widens what the server holds: anything a registered `MCPServer` tool returns ends up in the store and the console. Until authentication arrives with [ADR-0010](../decisions/0010-telltale-agent-server-protocol.md) Phase 1, keep the console on a trusted network; after that, access is scoped per cluster.
