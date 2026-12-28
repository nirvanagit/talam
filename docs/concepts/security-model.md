# Security model

**Related:** reads [`ADR-0001`](../decisions/0001-server-agent-operator-split.md), [`ADR-0007`](../decisions/0007-agent-never-applies-remediation.md), [`ADR-0011`](../decisions/0011-mesh-policies-and-compliance.md), [`ADR-0012`](../decisions/0012-fleet-console-and-investigation-trace.md); read by [`../components/agent/README.md`](../components/agent/README.md), [`../components/server/README.md`](../components/server/README.md), [`finding-and-incident.md`](finding-and-incident.md)

The server/agent/operator split ([ADR-0001](../decisions/0001-server-agent-operator-split.md)) exists partly to keep trust boundaries small and legible. These mechanisms enforce it:

## Agent RBAC

The agent's `ClusterRole` is **read-only** (`get`/`list`/`watch`) on core resources and Istio API groups — full stop. Since [ADR-0007](../decisions/0007-agent-never-applies-remediation.md), the agent never applies remediation itself, so it holds no write verb on any mesh resource, not even a scoped one — never `Secret`, never RBAC objects, and now never `DestinationRule`/`VirtualService`/`Gateway`/`ServiceEntry` either. Its only write access is to talam's own CRDs (`MeshIncident`/`MeshResolution`, both status and spec, namespaced to `talam-system`). A compromised or buggy agent cannot mutate mesh configuration; the worst it can do is misreport findings or drop an outcome relay. Defined alongside the agent's Deployment; see [`../components/agent/README.md`](../components/agent/README.md).

## Agent ↔ server transport

Agents report over **Telltale** ([ADR-0010](../decisions/0010-telltale-agent-server-protocol.md)), a gRPC stream the agent opens to the server's port 9443. The server never connects to a cluster.

- **Encrypted, TLS 1.3 only.** The port refuses plaintext and older TLS versions. The agent verifies the server's certificate against the CA bundle in its own Secret, so a server that can't present a certificate from that CA never sees the token.
- **Authenticated per cluster.** Each cluster has its own bearer token. The server stores only SHA-256 hashes of tokens and takes the cluster's identity from the token alone, never from message contents. One cluster can't report as another, and a stream with no token or an unknown one is refused (`UNAUTHENTICATED`) before any message is read.
- **Rotation and revocation.** A cluster can hold two valid tokens while one is rotated. Removing a hash ends that cluster's stream once the server sees the change: the kubelet first updates the mounted Secret (typically about a minute), and the server rereads it every 10 seconds. A stream still in its handshake is refused too. For an urgent revocation, also restart talam-server (`kubectl -n talam-system rollout restart deploy/talam-server`): the new pod mounts the current Secret. Every stream ends after at most 30 minutes anyway, so it reauthenticates. A token file with more than two hashes, or a hash listed under two clusters, is refused rather than guessed at.
- **Nothing secret in logs.** Neither side logs a token or a hash. The server logs refused streams with the peer address only. `talamctl telltale token` writes the token to a file with mode 0600 and prints only the hash.
- **Bounded.** One stream per cluster; at most 16 handshakes in progress; a Hello within 10 seconds; messages over 4 MiB refused.

The CA key never enters the cluster: `talamctl telltale ca` writes it to the admin's machine. The server's certificate Secret and the token-hash Secret are mounted read-only into talam-server. The server's Role reads Secrets by name only (the LLM and MCP credentials), so it can't read the plaintext token of an agent in the same namespace; if you add names to that Role, never add `talam-agent-credentials`. The agent's credentials Secret is mounted read-only into the agent, which runs as a non-root user with a read-only root filesystem and no capabilities.

**The server certificate expires** (365 days by default), and no agent can connect once it has. The server logs the expiry date, warns every hour during the last 30 days, and shows it as `telltaleCertNotAfter` in `GET /v1/stats`. [Renewing it](../install.md#2-create-the-telltale-credentials) with the same CA needs no change on the agents.

**Not yet authenticated or encrypted:** the REST API and console on port 8443, which `talamctl`, external systems and the agent's incident mirror and outcome relay use. Over that port any client can record an outcome for any cluster's proposal, so "one cluster can't act as another" holds for Telltale only. That is fixed in the next part of ADR-0010 Phase 1. Until then, keep port 8443 on a trusted network, and don't connect remote clusters: their agents would need to reach it.

## Evidence redaction

Collectors strip `Secret` contents and header/payload bodies before evidence ever reaches the [`Finding.RawEvidence`](finding-and-incident.md#finding) field — only config shape and metadata are eligible to leave the cluster, and only config shape and metadata are what the LLM gateway ever sees.

## Approval audit trail

Every [`RemediationProposal`](remediation-flow.md), its approver identity, and the outcome reported back by whatever external system applied it are retained in the server's history store — remediation is always attributable to a person and a system, not just to "talam." Since talam never executes the apply itself ([ADR-0007](../decisions/0007-agent-never-applies-remediation.md)), a second boundary applies here too: talam's audit trail covers everything up to and including approval and the reported outcome, not the mechanics of the apply itself — that's the subscribing system's own audit responsibility.

## Policies audit, never enforce

A `TalamPolicy` adds no permission anywhere. The agent evaluates policies with the same read-only RBAC its analyzers use (plus `get`/`list`/`watch` on namespaces, for namespace scoping) and reports the result. It never blocks, admits or changes a resource ([ADR-0011](../decisions/0011-mesh-policies-and-compliance.md)). Policy incidents are derived on the server from its own copy of the policy set, so an agent can't choose which violations get escalated, and a findings report can't create or close a policy incident.

## Console: displayed data is untrusted

Resource names from clusters, MCP tool results, LLM output and typed reasons all reach the console, and any of them can be written by someone other than the viewer. The console builds the page with `textContent` only, a test forbids HTML-parsing APIs in its code, and it is served with a Content-Security-Policy that allows no inline script or style, no third-party loads and no framing ([ADR-0012](../decisions/0012-fleet-console-and-investigation-trace.md)). Injected markup is shown as text and could not run even if it reached the page.

The investigation trace stores and serves the prompts and MCP tool results behind each incident, which talam previously sent to the LLM and dropped. That widens what the server holds: anything a registered `MCPServer` tool returns ends up in the store and the console. Until REST authentication arrives with [ADR-0010](../decisions/0010-telltale-agent-server-protocol.md) Phase 1, keep the console on a trusted network; after that, access is scoped per cluster.
