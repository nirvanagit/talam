# ADR-0010: Telltale — agent and server talk over one agent-initiated gRPC stream; incident state lives only on the server

**Status:** Accepted, not yet implemented.
**Supersedes:** [ADR-0008](0008-kubernetes-native-fleet-transport.md) in full; the incident CRDs from [ADR-0005](0005-crd-native-incidents-and-resolutions.md); the REST agent↔server transport from [ADR-0001](0001-server-agent-operator-split.md); the evidence-gathering mechanism in [ADR-0009](0009-agent-side-evidence-gathering-and-fleet-correlation.md) and the placement in [ADR-0006](0006-mcp-evidence-enrichment.md); the `MeshResolution` hand-off in [ADR-0007](0007-agent-never-applies-remediation.md).
**Unchanged:** the agent/server/operator split and its trust direction (ADR-0001), deterministic detection (ADR-0002), and talam never applying a fix itself (ADR-0007).
**Related:** affects [`../components/agent/README.md`](../components/agent/README.md), [`../components/server/README.md`](../components/server/README.md), [`../components/operator/README.md`](../components/operator/README.md), [`../components/mesh-mcp/README.md`](../components/mesh-mcp/README.md), [`../api/crds.md`](../api/crds.md), [`../concepts/security-model.md`](../concepts/security-model.md)

## Context

Three problems with v0.1 and the designs that followed it:

1. **Every incident is stored twice**, once in talam-server's store and once as a `MeshIncident`/`MeshResolution` mirror in the cluster. Most of the agent's code is sync loops and rules about which side owns which field. ADR-0008 would have made this worse: cross-cluster credentials, a namespace per cluster, and two copies of `MeshResolution`.
2. **The agent↔server channel has no authentication or TLS.** The server trusts whatever `cluster` a request claims. (`security-model.md` described mTLS, but the code never had it.)
3. **The server does the reasoning but can't ask follow-up questions.** It only sees what the agent chose to send, plus whatever it can reach through `talam-mesh-mcp`, which means reaching into the cluster.

## Decision

### Roles

- **talam-agent** (one per cluster, no LLM): watches the mesh and runs the deterministic analyzers, sends findings, hosts read-only MCP tools, dials out, and keeps buffering while the server is unreachable. `talam-mesh-mcp`'s tools move into the agent; there is no separate MCP deployment.
- **talam-server** (central): correlation, the LLM's explain and propose steps, approvals, fleet history, and external integrations (GitHub, Argo; each its own future ADR).
- **talam-operator** (one per cluster): deploys the agent from a `TalamAgent`. Unchanged apart from the rename.

### CRDs: three, all configuration

| CRD | Where | Read by | Purpose |
|---|---|---|---|
| `TalamAgent` (renamed from `MeshDiagnostics`) | Each cluster | Operator | Deploy an agent; server address; credential `Secret` |
| `ModelBinding` | Server's cluster | Server | The one LLM provider/model used for every incident |
| `MCPServer` | Each cluster | Agent | Extra in-cluster MCP servers (e.g. a metrics MCP) the agent proxies to the server alongside its built-in tools |

`MeshIncident` and `MeshResolution` are removed, along with the agent's CRD sync, incident reconciler, resolution reconciler and outcome relay.

### Telltale

One long-lived, bidirectional gRPC stream. **The agent always dials; the server never does** — the same shape as Envoy and istiod's xDS.

```proto
package telltale.v1;

service Telltale {
  rpc Connect(stream AgentMessage) returns (stream ServerMessage);
}

message AgentMessage {
  oneof msg {
    Hello          hello      = 1;  // agent version, mesh backend
    FindingsReport report     = 2;  // complete current findings, every scan
    McpFrame       mcp_result = 3;  // MCP JSON-RPC response
  }
}

message ServerMessage {
  oneof msg {
    Welcome  welcome     = 1;  // session accepted
    Ack      ack         = 2;  // report received, by nonce
    Nack     nack        = 3;  // report rejected, with reason
    McpFrame mcp_request = 4;  // MCP JSON-RPC request
  }
}

message FindingsReport {
  string version = 1;                     // increases with every scan
  string nonce   = 2;                     // echoed back in Ack/Nack
  google.protobuf.Timestamp scanned_at = 3;
  repeated Finding findings = 4;          // empty = this cluster scanned clean
}

message McpFrame { bytes jsonrpc = 1; }   // one MCP JSON-RPC message, verbatim
```

Rules:

- **State of the world, not deltas.** Each report is the full current set, so an empty report means "clean" (keeping today's auto-resolve), and reconnecting is just resending the latest report.
- **ACK/NACK by nonce.** The agent keeps a report until the server acks its nonce.
- **Identity comes from the connection.** The server identifies the cluster from its credential (a per-cluster bearer token in gRPC metadata now, mTLS later), never from a field the agent fills in. There is no `cluster` field in `Hello` on purpose.
- **Server questions are MCP calls, tunneled.** The server sends MCP JSON-RPC requests down the stream and the agent answers them. To the server's LLM, each cluster looks like an ordinary MCP server, with no inbound connection to the cluster. The allowlist is the set of tools the agent exposes, and the agent's RBAC stays read-only, so even a compromised server can only ask questions the agent is already allowed to answer.

### Remediation hand-off

External systems use the server's existing REST API instead of `MeshResolution`:

- `GET /v1/proposals?state=Approved` to fetch approved fixes
- `POST /v1/proposals/{id}/outcome` to report what happened

talam still never applies a fix. Reporting an outcome is optional for correctness: if the fix worked, the finding disappears from the agent's next report and the incident resolves.

The dashboard, `talamctl`, and these external-system calls stay REST. Telltale carries agent↔server traffic only.

### Open question: who chooses the server's questions?

- **Code only** (ADR-0006 today): a fixed table maps each analyzer to the evidence to fetch. Predictable and cheap, but the LLM can't follow up.
- **Code first, then LLM follow-ups within a cap:** the table fetches the first evidence bundle, then the LLM may make a capped number of further tool calls. More useful, but it reverses ADR-0006's "never agentic" rule.

The safety risk of LLM follow-ups is bounded by the tool allowlist and read-only RBAC; the real costs are less predictable spend and run-to-run variation. Recommendation: the second option. To be settled before Phase 2.

## Consequences

**Gains**
- Incident state exists in exactly one place, and the agent's sync machinery is deleted.
- Each cluster has an authenticated identity, which closes the "claim any cluster" gap.
- The server can ask clusters questions without any inbound access to them.
- One per-cluster component instead of two (agent plus mesh-mcp).

**Costs**
- No `kubectl get meshincidents` inside clusters; incidents are visible through the server only.
- External systems need network access to the server, rather than watching a local CRD.
- gRPC over HTTP/2 has to pass through whatever load balancers sit in front of the server.
- Each stream is pinned to one server replica. That's fine with one replica; with several, MCP calls must be routed to the replica holding that cluster's stream.
- A protocol of our own to version and maintain, instead of a plain POST.

**Implementation phases**
1. The proto, the server listener and session registry, the agent client with reconnect and backoff, reports with ACK/NACK, token auth, and the `TalamAgent` rename. Remove the incident CRDs and sync loops.
2. MCP tunneling: move mesh-mcp's tools into the agent, proxy `MCPServer` registrations, and replace the server's direct mesh-mcp calls.
3. Maybe later: the server pushing agent config down the stream. Until then, `TalamAgent` stays the only source of agent config.
