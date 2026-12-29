# ADR-0010: Telltale — agent and server talk over one agent-initiated gRPC connection; incident state lives only on the server

**Status:** Accepted, with the amendments [below](#amendments-made-while-implementing). The open question is resolved [below](#open-question-who-chooses-the-servers-tool-calls). Implemented in three pull requests (see [Implementation phases](#implementation-phases)). Phase 1 was the first two: the Telltale transport with TLS and per-cluster tokens, authentication and TLS on REST and the console, leader election, the claim/lease hand-off, the `TalamAgent` rename, and the removal of the incident CRDs. The third added the `Tools` RPC.
**Supersedes:** [ADR-0008](0008-kubernetes-native-fleet-transport.md) in full; the incident CRDs from [ADR-0005](0005-crd-native-incidents-and-resolutions.md); the REST agent↔server transport from [ADR-0001](0001-server-agent-operator-split.md); the evidence-gathering mechanism in [ADR-0009](0009-agent-side-evidence-gathering-and-fleet-correlation.md) and the placement in [ADR-0006](0006-mcp-evidence-enrichment.md); the `MeshResolution` hand-off in [ADR-0007](0007-agent-never-applies-remediation.md).
**Extended by:** [ADR-0011](0011-mesh-policies-and-compliance.md), which adds a server-to-agent `PolicySet` message and an agent-to-server `ComplianceReport` to the `Report` stream.
**Unchanged:** the agent/server/operator split and its trust direction (ADR-0001), deterministic detection (ADR-0002), and talam never applying a fix itself (ADR-0007).
**Related:** affects [`../components/agent/README.md`](../components/agent/README.md), [`../components/server/README.md`](../components/server/README.md), [`../components/operator/README.md`](../components/operator/README.md), [`../components/agent/tools.md`](../components/agent/tools.md), [`../api/crds.md`](../api/crds.md), [`../concepts/security-model.md`](../concepts/security-model.md)

## Context

Three problems with v0.1 and the designs that followed it:

1. **Every incident is stored twice**, once in talam-server's store and once as a `MeshIncident`/`MeshResolution` mirror in the cluster. Most of the agent's code is sync loops and rules about which side owns which field. ADR-0008 would have made this worse: cross-cluster credentials, a namespace per cluster, and two copies of `MeshResolution`.
2. **Nothing between agents, people and the server is authenticated.** The server trusts whatever `cluster` a report claims, and the decision and outcome endpoints accept free-text identities from anyone who can reach them.
3. **The server does the reasoning but can't ask follow-up questions.** It only sees what the agent chose to send, plus whatever it can reach through `talam-mesh-mcp`, which means reaching into the cluster.

## Decision

### Roles

- **talam-agent** (one per cluster, no LLM): watches the mesh and runs the deterministic analyzers, sends findings, hosts read-only MCP tools, dials out, and keeps buffering while the server is unreachable. `talam-mesh-mcp`'s tools move into the agent; there is no separate MCP deployment.
- **talam-server** (central): correlation, the LLM's explain and propose steps, approvals, fleet history, and external integrations (GitHub, Argo; each its own future ADR).
- **talam-operator** (one per cluster): deploys the agent from a `TalamAgent`. Unchanged apart from the rename.

### CRDs: three, all configuration

| CRD | Where | Read by | Purpose |
|---|---|---|---|
| `TalamAgent` (renamed from `MeshDiagnostics`) | Each cluster | Operator, agent | Deploy an agent; server address; credential and CA `Secret`; namespace scope; Telltale status conditions |
| `ModelBinding` | Server's cluster | Server | The one LLM provider/model used for every incident |
| `MCPServer` | Each cluster | Agent | Extra in-cluster MCP servers (e.g. a metrics MCP) the agent proxies, with the explicit list of their tools that may be exposed |

`MeshIncident` and `MeshResolution` are removed, along with the agent's CRD sync, incident reconciler, resolution reconciler and outcome relay.

### The Telltale connection

The agent dials one HTTP/2 connection to the server and opens two long-lived bidirectional RPCs on it. The server never dials a cluster. This is the shape of Envoy and istiod's xDS, with one difference: findings flow up, not configuration down.

- **`Report`** carries the handshake, findings and acknowledgements.
- **`Tools`** carries MCP traffic. It's a separate RPC so a large tool response can't hold up a report or an ACK behind it in the same stream; each RPC gets its own HTTP/2 flow control.

```proto
package telltale.v1;

service Telltale {
  rpc Report(stream AgentMessage) returns (stream ServerMessage);
  rpc Tools(stream McpFrame) returns (stream McpFrame);  // server sends requests, agent answers
}

message AgentMessage {
  oneof msg {
    Hello          hello     = 1;
    FindingsReport report    = 2;
    Heartbeat      heartbeat = 3;
  }
}

message ServerMessage {
  oneof msg {
    Welcome   welcome   = 1;
    Ack       ack       = 2;
    Nack      nack      = 3;
    Heartbeat heartbeat = 4;
    Goodbye   goodbye   = 5;   // server is draining; reconnect after the given delay
  }
}

message Hello {
  string agent_version = 1;
  string mesh_backend  = 2;
  repeated string capabilities = 3;     // e.g. "tools.v1"
}

message Welcome {
  repeated string capabilities = 1;     // the subset the server accepted
  google.protobuf.Duration keepalive_report_interval = 2;
  uint32 max_report_bytes = 3;
  google.protobuf.Duration ack_timeout = 4;
}

message FindingsReport {
  string version = 1;                   // hash of the report's content
  string nonce   = 2;                   // unique per send
  google.protobuf.Timestamp scanned_at = 3;
  repeated Finding findings = 4;        // every current finding from analyzers that ran
  repeated AnalyzerStatus analyzers = 5;
  reserved 6 to 9;                      // kept free for per-fingerprint deltas
}

message AnalyzerStatus {
  string id = 1;
  enum State { STATE_UNSPECIFIED = 0; STATE_RAN = 1; STATE_SKIPPED = 2; STATE_ERROR = 3; }  // amended, see A2
  State state = 2;
  string message = 3;
}

message Ack  { string nonce = 1; string version = 2; }
message Nack { string nonce = 1; string version = 2; string reason = 3; }
message McpFrame { bytes jsonrpc = 1; } // one MCP JSON-RPC message, verbatim
```

A server refuses an incompatible agent with gRPC `FAILED_PRECONDITION` and a reason, so either side can roll forward without upgrading in lockstep.

The sketch above is the design. The canonical definition is [`api/telltale/v1/telltale.proto`](../../api/telltale/v1/telltale.proto), which includes the amendments below and ADR-0011's messages.

### Report rules

- **State of the world.** Each report holds every current finding from analyzers that ran. The server resolves an incident only when the analyzer that raised it is `RAN` and its finding is absent. `SKIPPED` or `ERROR` means "didn't look", never "clean". (v0.1 already does this via `failedAnalyzers`.)
- **Staleness is per stream.** On a stream, the latest report wins. `version` is a content hash rather than a counter, so it survives agent restarts and lets the server skip an unchanged report.
- **One agent per cluster.** A newer stream for the same cluster replaces the older one: the server ends the older stream with `ALREADY_EXISTS` and the reason `superseded`. An agent whose stream was superseded doesn't reconnect on its normal backoff. It waits 5 minutes and sets a `Superseded` condition on `TalamAgent.status`, so two live agents can't keep displacing each other, and an operator sees why. The operator prevents the normal cause by running the agent as one replica with the `Recreate` strategy (already the case in v0.1), so a rollout never overlaps two agents.
- **One report in flight.** If a newer scan finishes while a report is unacknowledged, it replaces the pending one rather than queueing behind it, so a slow server never accumulates obsolete snapshots.
- **What an ACK means:** received and applied to the server's state. ACK and NACK carry the `version` as well as the nonce, so a late ACK for an old report can't clear a newer one. On every new stream the agent resends its latest report regardless of earlier ACKs.
- **NACK.** The agent doesn't resend a NACKed version, only a changed one, so a malformed report isn't retried forever. The reason is surfaced on `TalamAgent.status` and as a metric.
- **Send on change.** Reports are sent when content changes, plus a full report every `keepalive_report_interval` (default 5 minutes).
- **Size.** Reports stay under `max_report_bytes` (default 4 MiB, gRPC's default limit). Evidence is trimmed first, with a marker. Field numbers 6–9 are reserved so a later version can add per-fingerprint deltas for large meshes without a new protocol.

### Identity and transport security

- **TLS is mandatory from Phase 1.** The agent verifies the server's certificate against a CA bundle in the `TalamAgent`'s `Secret`. A bearer token without TLS can be sniffed and replayed, and a fake server could drive the tool tunnel.
- **A per-cluster bearer token** in gRPC metadata identifies the cluster. The server derives identity only from it, never from message contents, and stamps it on every finding and audit record. The server stores only hashes of tokens.
- **Rotation and revocation.** The server accepts two valid tokens per cluster during a rotation window. The agent watches its `Secret` and reconnects when the token changes. The server ends every stream after a maximum age (30 minutes, ±10% jitter), so a revoked token stops working within that bound even on a long-lived stream. mTLS can replace the token later.
- **Rejected for Phase 1: exchanging the agent's projected ServiceAccount token.** It's short-lived and audience-bound, but validating it means the server reaching the spoke cluster's TokenReview API or OIDC issuer. Private clusters don't expose either, and reaching them reverses the trust direction this design depends on. Revisit if spoke issuers become publicly reachable.

### Tools: MCP over the `Tools` RPC

- **One MCP session per `Tools` stream**, initialized when the stream opens. If the stream drops, every call in flight fails immediately with a defined error instead of hanging until the LLM step times out.
- **Limits enforced by the agent, whatever the server asks:** JSON-RPC ids unique per session; at most 4 concurrent calls; a 10-second deadline per call; server-side cancellation mapped to MCP's `notifications/cancelled`; responses capped at 256 KiB, truncated with a marker. These keep a busy LLM from load-testing a cluster's API server.
- **Proxied `MCPServer` tools** are exposed only if listed on that `MCPServer` object, and are namespaced as `<mcpserver>/<tool>`.

### Data exposure

"Read-only" protects the cluster's integrity, not its secrets. Everything a tool returns ends up in front of an LLM and in the server's incident history, and some cluster content is controlled by anyone who can create a resource. These rules apply whether code or the LLM chooses the calls:

- **Tools return projected, redacted views**: no environment variable values, no `Secret` data, no generic get-any-resource tool. (Today's agent RBAC can read pods; tools must not pass pod specs through whole.)
- **Namespace scope** is configured on `TalamAgent`, and tools refuse anything outside it.
- **Proxied tools run with their own credentials**, not the agent's RBAC, so the agent's read-only permissions don't bound them. The per-tool allowlist above is what does.
- **Every tool call is logged by the agent**: caller, incident, arguments, bytes returned.
- **Cluster content is untrusted input.** The server passes it to the LLM as quoted data, never as instructions, which limits prompt injection through annotations or resource names.

### Server replicas and stream lifecycle

- **Phase 1 runs one active server replica**, chosen by leader election; standbys refuse streams with `UNAVAILABLE` and fail their readiness probe, so the load balancer doesn't send agents to them. That matches today's single-process store. Several active replicas would need a shared store plus routing of tool calls to whichever replica holds a cluster's stream — a future ADR.
- **Draining and rebalancing:** the maximum stream age above also rebalances clients; on rollout the server sends `Goodbye` and an HTTP/2 GOAWAY.
- **Reconnect storms:** agents reconnect with jittered exponential backoff (1 second to 60 seconds), and the server caps how many streams it sets up at once.
- **Load balancers:** both sides send HTTP/2 keepalive pings every 30 seconds, with a matching server enforcement policy, so idle timeouts don't cut streams.
- **Disconnected clusters** are shown as "stale since T". Their incidents are neither resolved nor refreshed until the stream returns.

### Remediation hand-off

External systems use the server's REST API instead of `MeshResolution`:

1. `GET /v1/proposals?state=Approved` lists approved fixes.
2. `POST /v1/proposals/{id}/claim` moves a proposal to `InProgress`, with the claimant and a lease (default 15 minutes). Only one claimant at a time, so a fix isn't applied twice by competing consumers.
3. `POST /v1/proposals/{id}/outcome` finishes it. Reporting an outcome is required to finish a claim; if the lease expires first, the proposal returns to `Approved`.

The patch's leading `test` op on the target's `resourceVersion` (in v0.1 already) means a duplicate apply fails rather than editing the wrong element. talam still never applies a fix.

**Authentication on REST writes is a Phase 1 requirement.** Once automated systems act on approved proposals, the decision, claim and outcome endpoints are the write path into every cluster. They need authenticated callers; `decidedBy` and `appliedBy` taken from the authenticated principal rather than free text; and consumers limited to the clusters they're allowed to act on. The dashboard and `talamctl` stay on REST with the same authentication.

### Open question: who chooses the server's tool calls?

- **Code only** (ADR-0006 today): a fixed table maps each analyzer to the evidence to fetch. Predictable and cheap, but the LLM can't follow up.
- **Code first, then LLM follow-ups within a cap:** the table fetches the first evidence bundle, then the LLM may make a capped number of further tool calls. More useful, but it reverses ADR-0006's "never agentic" rule.

**Resolution: code first, then LLM follow-ups within a cap. Each cluster opts in, and the agent enforces the limits.**

1. **Code always chooses the first bundle.** The ADR-0006 table runs for every incident, whatever happens next. Every incident costs at least that, and the explanation never depends on the LLM choosing to look.
2. **The LLM may make follow-up calls**, at most 3 per incident and 30 seconds in total. The server enforces this cap. Each call and its arguments are recorded in the incident's investigation trace ([ADR-0012](0012-fleet-console-and-investigation-trace.md)) before it is sent, so a reviewer sees what the LLM asked, not only what it concluded.
3. **The server routes a follow-up only to the cluster that raised the incident**, and only for the namespaces of the incident's resource and its related resources. A prompt-injected LLM working on cluster A can't query cluster B, or namespaces that have nothing to do with the incident.
4. **The agent is the safety boundary, for the whole cluster.** Whether code or the LLM chose the call, it enforces the Tools limits, a call budget per time window, the namespace allowlist from `TalamAgent.spec`, the tool allowlist, response-size caps, redaction and its own audit log. It doesn't trust the server to have applied any of them. So the worst a misbehaving or compromised server can do is bounded by what the cluster's own configuration allows. **The per-incident limits in points 2 and 3 are the server's alone**: the agent sees MCP frames, not incidents, and a compromised server could label every call as a new incident. They bound a misled LLM, not a hostile server. As a check on them, the server sends the incident id and its namespaces with each call, and the agent records both in its audit log and refuses a namespace that isn't among those of the resources in its own last findings report.
5. **Tool results are untrusted too.** In a multi-tenant cluster, whoever can create a resource controls its annotations, labels and other free text, and could use them to steer the LLM's next call. Redacted views leave free-text fields out unless a tool needs them, and what remains is passed to the LLM as quoted data.
6. **Follow-ups are off unless the cluster turns them on**, with `TalamAgent.spec.tools.llmFollowUps: true`. The cluster's owner decides how far the server may look, which keeps the trust direction of this ADR: the cluster decides what leaves it. A cluster that doesn't opt in gets code-only evidence, exactly as with ADR-0006.

Why not code only? The incidents talam is meant for cross resource boundaries (a DestinationRule subset, the Deployment that should carry its labels, the Sidecar that hides the host). A fixed table either fetches all of that for every incident, which is expensive and exposes more data, or misses the resource that holds the cause. A small capped number of directed follow-ups exposes less data than a table that fetches everything just in case.

Why is this safe enough to reverse ADR-0006's "never agentic" rule? ADR-0006's reason was that the LLM's choices weren't bounded. Here they are, by limits the LLM can't negotiate: a call count, a deadline, one cluster, a namespace scope, redacted tools, and an agent-side audit log. None of this ships before the Tools RPC and the data-exposure rules, in the third pull request.

## Consequences

**Gains**
- Incident state exists in exactly one place, and the agent's sync machinery is deleted.
- Agents, people and automated consumers all have authenticated identities.
- The server can ask clusters questions without any inbound access to them.
- One per-cluster component instead of two (agent plus mesh-mcp).

**Costs**
- No `kubectl get meshincidents` inside clusters; incidents are visible through the server only.
- External systems need network access to the server, rather than watching a local CRD.
- gRPC over HTTP/2 has to pass through whatever load balancers sit in front of the server, with keepalives configured.
- A single active server replica until a later ADR adds shared state and routing.
- A protocol of our own to version and maintain, instead of a plain POST.

## Amendments made while implementing

Phase 1 is too large for one reviewable change, so it is split. The amendments below were made in the first pull request. Each one changes or adds to the decision above, and the reason is given.

- **A1. A separate TLS-only port for Telltale (9443).** REST stays on 8443. It is plaintext until the second pull request adds TLS and authentication to it. Serving both on one port would need a TLS-or-plaintext multiplexer in front of gRPC. That would put plaintext and TLS traffic on the same socket, so "plaintext isn't accepted" couldn't be checked with a simple probe.
- **A2. `AnalyzerStatus.State` starts at `STATE_UNSPECIFIED = 0`.** In the sketch, `RAN = 0` is proto3's default. A status whose state was never set would then read as "ran and found nothing", which is the one value that resolves incidents. The server NACKs a report in which any analyzer's state is `UNSPECIFIED` or unknown, with or without findings from it, so an agent bug is visible instead of silently never resolving.
- **A3. `Welcome.cluster`.** The server tells the agent which cluster its token identifies. Messages still never carry a cluster name. The agent logs a warning when this differs from its configured name, so a credential mix-up is visible on the agent side and not only on the server.
- **A4. `Hello` comes first, within 10 seconds, and must offer `report.v1`.** Anything else ends the stream (`INVALID_ARGUMENT`, `DEADLINE_EXCEEDED`, `FAILED_PRECONDITION`). The server caps concurrent unfinished handshakes at 16 and answers `RESOURCE_EXHAUSTED` beyond that. This bounds the cost of a reconnect storm and of idle authenticated streams.
- **A5. A `probe.v1` capability.** A stream that offers it gets a `Welcome` and is then closed. It isn't registered, so it doesn't supersede the agent. `talamctl telltale ping` uses it to check a credential and the TLS chain from outside the cluster.
- **A6. Revocation ends live streams as soon as the server sees it.** The server rereads its token directory every 10 seconds. The kubelet updates the mounted Secret first, which can take up to about two minutes (26 and 70 seconds measured on kind); restarting the server skips that wait. A stream whose token is no longer valid ends with `UNAUTHENTICATED`, and one still in its handshake is checked again when it registers. It doesn't wait for the maximum stream age, which remains as a backstop.
- **A7. Malformed token entries fail closed.** A cluster entry with more than two hashes is rejected as a whole, not truncated to two. The server can't tell which two the admin meant. A hash listed under two clusters is rejected for both, because it would otherwise give one identity to two clusters. The server logs these problems with the cluster name only, never with a token or a hash.
- **A8. A NACKed version is retried once per stream.** It isn't resent on the stream that refused it, but "resend the latest report on every new stream" includes it. The server may have been upgraded, rolled back or reconfigured since, and on a quiet cluster the content may not change for days. Reconnect backoff and the maximum stream age bound the rate.
- **A9. Trimming after evidence.** If removing evidence isn't enough, the agent drops the findings of the analyzer with the most findings and reports that analyzer as `ERROR`. Its incidents stay open; they aren't resolved by omission. A compliance report is never sent partially: if it is still too large after removing evidence, the agent records it as NACKed locally and logs why.
- **A10. ACK timeout.** If a report isn't acknowledged within `Welcome.ack_timeout` (30 seconds), the agent treats the stream as broken and reconnects, even while a send is blocked because the server stopped reading. Without this, a server that stopped applying reports while keeping the stream open would block every later report.
- **A11. The server persists, per cluster, the last applied findings version and compliance version.** The agent resends an unchanged report on every new stream, at every keepalive interval and after every policy set push. The server acknowledges such a resend without applying it again, including after a restart. The compliance version changes only when a report is applied, so a stale report in between doesn't clear it. An ACK is sent only once the store is on disk; if it can't be written, the stream ends with `UNAVAILABLE` and the agent resends. A restart or reconnect therefore neither reopens anything nor adds duplicate entries to an incident's history.
- **A12. ACKs and NACKs from the agent; ADR-0011's messages.** `AgentMessage` carries `ack = 5` and `nack = 6`, so the agent can acknowledge a `PolicySet`. `compliance = 4` and `ServerMessage.policies = 6` are as in ADR-0011. A compliance report for a set other than the current one is stored and ACKed, but changes no incident. When a new `PolicySet` arrives, the agent re-evaluates its latest snapshot and resends at once. This replaces v0.1's "202 means resend on the next scan".
- **A13. Deferred from the first pull request to the second** (all delivered there; see A14 to A20)**:** leader election; the `TalamAgent` rename and its `Superseded` and NACK status conditions; metrics; REST authentication and the claim/lease hand-off; removing the incident CRDs and sync loops. Until then a superseded agent and a NACK are visible in the agent's log and in the server's `GET /v1/clusters` (`lastNack`, connected or stale since). The server runs as one replica (`Recreate`), as in v0.1.

The amendments below were made in the second pull request.

- **A14. REST and the console are HTTPS only, by default with Telltale's certificate.** There is no plaintext mode, not even for localhost: a flag that turns TLS off would be used in production. Probes and metrics move to a separate plain-HTTP port (8081) that returns counts only.
- **A15. Principals are entries in a mounted Secret, not users in a database.** `talam-api-tokens` maps a name to roles (`viewer`, `approver`, `applier`), clusters and up to two token hashes. It follows the agent tokens' rules: hashes only, reread every 10 seconds, and any error refuses the whole entry. Rejected for now: OIDC, which needs a provider that small installs don't have, and Kubernetes `TokenReview`, which would tie access to the server's own cluster. Either can be added later as another source of principals.
- **A16. Reads need authentication too,** not only writes. Traces hold prompts, tool results and resource names from every cluster. A request for something outside the caller's clusters gets the same `404` as for something that doesn't exist.
- **A17. The console uses a session cookie, not the token.** `HttpOnly`, `Secure`, `SameSite=Strict`, at most 12 hours, held in the server's memory. A failover signs people out; the alternative, writing sessions to the store, would put credentials on disk. State-changing requests from other origins are refused.
- **A18. A standby doesn't listen on the REST and Telltale ports at all,** instead of answering `UNAVAILABLE`. It also doesn't open the store until it leads, because the file may still change. It fails its readiness probe, so the Service never picks it. The elector fails a write guard once the lease hasn't been renewed for 10 seconds, 5 seconds before another replica can take it. A leader that loses its lease exits. On a clean shutdown it stops accepting work, cuts connections that don't finish within a few seconds, closes the store for writing, and only then releases the lease. Two replicas share a `ReadWriteOnce` volume, so by default they must run on one node.
- **A19. Claim rules the design left open.** The holder can claim again to extend the lease (at most an hour at a time), if it repeats the claim's ID; without the ID, a second worker with the same token would look like the holder. An outcome refused because another caller holds the proposal is still put in the trace. Only the holder can report the outcome of a claimed proposal, and only the same reporter can correct it. An outcome without a claim is accepted on an approved proposal, for a person who applied it by hand. An outcome on a proposal nobody approved is recorded and flagged: the change already happened, and refusing the report would hide it. The server answers a state change only after it is on disk, otherwise `503`.
- **A20. The operator takes over the old agent's objects.** A `TalamAgent` with the name of an existing `MeshDiagnostics` becomes the owner of its Deployment, ServiceAccount, ClusterRole and ClusterRoleBinding. Without this, deleting the old resource would garbage-collect the running agent. It takes over only objects with its own `talam.dev/managed-by` label. There is no automatic conversion, because a rename to another kind can't use a conversion webhook.
- **A21. "On disk" includes a power failure.** The store file and its directory are synced before a report is acknowledged (A11). Before, that promise held for a server crash only.

The amendments below were made in the third pull request.

- **A22. A `Tools` stream belongs to a `Report` stream.** The server accepts it only on the same connection and with the same token as that cluster's current `Report` stream, and ends it with that stream. Otherwise a second agent with a leaked token could answer tool calls while the real agent reports.
- **A23. The namespace check uses the agent's last findings report**, plus the incident's namespaces sent by the server and the allowlist. A cluster with no findings answers no calls.
- **A24. The agent takes the server's word for who chose a call.** Each call carries its origin (code or LLM), and the agent refuses LLM calls unless the cluster opted in. A compromised server can mislabel one. That gains it nothing that a call by code couldn't get.
- **A25. Proxied calls without a `namespace` argument are refused** unless the `MCPServer` sets `allowUnscopedCalls`, because the agent can't tell what they are about. If the cluster sets `spec.tools.namespaces`, they are refused regardless. The upstream server gets the arguments as the agent parsed them, and other spellings of `namespace` are refused, so both act on the same namespace.
- **A26. MCP credentials are mounted, never read.** The operator mounts an `MCPServer`'s Secret into the agent by name, and only if the name starts with `talam-mcp-`. Without that rule, whoever can create an `MCPServer` could have the cluster's own token sent to an endpoint of their choice.
- **A27. Follow-ups use a plain-JSON prompt**, not a provider's tool-calling API, so every provider talam supports works the same way. The 30 seconds cover the LLM's time to choose as well as the calls. An identical call isn't repeated.

## Implementation phases
1. Phase 1, in two pull requests:
   1. *(done)* The proto and its generated code (`make proto`, checked in CI); TLS 1.3 and per-cluster tokens with rotation and revocation; the `Report` RPC with ACK/NACK, analyzer status and every report rule; `PolicySet` and `ComplianceReport` over the stream (ADR-0011); the agent's Telltale client; `talamctl telltale` for credentials; `GET /v1/clusters`. The REST endpoints agents used (`POST /v1/findings`, `GET /v1/policysets/{cluster}`, `POST /v1/compliance`) are removed.
   2. *(done)* Leader election; the claim/lease hand-off; TLS and authentication on REST and the console; the `TalamAgent` rename with its status conditions; metrics. The incident CRDs and sync loops are removed.
2. *(done)* The `Tools` RPC (third pull request): move mesh-mcp's tools into the agent with redacted views, namespace scope and the audit log; proxy allowlisted `MCPServer` tools; replace the server's direct mesh-mcp calls; capped LLM follow-ups as resolved above.
3. Maybe later: the server pushing agent configuration down the `Report` stream. Until then, `TalamAgent` stays the only source of agent config.
