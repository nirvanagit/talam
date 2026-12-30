# Remediation flow

_Read this page on the [talam website](https://nirvanagit.github.io/talam/docs/concepts/remediation-flow/)._

**Related:** reads [`ADR-0003`](../decisions/0003-human-in-the-loop-remediation.md), [`ADR-0007`](../decisions/0007-agent-never-applies-remediation.md), [`ADR-0010`](../decisions/0010-telltale-agent-server-protocol.md), [`finding-and-incident.md`](finding-and-incident.md), [`security-model.md`](security-model.md); read by [`../components/server/README.md`](../components/server/README.md), [`../components/agent/README.md`](../components/agent/README.md), [`../api/crds.md`](../api/crds.md)

talam never writes to a mesh resource, on its own initiative or anyone else's ([ADR-0007](../decisions/0007-agent-never-applies-remediation.md)). A human approves every proposed fix ([ADR-0003](../decisions/0003-human-in-the-loop-remediation.md)), and an **external system** applies it: a GitOps controller, a configuration pipeline, or a person running `kubectl`. talam's job ends at a reviewable patch pinned to the resource's version, and at recording what happened to it.

## RemediationProposal

A proposal lives on talam-server only. It names one target resource, and holds the patch (JSON Patch, RFC 6902), a risk tier, the explanation, and its history: who decided, claimed and applied it, and when. The type is `RemediationProposal` in [`pkg/api/types.go`](../../pkg/api/types.go).

The first operation of every patch is a `test` on the target's `metadata.resourceVersion`. Applying the patch fails cleanly if the target has changed since the proposal was made, or if the patch was already applied.

## States

```mermaid
stateDiagram-v2
    [*] --> Pending: LLM proposes
    Pending --> Approved: approver approves
    Pending --> Rejected: approver rejects
    Approved --> InProgress: applier claims
    InProgress --> Approved: lease expires
    InProgress --> Applied: applier reports success
    InProgress --> Failed: applier reports failure
    Approved --> Applied: outcome without a claim
    Approved --> Failed: outcome without a claim
```

Every step is recorded in the incident's [trace](investigation-trace.md). Rejected proposals keep their reason; nothing is discarded.

## Hand-off to the system that applies the fix

The system needs its own API token with the `applier` role, limited to the clusters it manages ([install](../install.md#people-and-automation)). It then works in three steps:

1. **List** approved fixes: `GET /v1/proposals?state=Approved` (add `&cluster=<name>` for one cluster).
2. **Claim** one before touching the cluster: `POST /v1/proposals/{id}/claim`, with an optional `{"leaseSeconds": 900}`. The default is 15 minutes and the maximum an hour. Only one worker can hold a claim; everyone else gets `409`. The answer has a `claimId`. To extend the lease, claim again with it. Choose the ID yourself if you can, such as a pipeline run's: then you can repeat a request whose answer was lost. Repeating one without an ID gets `409` until the lease ends, because the server can't tell you from another worker with your token.
3. **Report** the outcome: `POST /v1/proposals/{id}/outcome` with `{"success": true, "detail": "..."}`. Only the principal that holds the claim can. Send `claimId` too if several workers share its token: then only the worker with the claim can.

```bash
talamctl proposals Approved
talamctl claim <proposal-id>
```

Apply the patch, then report it:

```bash
talamctl outcome <proposal-id> applied "commit 1a2b3c"
```

If the lease expires first, the proposal goes back to `Approved` for anyone to claim, including the system that lost it. The fix may already have been applied then. The `test` operation makes the second attempt fail instead of applying the patch twice, so treat that failure as "check the resource", not as "try harder".

Special cases:

- **Retries are safe.** After a lost response, the same reporter can send the outcome again. Nobody else can replace it, and neither can another worker with the same token if both send their `claimId`.
- **An outcome without a claim** is accepted for an approved proposal, for a person who applies the patch by hand.
- **An outcome for a proposal nobody approved** is recorded and marked `unapprovedApply`. The change already happened; refusing the report would only hide it.
- **An outcome that is refused** because someone else holds the proposal now is still recorded in the trace: the cluster may have been changed. If your claim expired and you applied the fix anyway, report it.
- **`approve` and `success` are required.** A request without them gets `400`; leaving one out never means "no".
- **`503`** means the server couldn't save the change. Don't act on that claim; send the request again, with the same `claimId`.

A reported outcome doesn't resolve the incident. The incident resolves when the agent's next scan no longer finds the problem.

## Approval modes

v0.1 and v0.2 support manual approval only. Automatic approval of low-risk fixes by policy is on the [roadmap](../roadmap.md). Approval stays separate from applying either way: talam never applies anything.
