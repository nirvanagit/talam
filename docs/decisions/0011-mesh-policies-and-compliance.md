# ADR-0011: Mesh policies are declared on the server, checked by agents, and reported as compliance

**Status:** Accepted. Phase 1 implemented. Phase 2's transport implemented: policy sets and compliance reports travel over Telltale ([ADR-0010](0010-telltale-agent-server-protocol.md)), and the REST endpoints agents used are removed.
**Extends:** [ADR-0010](0010-telltale-agent-server-protocol.md) with a server-to-agent message (the first configuration the server pushes) and an agent-to-server report.
**Unchanged:** detection is deterministic ([ADR-0002](0002-deterministic-analyzers-then-llm.md)); talam never changes a cluster ([ADR-0007](0007-agent-never-applies-remediation.md)).
**Related:** reads [`../concepts/analyzer-interface.md`](../concepts/analyzer-interface.md); affects [`../concepts/policy-and-compliance.md`](../concepts/policy-and-compliance.md), [`../api/policy-catalog.md`](../api/policy-catalog.md), [`../api/crds.md`](../api/crds.md), [`../components/agent/README.md`](../components/agent/README.md), [`../components/server/README.md`](../components/server/README.md)

## Context

Analyzers answer "what is broken?": an orphaned subset, a host nothing serves. Mesh and cluster admins also need to ask "is what we require actually in force?", for example:

- every workload accepts only mutual TLS;
- every application namespace is in the mesh, and every running pod is actually captured;
- authorization is deny-by-default.

These are not bugs, and nothing fails until someone exploits the gap, so analyzers never report them. Each has a well-known trap that makes eyeballing YAML unreliable:

- **mTLS:** a mesh-wide `STRICT` PeerAuthentication is overridden by any namespace or workload policy set to `PERMISSIVE`, and by port-level settings, while `UNSET` inherits. Whether a workload is STRICT depends on the precedence of all of them together.
- **Enrollment:** a namespace injection label only affects pods created after it was set, so a labeled namespace can still be running unmeshed pods.
- **Default deny:** an `AuthorizationPolicy` with a selector or any rules isn't a default deny, even though it looks like one.

Admins want one place to declare these controls for the whole fleet, and a report per cluster that says which hold and which don't.

## Decision

### Policies are declared once, on the server

A `TalamPolicy` object in talam-server's namespace (on the server's cluster, next to `ModelBinding`) declares one control:

```yaml
apiVersion: talam.dev/v1alpha1
kind: TalamPolicy
metadata: { name: mtls-strict, namespace: talam-system }
spec:
  severity: Critical
  check: { id: istio.mtls.strict, params: { rootNamespace: istio-system } }
  clusters: { names: [prod-east, prod-west] }     # omit for every cluster
  namespaces:
    matchLabels: { tier: app }
    exclude: [kube-system, istio-system]          # omit for the default system namespaces
  exemptions:
    - namespace: legacy-billing
      reason: Plaintext client until the Q2 migration
      approvedBy: mesh-admins
      expires: "2027-04-01T00:00:00Z"
  raiseIncident: true
```

- Admins declare policies on the server because it's the only component that sees the whole fleet. Policies live in Git like any other manifest.
- **Cluster selection happens on the server**, so an agent only ever learns the policies it is held to. Selection is by name for now. Label selection waits for ADR-0010's server-side cluster registry: an agent reporting its own labels could otherwise choose which policies apply to it.
- **Namespace selection happens on the agent**, the only component that sees namespaces and their labels.
- **Exemptions are mandatory-attributed and time-boxed:** `reason`, `approvedBy` and `expires` are required. An expired exemption stops applying on its own, and the result goes back to NonCompliant. A missed review shows up as a failure rather than as a permanent waiver.

### Checks are built in, deterministic, and evaluate effective configuration

Each policy names a built-in **check**: a Go type implementing `policy.Check` that reads the same `MeshSnapshot` the analyzers read. Like an analyzer, a check is pure: no network calls, no LLM, unit-tested against fixture snapshots. Checks resolve configuration the way Istio does (precedence, inheritance, which pods a selector actually matches), because whether a control is in force depends on that resolution, not on whether some object exists. Phase 1 ships three checks: `istio.mtls.strict`, `istio.workload.in-mesh` and `istio.authz.default-deny` ([catalog](../api/policy-catalog.md)).

**Not in Phase 1: user-written CEL expressions.** CEL is the obvious extension: it's what Kubernetes `ValidatingAdmissionPolicy` uses. It's deferred for three reasons:

1. The useful controls are about *effective* posture across objects (PeerAuthentication precedence, selectors against pods). A per-object CEL expression would let admins write policies that look right and check the wrong thing. Per-object rules are already well served by admission control.
2. CEL would need to see objects, and [ADR-0010's data-exposure rules](0010-telltale-agent-server-protocol.md#data-exposure) say the agent hands out redacted projections, never raw objects. CEL has to be designed against those projections.
3. Expressions written on the server and evaluated in every cluster need a cost budget, so one expensive policy can't stall a scan.

A later ADR can add a `cel` check that evaluates expressions over the snapshot's projections, with a cost limit. The `check: {id, params}` shape already leaves room for it.

### Agents evaluate; talam never enforces

On every scan the agent evaluates its current policy set against the scan's snapshot. Each policy yields one result per target (a namespace, a pod, a PeerAuthentication), with one of five statuses:

| Status | Meaning |
|---|---|
| `Compliant` | The configuration enforces the control. |
| `NonCompliant` | It doesn't. The message says why, in plain fact. |
| `Exempt` | It doesn't, and an unexpired exemption accepts that. The exemption is attached. |
| `NotApplicable` | Nothing in scope. Neither a pass nor a failure. |
| `Error` | Couldn't evaluate: unknown check (agent older than the policy), invalid params, wrong mesh backend, or the check failed. **Never counted as compliant.** |

A policy that can't be evaluated yields an `Error` result and never stops the others, so an agent older than the server's policies still reports on everything it understands. talam doesn't block, admit, or fix anything: a compliance result is a report. To act on a violation, set `raiseIncident`, described next.

### Violations can become incidents

With `raiseIncident: true`, the server turns each `NonCompliant` result into a [Finding](../concepts/finding-and-incident.md) with analyzer ID `policy/<name>`. The incident pipeline is unchanged from there: the LLM explains the incident and may propose a patch, a human approves it, and an external system applies it ([ADR-0007](0007-agent-never-applies-remediation.md)).

Policy incidents are owned by compliance reports:

- Only a compliance report creates or resolves them. A findings report can neither create a `policy/` incident nor resolve one.
- A policy whose evaluation errored doesn't resolve its incidents, for the same reason a failed analyzer doesn't: it didn't look.

The server derives these findings from its own copy of the policy set, so the agent can't decide which violations get escalated.

### Compliance reports are state of the world

A `ComplianceReport` holds every result for the cluster plus a summary per policy. It replaces the cluster's previous report rather than adding to it, the same semantics as a findings report. It carries:

- **`policySetVersion`**, the version it evaluated. The server marks a report **stale** when that differs from the set it would send the cluster now (the agent hasn't picked up a change yet, or can't reach the server).
- **`version`**, a content hash that excludes the evaluation time, so an unchanged posture has an unchanged version.

The agent sends a report when its version changes, and every 5 minutes regardless, so a server that lost state catches up.

If the agent loses its connection to the server, it keeps evaluating the last set it received, so posture is still checked during an outage. An agent that has never received a set reports nothing: it doesn't claim compliance with policies it hasn't seen.

### Only an evaluation that looked can close an incident

A clean result closes a policy incident, so every way of producing a result without looking is closed off:

- **The server doesn't know its policies yet.** Until talam-server has read `TalamPolicy` objects once, it sends no policy set at all, never an empty one. Otherwise every server restart would hand agents an empty set, their empty reports would close every policy incident, and the next scan would reopen them all and run the LLM again. A missing CRD counts as read: there can't be any policies. A list error before the first successful read (for example, the server's RBAC not yet applied) leaves it unloaded and visible in `GET /v1/policies` and the console.
- **The report evaluated a different set.** Incidents are opened and resolved only from a report whose `policySetVersion` is the set the server holds now. Any other report is stored and shown as stale, but changes no incident: it may not have evaluated a policy the server would resolve, or may have seen different exemptions.
- **The agent couldn't read an input.** Namespaces, PeerAuthentications and AuthorizationPolicies are listed only for policies. If listing one fails, the scan continues for the analyzers, and every check that needs the missing resource reports `Error` (each check declares what it reads). Without namespaces nothing can be scoped, so every policy errors.

The server ACKs a report it only stored (policies not loaded, or a different set) just as it ACKs one it acted on: the report was received and is shown. Incidents catch up because the agent re-evaluates and resends as soon as it receives a new set. A set is pushed once the policies are loaded and whenever they change, so incidents follow within one round trip, without waiting for the next scan or the 5-minute keepalive.

### Transport

**v0.1 (removed):** the agent fetched its set with `GET /v1/policysets/{cluster}` and sent `POST /v1/compliance`, both unauthenticated.

**Now, over Telltale (ADR-0010, implemented):** the server pushes the policy set down the `Report` stream, xDS-style, and the agent sends compliance up it. Admins still read `GET /v1/policies` (including any `TalamPolicy` rejected as invalid, with the reason) and `GET /v1/compliance` over REST; authentication of those reads arrives with REST authentication (ADR-0010's second pull request).

```proto
message ServerMessage {
  oneof msg {
    // ... fields 1–5 as in ADR-0010
    PolicySet policies = 6;     // sent on connect and whenever the cluster's set changes
  }
}

message AgentMessage {
  oneof msg {
    // ... fields 1–3 as in ADR-0010
    ComplianceReport compliance = 4;
  }
}

message PolicySet {
  string version = 1;           // content hash of the policies
  string nonce   = 2;
  repeated Policy policies = 3;
}
```

The rules mirror ADR-0010's report rules in the other direction. The agent ACKs a `PolicySet` once it has replaced its current set. It NACKs only a set it can't decode. A policy it doesn't understand is not a NACK: it becomes an `Error` result in the next report, so one new check never blocks the whole set. `Hello.capabilities` advertises the agent's check IDs, so the server can show a "this agent can't evaluate X" warning before the report arrives.

## Consequences

**Gains**
- Admins declare required controls once and get a per-cluster, per-namespace answer to whether each holds, with the reason for every failure and every accepted exception.
- Checks use Istio's own resolution rules (precedence, one workload policy per pod, dry-run policies not enforced), so a Compliant result means the configuration Istio applies enforces the control, not just that a matching object exists somewhere. Enforcement still happens in the proxy: STRICT mTLS doesn't protect a pod with no proxy, so `istio.mtls.strict` should be paired with `istio.workload.in-mesh`.
- Violations can feed the existing explain, propose and approve flow with no new remediation path.
- The server sends configuration to agents for the first time, which validates ADR-0010's Phase 3 idea on a small, well-bounded payload.

**Costs**
- New checks require an agent release; there is no user-defined rule language until the CEL ADR.
- Results describe configuration, not traffic. A STRICT policy that a proxy hasn't received yet reads as compliant. The `sidecar.xds-drift` analyzer covers that gap, but a policy result alone doesn't.
- Large clusters produce large reports. Compliant pods are therefore counted on their namespace's result rather than listed one by one, and the 4 MiB report cap from ADR-0010 applies.
- Until REST authentication lands, anyone who can reach the server's REST port can read the fleet's compliance posture. Reports can no longer be forged: they arrive only over an authenticated Telltale stream, and the cluster is taken from its token.

**Implementation phases**
1. *(done)* `TalamPolicy` CRD; `pkg/policy` types and the `Check` interface; the agent's policy engine with three Istio checks; the REST endpoints; policy incidents; the console's Compliance view ([ADR-0012](0012-fleet-console-and-investigation-trace.md)).
2. With ADR-0010 Phase 1: *(done)* `PolicySet` and `ComplianceReport` over the stream. Still to come: label-based cluster selection from the server's cluster registry; authenticated access to compliance data.
3. Later: more checks (egress `REGISTRY_ONLY`, minimum proxy version, gateway TLS settings, no allow-all AuthorizationPolicy); compliance history and export; the CEL check.
