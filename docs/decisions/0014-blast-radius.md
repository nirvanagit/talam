# ADR-0014: The agent works out what each workload could reach if it were taken over

**Status:** Accepted and implemented for Istio sidecars and Kubernetes NetworkPolicies. AuthorizationPolicies in ambient mode aren't worked out yet.
**Related:** reads [ADR-0002](0002-deterministic-analyzers-then-llm.md), [ADR-0003](0003-human-in-the-loop-remediation.md), [ADR-0010](0010-telltale-agent-server-protocol.md), [ADR-0011](0011-mesh-policies-and-compliance.md), [ADR-0013](0013-vulnerability-watch.md); affects [`../components/agent/README.md`](../components/agent/README.md), [`../components/server/README.md`](../components/server/README.md), [`../api/policy-catalog.md`](../api/policy-catalog.md), [`../concepts/security-model.md`](../concepts/security-model.md)

## Context

[ADR-0013](0013-vulnerability-watch.md) says which mesh versions have a published vulnerability. That helps only if there is time to patch. Mandiant put the mean time to exploit at an estimated [-7 days](https://cloud.google.com/blog/topics/threat-intelligence/m-trends-2026) for 2025: exploitation often starts before a patch exists. So some workload will be taken over, and what it can reach next decides how bad that is.

Two intrusions by autonomous agents in 2026 show the next steps, both from inside one Kubernetes pod:

- [Hugging Face, July 2026](https://huggingface.co/blog/agent-intrusion-technical-timeline): the agent read the node's credentials from the cloud's metadata address, used the pod's Kubernetes API token, and moved on to other clusters. One of the fixes was to block the metadata address for every pod.
- [Sysdig, May 2026](https://www.sysdig.com/blog/agentic-threat-actor-hits-the-orchestration-plane-ai-agent-driven-container-escape): an automated attack read the pod's token, listed Secrets with it, checked for the metadata address, and fetched its next stage from the internet.

Whether a pod can do these things is written in the cluster's configuration, across NetworkPolicies, AuthorizationPolicies, PeerAuthentications and pod annotations. No single object shows the answer.

## Decision

```mermaid
flowchart LR
    w["Workload<br/>taken over"]
    w -- "NetworkPolicy" --> net["Internet"]
    w -- "NetworkPolicy" --> meta["Cloud metadata address"]
    w -- "NetworkPolicy" --> api["Kubernetes API"]
    w -- "NetworkPolicy, then the<br/>target's Envoy proxy" --> other["Other workloads"]
```

After each scan the agent works out, for every workload, what it could reach, and sends the result to talam-server as a `ReachReport` (capability `reach.v1`). The console's **Blast radius** page and `GET /v1/blast-radius` show it, with the workloads reachable from outside the cluster first.

### The attacker controls the whole pod

Istio's documentation is plain that [an application can bypass its own sidecar](https://istio.io/latest/docs/ops/best-practices/security/). So talam counts only what is enforced outside the pod:

| Counts | Doesn't count |
|---|---|
| NetworkPolicies, on both ends | `outboundTrafficPolicy: REGISTRY_ONLY`, which the pod's own sidecar enforces |
| AuthorizationPolicy and mutual TLS at the **target's** proxy | Anything the pod's own sidecar would refuse |

One consequence surprises people. A DENY rule that names a caller's namespace or identity doesn't stop that caller if the target also accepts plaintext: it skips its sidecar, arrives without an identity, and the rule doesn't match. talam reports the target as open and says why.

An Istio gateway is treated differently from a sidecar: a PeerAuthentication doesn't govern its listeners, so talam assumes that it accepts callers without an identity.

An ambient workload counts as protected only once Istio has marked its pod with `ambient.istio.io/redirection: enabled`; the namespace's label alone is a request. An ambient caller may also be able to call without its identity, because the redirection happens inside the pod.

### Four answers

| Answer | Meaning |
|---|---|
| **Open** | Nothing stops it |
| **Limited** | Some requests, ports or narrow address ranges only. The reason names what decides, such as `to.operation.paths` |
| **Unknown** | talam couldn't read an input, or can't work it out (AuthorizationPolicies in ambient mode, or pods on the node's network that a NetworkPolicy would otherwise stop). Never shown as blocked |
| **Blocked** | A policy stops it |

For the internet, ranges of /16 (IPv4) or /32 (IPv6) and narrower count as named destinations, so they are Limited. So is any address on port 53 alone.

### Code decides; nothing is changed

It is plain code over the snapshot the analyzers already read ([ADR-0002](0002-deterministic-analyzers-then-llm.md)), with one new read permission: `networkpolicies`. No traffic is observed or sent, no LLM is involved, and no incident is opened. A long list of open paths is normal in most clusters, so the page is for deciding what to close first, not for paging someone.

To require a limit, use the policy checks that come with it ([ADR-0011](0011-mesh-policies-and-compliance.md)): `network.egress.restricted`, `network.metadata.blocked`, `istio.proxy.no-bypass` and `istio.authz.no-allow-all`. They have exemptions, and can open incidents.

### It is checked against real traffic

`deploy/blast-radius/lab.yaml` has nine workloads that each protect themselves differently. `scripts/blast-radius-lab.py` tries every connection between them, through the sidecar and around it, and compares the results with the report. The same expectations are a unit test, so the calculation can't drift from what was measured.

## Consequences

- For each workload there is one place that says how far an attacker would get from it, and which object decides.
- The report is a map for an attacker as well. It is visible to anyone who may view the cluster in talam; see the [security model](../concepts/security-model.md#the-blast-radius-report).
- talam can't tell whether the cluster's network plugin enforces NetworkPolicies. Some don't. It says so on the page.
- It reads only standard NetworkPolicies, not a plugin's own policies or cluster-wide ones, which may block more, or allow more, than talam shows. Plugins also differ in whether an `ipBlock` matches pods; talam assumes that it does. A policy that allows only a Service's address, not the pods behind it, shows as Blocked between workloads, though some plugins let it through. For the Kubernetes API, talam says Unknown in that case.
- Kubernetes always allows traffic between a pod and its own node. talam doesn't model that.
- It describes new connections. One that was open before a NetworkPolicy was added can stay open until the pod restarts.
- Only TCP ports that a Service leads to are counted between workloads. The Kubernetes and Istio system namespaces are left out of the report. The policy checks do cover them if a policy's scope includes them.
- It assumes Istio's default root namespace. A policy that names another trust domain than `cluster.local` gives Limited, because talam doesn't read the mesh's trust domain.
- "Reachable from outside" covers VirtualServices on a gateway and NodePort and LoadBalancer Services, not Ingresses or Gateway API routes.
- It doesn't know what the Kubernetes API token is allowed to do, only that one is mounted.
- The calculation grows with the square of the number of workloads. In a benchmark, 1,000 took about 0.3 seconds per scan and 5,000 took about 8. If something in a namespace selects single replicas, such as a Service per pod, each replica there is worked out on its own, which costs more. A NetworkPolicy that does so has this effect in the whole cluster. Reports over the size limit name fewer targets, then fewer workloads, and say so.
