# ADR-0015: Unusual traffic is found from Envoy's own counters and recorded, never blocked

**Status:** Accepted and implemented for sidecars and gateways. [ADR-0018](0018-known-bad-addresses.md) adds known bad addresses. Ambient mode (ztunnel and waypoints) isn't covered yet.
**Related:** reads [ADR-0002](0002-deterministic-analyzers-then-llm.md), [ADR-0003](0003-human-in-the-loop-remediation.md), [ADR-0010](0010-telltale-agent-server-protocol.md), [ADR-0013](0013-vulnerability-watch.md); affects [`../components/agent/README.md`](../components/agent/README.md), [`../components/server/README.md`](../components/server/README.md), [`../api/crds.md`](../api/crds.md#talamagent), [`../concepts/security-model.md`](../concepts/security-model.md)

## Context

[ADR-0013](0013-vulnerability-watch.md) says which clusters could be attacked through a known hole. It can't say whether anything is happening.

Someone who has taken over one workload usually has to look around next: call services that workload never calls, get refused, guess at addresses, or send data out. Every one of those calls passes an Envoy proxy, and Envoy already counts them by caller, destination, answer and encryption. talam didn't look.

## Decision

```mermaid
flowchart LR
    subgraph cluster["Each cluster"]
        envoy["Envoy in each pod<br/>counts requests"]
        agent["talam-agent"]
        envoy -- "counters, every minute" --> agent
    end
    subgraph server["talam-server"]
        known["Calls this cluster<br/>normally makes"]
        rules{{"Fixed rules, in code"}}
        known --> rules
    end
    agent -- "who called whom, how often,<br/>how many refused" --> rules
    rules -- "new or refused" --> page["Console: Unusual traffic"]
```

### The cluster's owner turns it on

`TalamAgent.spec.telemetry.enabled`, off by default. It makes the agent call every proxy, and a map of who calls whom leaves the cluster, to talam-server. Both are the owner's to decide.

### The agent reads counters, not requests

Every minute the agent reads two counters, `istio_requests_total` and `istio_tcp_connections_opened_total`, from port 15090 of each sidecar and gateway. Istio exposes them by default, so nothing in the mesh is changed.

- It sends the caller, the destination, the encryption, and four counts: requests, refused (401, 403), not found (404), and TCP connections. For a destination outside the mesh it sends the host the caller asked for. It never sees a path, a header, a body or a client's address.
- **The destination's proxy is believed over the caller's.** It knows whether the call was encrypted and what the caller's certificate says, and someone who controls the calling pod doesn't control it. The caller's own proxy is used only for destinations without one.
- **A proxy is believed only about its own pod.** Which workload a pod belongs to comes from Kubernetes, so a pod can't report calls *to* another workload. It can still make up who called it: that a caller showed a certificate is the word of the called workload's proxy.
- The agent also works out which refused and not-found calls came in bursts, because only it knows how long each proxy had been counting.
- Counts are totals since the agent started. A lost report or a server restart loses nothing.

### The server learns, then records

For the first 7 days after the first call it sees (`-traffic-learning`), the server only learns which calls a cluster makes. After that:

| Recorded as | When |
|---|---|
| New caller | A workload calls another for the first time, or a known name appears with a different certificate, or a caller shows a certificate but no name |
| New outside address | A workload calls something outside the mesh's known workloads for the first time |
| Unencrypted calls | Calls without mutual TLS reach a workload from a caller that sent none before |
| Many refused calls | 20 or more a minute, from one caller to one destination, answered 401 or 403 |
| Many calls to missing pages | 50 or more a minute answered 404 |

The last two need no history, so they are recorded from the start. What one caller does within an hour is one event, and five or more new destinations mark it as looking around. A call that wasn't made for 30 days is new again. If the agent itself reports nothing for 30 days, talam starts learning afresh.

These are fixed rules ([ADR-0002](0002-deterministic-analyzers-then-llm.md)). No LLM is asked.

### Nothing is blocked

An event is a line in the console and in `GET /v1/security/events`. It opens no incident, proposes nothing and changes nothing ([ADR-0003](0003-human-in-the-loop-remediation.md)). Many events will be ordinary: a release that adds a dependency looks just like an intruder's first call. Blocking on such a signal would cause outages, and would need a decision of its own.

## Consequences

- talam can show the first steps of an attack inside the mesh, with the identity that made the calls.
- **Whatever happens during the learning period counts as normal**, including an attacker who is already there.
- **It can be evaded.** Slow probing stays under the thresholds. Calls over paths a workload already uses look normal. A process that bypasses its sidecar isn't counted by it; the destination's proxy then sees an unencrypted call from an unknown caller. Unknown callers of one destination can't be told apart, so only the first is recorded.
- **Someone who controls a pod can invent callers of it.** That can draw suspicion to another workload, so an event is a reason to look, not proof. It can't bury the rest: one proxy adds at most 500 different calls, and when a limit is reached, talam drops from the workload that reported the most.
- For destinations without a proxy, the only witness is the caller's own proxy, which an intruder in that pod could influence.
- Turning it off keeps what was learned and recorded; the console says "Off".
- Refused and not-found calls made while the agent restarts, usually a few seconds, are missed. New callers aren't.
- A pod that lives for less than a minute can come and go between two readings.
- Proxies the agent can't reach (a NetworkPolicy that blocks port 15090, for example) are counted and shown, not skipped silently.
- The agent keeps at most 10,000 different calls, and the server 20,000 calls and 500 events per cluster. Beyond that the longest idle are dropped, and the console says the picture is incomplete.
- Every write rewrites the server's whole JSON store, so counts alone are written every 10 minutes. New calls and events are written at once. A cluster at the limit of 20,000 calls adds about 8 MB to that file, and to every other write of it.
