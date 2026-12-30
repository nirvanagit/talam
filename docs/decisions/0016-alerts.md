# ADR-0016: The server decides once what deserves an alert, and small senders deliver it

**Status:** Accepted
**Related:** reads [ADR-0002](0002-deterministic-analyzers-then-llm.md), [ADR-0010](0010-telltale-agent-server-protocol.md), [ADR-0013](0013-vulnerability-watch.md), [ADR-0015](0015-traffic-watch.md); affects [`../alerts.md`](../alerts.md), [`../components/server/README.md`](../components/server/README.md), [`../concepts/security-model.md`](../concepts/security-model.md)

## Context

talam found urgent problems and showed them in its console. Nobody heard about one unless they had the page open.

Alerts bring their own problems. Too many teach people to ignore them. One that is lost is worse than none, because people rely on it. And an alert carries names of clusters and workloads out of the network.

## Decision

```mermaid
flowchart LR
    store["What is wrong now<br/>incidents, exploited<br/>vulnerabilities, traffic"]
    decide{{"For each destination:<br/>what has it yet to hear?"}}
    told["What each destination<br/>has been told, on disk"]
    store --> decide
    told <--> decide
    decide --> webhook & slack["Slack"] & pagerduty["PagerDuty"] & email
```

### Compare states, don't forward events

Every 10 seconds the server compares what is wrong now with what each destination has been told, and sends the difference. What was told is in the store. So a restart, a failover or a day-long outage at Slack loses nothing and repeats nothing, and there is no queue to overflow.

- **One alert per problem.** A problem is an open incident, one exploited CVE in one cluster, or one unusual traffic event.
- **A problem must be gone for 5 minutes before anyone hears "resolved".** One that comes and goes is one alert.
- **"Resolved" needs evidence.** An incident is resolved when its analyzer ran and no longer found it. A CVE is gone when the cluster's agent reports now, and the bulletins (or Kubernetes' CVE feed) clearly rule it out for every version it runs. A silent agent resolves nothing.
- **Fixed rules, no LLM** ([ADR-0002](0002-deterministic-analyzers-then-llm.md)), and no LLM text in an alert. It is written from cluster data, may be wrong, and isn't needed to decide whether to look.

### Quiet by default

Without a destination nothing is sent. A new one gets critical incidents and vulnerabilities on CISA's exploited list. Less urgent incidents and unusual traffic have to be asked for. [ADR-0018](0018-known-bad-addresses.md) adds calls to an attacker's address to the defaults.

### One Secret, not a CRD

Each key of the `talam-alerts` Secret is a destination, with all its settings. A Slack address is a credential: whoever has it can post to the channel. With a CRD, every destination would be an object plus a Secret, and the server's Role would have to name each of those. The server already reads its tokens from mounted Secrets this way.

### Senders only deliver

Each of the four turns the same message into what its destination expects. They don't filter, retry or remember. The webhook follows [Standard Webhooks](https://www.standardwebhooks.com), so receivers can check its signature with an existing library.

## Consequences

- An alert usually arrives within about 10 seconds of the server learning of the problem. A destination that is slow to answer can delay the others by up to about 25 seconds.
- **Delivery is at least once.** If an answer is lost, the alert is sent again. PagerDuty merges the two; a Slack channel shows both.
- **A failing destination can't report its own failure.** The console and the metric `talam_alert_destinations_failing` show it.
- **If talam-server itself is down, no alert is sent.** Watch it from outside, for example with `/healthz` or the metrics.
- A CVE alert stays open while a cluster runs a version talam can't check, such as a custom tag or one too old for the bulletins, after a cluster is taken away for good, and after the vulnerability watch is turned off. Close it at the destination.
- Unusual traffic is an event, not a state, so it is never resolved. At PagerDuty a person has to close it.
- Every change is written with the rest of the store, so a round with news costs up to two writes per message.
- There is no routing by team or namespace, no escalation and no mute. PagerDuty and tools behind the webhook have those.
