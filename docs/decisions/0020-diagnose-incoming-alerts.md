# ADR-0020: Alerts from other systems are matched to incidents in code, and the LLM judges the match

**Status:** Accepted
**Related:** reads [ADR-0002](0002-deterministic-analyzers-then-llm.md), [ADR-0010](0010-telltale-agent-server-protocol.md), [ADR-0016](0016-alerts.md), [ADR-0019](0019-llm-limits-and-schedules.md); affects [`../incoming-alerts.md`](../incoming-alerts.md), [`../components/server/README.md`](../components/server/README.md), [`../concepts/security-model.md`](../concepts/security-model.md)

## Context

Monitoring notices symptoms: a service returns 503s. talam knows causes: a route names a subset that doesn't exist. Until now a person had to connect the two, by opening talam after an alert and searching its incidents.

## Decision

```mermaid
flowchart LR
    am["Alertmanager,<br/>Grafana"] -->|"POST /v1/diagnoses"| save["Save, answer 202"]
    save --> match{{"Match with open<br/>incidents, in code"}}
    match -->|"after the next scan"| result["Likely, possible<br/>or nothing found"]
    match -->|"found something"| llm["LLM: does it<br/>explain the alert?"]
```

### An alert starts no new kind of detection

The analyzers already look at the whole cluster every 30 seconds. So an alert is compared with what they found, by namespace and name. The LLM is asked only about what was found, and never to come up with a cause ([ADR-0002](0002-deterministic-analyzers-then-llm.md)). If nothing was found, talam says so, without an LLM call.

We considered letting the LLM use the agent's tools for alerts that match nothing. The agent refuses calls about namespaces without a finding ([ADR-0010](0010-telltale-agent-server-protocol.md)). That rule limits what a compromised server can see, and an alert from outside must not lift it.

### "Nothing found" needs a scan from after the alert

The agent sends the time of its scan with each report, and every 5 minutes if nothing changed. talam compares it with the time of the alert. Before that, the state is "checking". An agent that is connected but can't read its cluster therefore never leads to "nothing found". If the agent isn't connected, it is "could not check". The wrong "nothing found" would send people away from the real cause.

### One format

The endpoint reads Alertmanager's webhook. Grafana sends the same fields, and other tools can produce them. A format per vendor would be more code to keep up with than it is worth now.

### A role that can only send

The new role `alerter` is the only one that doesn't include reading. Its token is stored in a monitoring system, perhaps a hosted one, and must not open the fleet's incidents to it.

### Half of the LLM's daily calls at most

An alert storm must not use up the calls that explain incidents. One firing of an alert causes at most two calls, and all alerts together stop at half of the daily limit. Pods of one workload that raise the same alert share one answer. An alert that still fires is never dropped from the list of 300, because its count would be lost; new ones are refused instead. With an LLM schedule, alerts cause none.

### An unknown cluster is an error, an alert about nothing isn't

If none of the alerts can be assigned to a cluster, a setting is wrong. The answer is `422`, which shows in the sender's log and metrics. An alert without a namespace or a name, such as Prometheus' always firing `Watchdog`, is skipped with a `202`.

## Consequences

- The answer depends on labels. An alerting rule that drops them gets nothing or only "possible causes".
- Matching by name can be wrong both ways. The console says why each problem is listed, and the LLM is told too.
- Labels and annotations of alerts now go to the LLM provider, if something was found.
- Diagnoses aren't sent anywhere. Sending them to the destinations of [ADR-0016](0016-alerts.md) is a possible next step.
- talam doesn't watch whether alerts still arrive.
- Whoever has an `alerter` token can fill the list of 300 diagnoses with made-up alerts, so that real ones are refused for up to a day, and use up alerts' half of the calls. It can't open or change an incident; an alert that names one adds a line to its trace, which keeps the newest five.
- An older server ignores the stored diagnoses and drops them.
