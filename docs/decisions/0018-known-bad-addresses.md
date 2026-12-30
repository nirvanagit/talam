# ADR-0018: Outside calls are compared with ThreatFox's list, on the server and with the user's own key

**Status:** Accepted and implemented for sidecars and gateways. Never run against the real ThreatFox download, which needs a personal key; its format is taken from ThreatFox's documentation and from another open-source reader of the same file.
**Related:** extends [ADR-0015](0015-traffic-watch.md); reads [ADR-0002](0002-deterministic-analyzers-then-llm.md), [ADR-0003](0003-human-in-the-loop-remediation.md), [ADR-0016](0016-alerts.md); affects [`../threatfox.md`](../threatfox.md), [`../components/server/README.md`](../components/server/README.md), [`../components/agent/README.md`](../components/agent/README.md), [`../concepts/security-model.md`](../concepts/security-model.md)

## Context

The traffic watch records a workload's first call to a new outside address. Most of these are harmless, so nobody should be woken for one. But a call to an address that malware is known to use is a different matter, and talam couldn't tell the two apart.

[ThreatFox](https://threatfox.abuse.ch) publishes such addresses, with the malware's name and how sure the reporter is.

## Decision

### Download the list, never ask about an address

ThreatFox also answers questions about one address. Asking would tell a third party what each cluster calls, and would tell an attacker who reads such logs that they were noticed. So the server downloads the whole list and looks addresses up itself.

### Off until the user adds a key

Downloads need a personal, free key, and commercial use may need a subscription. That is between the user and abuse.ch, so talam ships no key and shares none. Without the `talam-threatfox` Secret nothing is downloaded.

ThreatFox wants the key inside the web address, where keys leak easily: into errors, logs and redirects. So talam writes its errors without the address, follows no redirect, and refuses to send the key without TLS. The list itself is kept in memory only.

### Exact matches

| Listed | Matches |
|---|---|
| `203.0.113.7:443` | That address and port. One address can serve many sites, so another port isn't enough. |
| `c2.example` | That name. Not names under it: anyone can get one under a hosting company's domain. |

File hashes and full URLs on the list are skipped, because Envoy's counters contain neither.

A match is recorded from the first minute, without learning. It covers every call talam remembers, so an address that is listed days after it was called is still found.

### Istio can be asked for the address

For HTTPS to a host the mesh doesn't know, Istio counts "unknown". That is how most malware would call out. Istio can add the address as a label with a `Telemetry` resource, which the mesh's owner applies ([how](../threatfox.md#also-check-encrypted-calls)); talam changes no mesh configuration. The agent reads the label if it is there.

Such an address is used only for this comparison. It doesn't count as a "new outside address", because the addresses behind ordinary services change all the time.

If a request also names a host, both are checked. The caller can write any host into a plain HTTP request, but not change where the connection went.

### Urgent only if it is an attacker's own address

A match is **critical**, and alerts by default, if the reporter's confidence is 75% or more and the address isn't marked as compromised, by any report on the list, which means that it belongs to someone whose server was taken over. ThreatFox's own default for a new report is 50%. Everything else is a warning, sent only to destinations that ask for unusual traffic.

These are fixed rules ([ADR-0002](0002-deterministic-analyzers-then-llm.md)). Nothing is blocked and no fix is proposed ([ADR-0003](0003-human-in-the-loop-remediation.md)).

## Consequences

- **The absence of a match proves nothing.** New addresses aren't listed yet, and ThreatFox says that it leaves out entries older than 6 months, though a few much older ones were still in its list in December 2026.
- Anyone can report to ThreatFox, and a wrong entry becomes a wrong alert. Whoever controls the list, or your mirror, can cause false alerts or hide a match. They can't change anything in a cluster.
- Calls that skip the sidecar aren't counted by it, as in [ADR-0015](0015-traffic-watch.md). Nor are the addresses behind a ServiceEntry: there, only the name is checked.
- An intruder who controls a pod can influence what its own proxy reports.
- One event, and so one alert, collects what a workload called within an hour. A repeated call is recorded once; after a day of silence, a new call is a new event. So is one after talam heard nothing from the cluster for a day.
- After a restart nothing is compared until the list has been read again, usually seconds. Calls made in between are compared then.
- With the extra label, each new address is a new time series, also in the user's own Prometheus.
