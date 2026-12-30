# Component: server

**Related:** reads [`ADR-0001`](../../decisions/0001-server-agent-operator-split.md), [`ADR-0002`](../../decisions/0002-deterministic-analyzers-then-llm.md), [`ADR-0003`](../../decisions/0003-human-in-the-loop-remediation.md), [`ADR-0006`](../../decisions/0006-mcp-evidence-enrichment.md), [`../../concepts/finding-and-incident.md`](../../concepts/finding-and-incident.md), [`../../concepts/remediation-flow.md`](../../concepts/remediation-flow.md), [`ADR-0010`](../../decisions/0010-telltale-agent-server-protocol.md), [`ADR-0011`](../../decisions/0011-mesh-policies-and-compliance.md), [`ADR-0012`](../../decisions/0012-fleet-console-and-investigation-trace.md), [`ADR-0013`](../../decisions/0013-vulnerability-watch.md), [`ADR-0014`](../../decisions/0014-blast-radius.md), [`ADR-0015`](../../decisions/0015-traffic-watch.md), [`ADR-0016`](../../decisions/0016-alerts.md), [`ADR-0019`](../../decisions/0019-llm-limits-and-schedules.md), [`../../api/crds.md`](../../api/crds.md); links to [`../agent/README.md`](../agent/README.md), [`../agent/tools.md`](../agent/tools.md)

talam-server is the only component that talks to an LLM provider and the only place that holds cross-cluster, historical state ([ADR-0001](../../decisions/0001-server-agent-operator-split.md)). It can run in-cluster or entirely outside Kubernetes — agents only need network reachability to it.

## Subsystems

| Subsystem | Job |
|---|---|
| Correlation engine | Groups related findings across agents into one [`Incident`](../../concepts/finding-and-incident.md#incident). |
| Evidence enrichment | Before it asks for an explanation, calls the tools of the incident's own cluster through its agent. A fixed table (`internal/server/enrich`) picks the first calls; if the cluster opted in, the LLM may then choose up to 3 more. Explanation and proposal are written from the same evidence ([agent tools](../agent/tools.md), [ADR-0010](../../decisions/0010-telltale-agent-server-protocol.md)). |
| LLM gateway | Turns a Finding/Incident + its (enriched) evidence into a prompt, calls the configured model, and validates the structured response before storing it. Text from the cluster is marked as data, not instructions. Two calls per finding — explain, then propose — never one ([ADR-0002](../../decisions/0002-deterministic-analyzers-then-llm.md)). |
| Remediation broker | Holds proposed fixes until someone with the `approver` role decides, then hands approved ones to the system that applies them: claim with a lease, then report the outcome. It never applies anything and never connects to a cluster. Full state flow: [`../../concepts/remediation-flow.md`](../../concepts/remediation-flow.md). |
| History store | Incidents, proposals, decisions, outcomes, compliance reports and traces, in one JSON file on a 1 GiB PersistentVolumeClaim (`talam-server-data`). Each write is flushed to disk before the server acknowledges a report or answers a request that changed something. There is no backup or retention yet; a Postgres store is planned. |
| Leader election | Replicas elect one leader with the `talam-server` Lease. Only the leader opens the store and listens on 8443 and 9443; a standby reports not ready. The leader checks its lease before every write and exits if it loses it. On a clean shutdown it hands the lease over at once ([install](../../install.md#7-optional-a-standby-server)). |
| Telltale | gRPC on port 9443, TLS 1.3 only ([ADR-0010](../../decisions/0010-telltale-agent-server-protocol.md)). Authenticates each agent stream by its bearer token against the hashes in the `talam-agent-tokens` Secret, reread every 10 seconds, and takes the cluster's identity from the token alone. Applies each findings report and ACKs it, or NACKs it with a reason; skips a version already applied, including after a restart. Keeps one stream per cluster, ends streams after 30 minutes (±10%) and when it sees that their token was revoked, and says Goodbye on shutdown. `GET /v1/clusters` shows each cluster as connected or stale since when, with the last refused report. |
| Policy registry | Reads `TalamPolicy` objects in its namespace, rejects invalid ones (listed with the reason), and computes each cluster's policy set. It pushes the set to each agent over Telltale once the policies have been read, and again whenever they change; compliance reports come back on the same stream. Violations of policies with `raiseIncident` become incidents ([ADR-0011](../../decisions/0011-mesh-policies-and-compliance.md), [`../../concepts/policy-and-compliance.md`](../../concepts/policy-and-compliance.md)). |
| Investigation trace | Records every step behind an incident: agent reports, tool calls with arguments and results, what the LLM asked to look at, LLM prompts and responses (including rejected ones), decisions and outcomes. Served at `GET /v1/incidents/{id}/trace` ([ADR-0012](../../decisions/0012-fleet-console-and-investigation-trace.md), [`../../concepts/investigation-trace.md`](../../concepts/investigation-trace.md)). |
| Vulnerability watch | Every 6 hours, reads Istio's security bulletins, the Kubernetes project's CVE feed, CISA's known exploited vulnerabilities and EPSS scores, and compares them in code with the Istio, Kubernetes and ingress-nginx versions each agent reports. Sends nothing about the fleet; keeps the last good copy when a source fails, and shows the failure. Served at `GET /v1/security` and on the console's Security page ([ADR-0013](../../decisions/0013-vulnerability-watch.md), [ADR-0017](../../decisions/0017-more-vulnerability-sources.md)). Flags: `-advisories` (default true), `-advisories-interval` or [`-advisories-schedule`](../../cost-and-schedules.md#download-lists-at-set-times), and `-advisories-istio-index-url`, `-advisories-istio-files-url`, `-advisories-kev-url`, `-advisories-kubernetes-url` and `-advisories-epss-url` for a mirror; the last two, left empty, turn their source off. |
| Blast radius | Stores each cluster's newest report of what its workloads could reach, and lists those to look at first on top: reachable from outside, then free to connect to the internet. Served at `GET /v1/blast-radius` and on the console's Blast radius page ([ADR-0014](../../decisions/0014-blast-radius.md)). |
| Traffic watch | Learns which calls each cluster makes from the counts agents report, then records new callers, new outside addresses, unencrypted calls and bursts of refused or not-found requests. Fixed rules, no LLM; nothing is blocked and no incident is opened. Served at `GET /v1/security/events` and on the console's Security page ([ADR-0015](../../decisions/0015-traffic-watch.md)). Flag: `-traffic-learning` (default 7 days). |
| Known bad addresses | Off without the `talam-threatfox` Secret. Every 6 hours downloads ThreatFox's list with the user's key, and compares the outside calls from the traffic watch with it, in memory. Matches are events of the traffic watch; `GET /v1/security` says when the list was read ([ADR-0018](../../decisions/0018-known-bad-addresses.md), [setup](../../threatfox.md)). Flags: `-threatfox-key-file`, `-threatfox-url`, and `-threatfox-interval` or [`-threatfox-schedule`](../../cost-and-schedules.md#download-lists-at-set-times). |
| Alerts | Every 10 seconds, compares what is wrong with what each destination in the `talam-alerts` Secret has been told, and sends the difference to Slack, PagerDuty, email or a webhook. Off without that Secret. Served at `GET /v1/alerts` and on the console's Alerts page ([ADR-0016](../../decisions/0016-alerts.md), [setup](../../alerts.md)). Flags: `-alerts-dir`, `-console-url` (for links), and `-test-alert NAME`, which sends a test and exits. |
| REST API + console | HTTPS on port 8443, for `talamctl`, the systems that apply fixes, and the built-in console: incidents with their trace, proposals with approve/reject, per-cluster compliance, and vulnerable mesh versions. Served by talam-server itself as static files (`internal/server/ui`), no build step, under a strict Content-Security-Policy; the console never interprets displayed data as HTML ([ADR-0012](../../decisions/0012-fleet-console-and-investigation-trace.md)). Every request needs an API token or a console session, with roles and cluster scope from the `talam-api-tokens` Secret ([security model](../../concepts/security-model.md#rest-api-and-console)). |
| Health and metrics | Plain HTTP on port 8081: `/healthz`, `/readyz` (true only on the leader), and Prometheus metrics at `/metrics` (`talam_server_leader`, `talam_incidents_open`, `talam_proposals_pending`, `talam_clusters_connected`, `talam_clusters_stale`, `talam_clusters_with_nack`, `talam_store_writable`, `talam_mesh_pods_affected`, `talam_mesh_pods_known_exploited`, `talam_mesh_pods_unassessed`, `talam_kubernetes_clusters_affected`, `talam_kubernetes_clusters_known_exploited`, `talam_kubernetes_clusters_unassessed`, `talam_vulnerability_sources_failing`, `talam_traffic_events_last_day`, `talam_traffic_proxies_unreachable`, `talam_known_bad_address_events_last_day`, `talam_threatfox_failing`, `talam_alert_destinations_failing`, `talam_alerts_waiting`, `talam_llm_calls_today`, `talam_llm_calls_per_day`, `talam_llm_incidents_waiting`). Counts only. |

## REST API

| Endpoint | Role | |
|---|---|---|
| `GET /v1/whoami` | any | The caller's name, roles and clusters |
| `POST`, `DELETE /v1/session` | none | Console sign-in and sign-out |
| `GET /v1/incidents`, `/v1/incidents/{id}`, `/v1/incidents/{id}/trace` | viewer | `?cluster=` filters the list |
| `GET /v1/proposals` | viewer | `?state=` and `?cluster=` filter |
| `POST /v1/proposals/{id}/decision` | approver | `{"approve": true, "reason": "..."}` |
| `POST /v1/proposals/{id}/claim`, `/outcome` | applier | See [remediation flow](../../concepts/remediation-flow.md#hand-off-to-the-system-that-applies-the-fix) |
| `GET /v1/security` | viewer | Istio, Kubernetes and ingress-nginx versions per cluster, and the bulletins and CVEs that list them |
| `GET /v1/blast-radius` | viewer | What each workload could reach if it were taken over |
| `GET /v1/security/events` | viewer | Unusual traffic per cluster, newest first |
| `GET /v1/alerts` | viewer | Where alerts go and whether they arrive, never an address or a key |
| `GET /v1/clusters`, `/v1/compliance`, `/v1/policies`, `/v1/stats` | viewer | |

## LLM limits

talam-server makes at most `callsPerDay` LLM calls a day, by default 100, and with a `schedule` only at set times. Both are in the [`ModelBinding`](../../api/crds.md#modelbinding); the flag `-llm-calls-per-day` applies where it sets no number. Incidents that wait are looked at critical ones first. [Limit LLM costs](../../cost-and-schedules.md) shows how to set them, and [ADR-0019](../../decisions/0019-llm-limits-and-schedules.md) says why they work this way.

## LLM provider interface

Provider-agnostic by design: the gateway targets a small internal interface (`Explain(ctx, evidence) → string`, `Propose(ctx, explanation) → RemediationProposal`), backed by Claude by default with an adapter for any OpenAI-compatible endpoint — so an org can point talam at a self-hosted model for air-gapped clusters. Every output is schema-validated before storage; a malformed or hallucinated patch is rejected and surfaced as "explanation only."

Which provider/model backs the gateway is itself Kubernetes-native: talam-server polls a [`ModelBinding`](../../api/crds.md#modelbinding) custom resource in its own namespace and rebuilds its provider whenever that object changes — no restart needed to switch models or rotate to a different provider. This sits on top of, not instead of, the plain environment-variable path (`ANTHROPIC_API_KEY`, `TALAM_LLM_MODEL`), which remains the fallback when no `ModelBinding` is found or talam-server runs outside Kubernetes entirely (which it can — see the intro above).

### When an LLM call fails

If the explain or propose call fails for an open incident, talam-server tries it again. Each attempt can cost money, so the number is small and kept in the store:

| What failed | Attempts in total |
|---|---|
| No reply: a refused key, a rate limit, an outage, a timeout | 5, waiting at least 1, 5, 15 and 60 minutes in between |
| An explanation that can't be used: cut off, declined, empty or unreadable | 2 |
| A proposal that can't be used: also one that fails validation | 1 |

- **Every attempt counts towards the [daily limit](#llm-limits).** An incident that waits for the limit or the schedule hasn't failed, and keeps its attempts.
- **Retries run one at a time.** If an incident gets no reply, the others wait for the next round 15 seconds later. During an outage that is one incident per round, so with many incidents the waits are longer.
- **A provider may bill a call that timed out,** although talam never got the reply.
- **A changed `ModelBinding` or key starts over at once,** with all attempts, or at the next run if there is a schedule. The binding is read every 30 seconds.
- **A restart** gives each incident talam had given up on one more attempt, a minute after the start, because the restart may have brought a new key. An incident whose first explanation was cut short gets one too. If the first read of the `ModelBinding` after the restart fails, the next good one counts as a change, so those incidents get all their attempts.
- **An attempt repeats the step from the latest scan.** With follow-up calls on, repeating an explanation can include up to 3 of those LLM calls. An attempt counts from its start, even if the server is killed during it.
- **A resolved incident isn't retried.** If the problem comes back, it starts over.

Every attempt is in the incident's trace. The server's log says when the next one is, or that talam has given up.
