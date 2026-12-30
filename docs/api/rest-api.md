# REST API and metrics

_Read this page on the [talam website](https://nirvanagit.github.io/talam/docs/api/rest-api/)._

**Related:** reads [`../concepts/security-model.md`](../concepts/security-model.md), [`../concepts/remediation-flow.md`](../concepts/remediation-flow.md); read by [`../components/server/README.md`](../components/server/README.md), [`../configuration.md`](../configuration.md)

Everything the console and `talamctl` do goes through this API, so your own tools can do it too. It is on port 8443 of talam-server, over HTTPS only.

## Call it

Each request needs an [API token](../configuration.md#who-may-do-what-api-tokens). This function reads the token from a file, so that it never shows up on the command line:

```bash
api() { curl -s --cacert "$TALAM_CA_FILE" -H @<(printf 'Authorization: Bearer %s' "$(cat "$TALAM_TOKEN_FILE")") "https://localhost:8443$1"; }

api /v1/whoami
```

The role `viewer` is part of every role except `alerter`. You only see the clusters that your token allows. `401` means that the token is wrong or missing, and `403` that it lacks the role.

## Endpoints

| Endpoint | Role | What it does |
|---|---|---|
| `GET /v1/whoami` | any | The caller's name, roles and clusters |
| `POST`, `DELETE /v1/session` | none | Console sign-in and sign-out |
| `GET /v1/incidents`, `/v1/incidents/{id}`, `/v1/incidents/{id}/trace` | viewer | `?cluster=` filters the list |
| `GET /v1/incidents/{id}/report` | viewer | The [RCA report](../user-guide.md#share-an-rca-report). `?format=` is `json` (default), `html` or `markdown`; `&download=1` makes it a file |
| `GET /v1/proposals` | viewer | `?state=` and `?cluster=` filter |
| `POST /v1/proposals/{id}/decision` | approver | `{"approve": true, "reason": "..."}` |
| `POST /v1/proposals/{id}/claim`, `/outcome` | applier | See [remediation flow](../concepts/remediation-flow.md#hand-off-to-the-system-that-applies-the-fix) |
| `GET /v1/security` | viewer | Istio, Kubernetes and ingress-nginx versions per cluster, and the bulletins and CVEs that list them |
| `GET /v1/blast-radius` | viewer | What each workload could reach if it were taken over |
| `GET /v1/security/events` | viewer | Unusual traffic per cluster, newest first |
| `GET /v1/alerts` | viewer | Where alerts go and whether they arrive, never an address or a key |
| `POST /v1/diagnoses` | alerter | Takes alerts as Alertmanager's webhook sends them; `?cluster=` says which cluster they are about ([setup](../incoming-alerts.md)) |
| `GET /v1/diagnoses`, `/v1/diagnoses/{id}` | viewer | What talam found out about those alerts. `?cluster=` filters the list |
| `GET /v1/clusters` | viewer | Each cluster's agent: connected, or stale since when |
| `GET /v1/compliance` | viewer | Each cluster's results for every policy |
| `GET /v1/policies` | viewer | The policies, and those rejected as invalid with the reason |
| `GET /v1/stats` | viewer | The numbers at the top of the console, and LLM usage |

[Common tasks](../guides.md) has examples with `jq`.

## Metrics

Prometheus can read `/metrics` on port 8081. It is plain HTTP without a token, because it holds counts only, never a name. The same port has `/healthz` and `/readyz`; only the active replica is ready.

| Metric | Meaning |
|---|---|
| `talam_server_leader` | 1 on the active replica, 0 on a standby. |
| `talam_incidents_open` | Open incidents. |
| `talam_proposals_pending` | Proposals waiting for a decision. |
| `talam_clusters_connected` | Clusters whose agent has a Telltale stream open. |
| `talam_clusters_stale` | Known clusters with no Telltale stream. |
| `talam_clusters_with_nack` | Clusters that ever had a report or policy set refused. |
| `talam_mesh_pods_affected` | Pods running a mesh version with a published vulnerability. |
| `talam_mesh_pods_known_exploited` | Pods running a mesh version with a vulnerability on CISA's exploited list. |
| `talam_mesh_pods_unassessed` | Pods running a mesh version that couldn't be checked for vulnerabilities. |
| `talam_kubernetes_clusters_affected` | Clusters running a Kubernetes or ingress-nginx version with a published vulnerability. |
| `talam_kubernetes_clusters_known_exploited` | Clusters running a Kubernetes or ingress-nginx version with a vulnerability on CISA's exploited list. Includes providers' builds, which may have the fix and send no alert. |
| `talam_kubernetes_clusters_unassessed` | Clusters with a Kubernetes or ingress-nginx version that couldn't be checked. |
| `talam_vulnerability_sources_failing` | Vulnerability sources whose last read failed. |
| `talam_traffic_events_last_day` | Unusual traffic events seen in the last 24 hours. |
| `talam_known_bad_address_events_last_day` | Unusual traffic events about an address on ThreatFox's list, seen in the last 24 hours. |
| `talam_threatfox_failing` | 1 if the last read of ThreatFox's list failed. |
| `talam_traffic_proxies_unreachable` | Proxies whose traffic counts couldn't be read. |
| `talam_alert_destinations_failing` | Alert destinations that refused or missed the last message, or whose settings are wrong. |
| `talam_llm_calls_today` | Calls made to the LLM today. |
| `talam_llm_calls_per_day` | The most calls to the LLM in a day. |
| `talam_llm_incidents_waiting` | Open incidents that wait for the LLM's schedule or daily limit. |
| `talam_alerts_waiting` | Alerts not delivered yet, counted once per destination. |
| `talam_store_writable` | 0 while the store can't be written. |
