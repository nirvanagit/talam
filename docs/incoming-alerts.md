# Diagnose alerts from your monitoring

_Read this page on the [talam website](https://nirvanagit.github.io/talam/docs/incoming-alerts/)._

**Related:** reads [ADR-0020](decisions/0020-diagnose-incoming-alerts.md), [`cost-and-schedules.md`](cost-and-schedules.md), [`concepts/security-model.md`](concepts/security-model.md); read by [`install.md`](install.md), [`configuration.md`](configuration.md), [`components/server/README.md`](components/server/README.md)

When Prometheus Alertmanager or Grafana raises an alert, it can call talam. talam then looks for a problem in the mesh that explains it, and shows the answer on the console's **Diagnoses** page. This is the other direction of [Alerts](alerts.md), where talam tells you about problems it found itself.

```
"checkout gets 503s"            talam-server
Alertmanager or Grafana  ─────► 1. which cluster, namespace and service?
        POST /v1/diagnoses      2. which open problems are about those?
                                3. LLM: does one of them explain the alert?
                                             │
                                             ▼
                                console, REST API, talamctl diagnoses
```

It is off until you create a token for the sender.

## Set it up

**1. Create a token** that can only send alerts. It can't read anything, so it does little harm if it leaks from your monitoring system. This needs `talamctl` v0.4.0 or later:

```bash
talamctl auth token -roles alerter -clusters prod-eu -out alertmanager.token > alertmanager.entry
```

Add the entry to the `talam-api-tokens` Secret under the name `alertmanager`, [as for any other token](install.md#people-and-automation).

**2. Tell Alertmanager to call talam.** Mount the token and talam's `ca.crt` into Alertmanager, then add a receiver:

```yaml
route:
  receiver: team          # what you have today
  routes:
    - receiver: talam     # first, before any routes you have
      matchers: [ 'severity="critical"' ]
      continue: true      # go on to the routes below
    - receiver: team      # needed: once a route matches, the default above isn't used
receivers:
  - name: team
  - name: talam
    webhook_configs:
      - url: https://talam-server.talam-system.svc:8443/v1/diagnoses?cluster=prod-eu
        max_alerts: 300   # talam reads no more in one request
        http_config:
          authorization:
            credentials_file: /etc/talam-webhook/token
          tls_config:
            ca_file: /etc/talam-webhook/ca.crt
```

Check that critical alerts still reach your team: `amtool config routes test --config.file=alertmanager.yml severity=critical` must print both receivers.

`cluster` is the cluster's name in talam, as `talamctl clusters` shows it. Leave it out if your alerts have a `cluster` label with the same name.

**In Grafana,** add a contact point of the type Webhook with the same URL. Under the optional settings, put the token in **Authorization Header - Credentials**, and talam's CA certificate in the TLS settings.

**Any other tool** works if it can send this with the header `Authorization: Bearer <token>`:

```json
{
  "alerts": [
    {
      "status": "firing",
      "labels": { "alertname": "CheckoutErrors", "cluster": "prod-eu", "namespace": "shop", "service": "checkout" },
      "annotations": { "summary": "5% of requests fail" },
      "startsAt": "2027-01-04T10:00:00Z"
    }
  ]
}
```

Send it again with `"status": "resolved"` and the same labels when the alert is over. Keep `startsAt` the same while it lasts.

## Labels that talam reads

An alert needs at least one label that says where the trouble is. talam knows those of Kubernetes and Istio metrics:

| For | Labels |
|---|---|
| Cluster, unless it is in the URL | `cluster` |
| Namespace | `namespace`, `exported_namespace`, `kubernetes_namespace`, `destination_service_namespace`, `destination_workload_namespace`, `source_workload_namespace` |
| Workload or Service | `service`, `exported_service`, `service_name`, `app`, `workload`, `deployment`, `statefulset`, `daemonset`, `host`, and Istio's `destination_…` and `source_…` labels |
| Pod | `pod`, `exported_pod`, `kubernetes_pod_name`, `pod_name` |

An alerting rule that sums over everything loses these labels. This one keeps them:

```yaml
- alert: MeshRequestsFailing
  expr: |
    sum by (source_workload, source_workload_namespace, destination_service_name, destination_service_namespace)
      (rate(istio_requests_total{reporter="source", response_code=~"5.."}[5m])) > 0.1
```

## Read the answer

| Result | Meaning |
|---|---|
| Likely cause found | An open problem is about something the alert names |
| Possible causes | There are problems in the same namespace, or in `istio-system`, which can affect every workload |
| Nothing found | A scan since the alert shows no problem that fits. Look elsewhere, such as at the application |
| Checking | No problem found so far, but the agent hasn't confirmed a scan from after the alert. This takes up to 6 minutes, or until the next scan if the cluster has a [schedule](cost-and-schedules.md#scan-less-often) |
| Could not check | The cluster's agent isn't connected or can't scan, or the alert ended or wasn't repeated before talam knew |

- **talam keeps looking** while the alert fires, for up to 24 hours after it was last sent. A problem that shows up later is added. One that is fixed stays listed, as resolved.
- **"Nothing found" isn't "all is well".** It covers [what talam's analyzers check](api/analyzer-catalog.md), and nothing else. Some checks wait before they report: a Service without ready pods counts as a problem only after a grace period, so it can show up some minutes after the alert.
- **Policy violations aren't listed.** They say what you require, not what is broken.
- **talam keeps 300 diagnoses.** The alerts that ended longest ago go first. If 300 alerts still fire, new ones are skipped.

If a problem is found, its incident has the evidence, the explanation and, if there is one, the proposed fix.

## What it costs

The matching is done in code and is free. If it finds something, talam asks the LLM once whether that explains the alert. It asks a second time if more problems show up, and never more often while the alert fires. The same alert with the same problems gets the earlier answer, also if another pod of the same workload raised it.

- **Alerts may use at most half of the [daily limit](cost-and-schedules.md).** The rest stays for incidents. So an alert storm can't use up the day's calls.
- **With an LLM schedule,** alerts aren't sent to the LLM at all. An answer the next morning helps nobody.

In both cases you still see the problems that were found.

**What the LLM sees:** the alert's labels and annotations, and the evidence of the problems. If your annotations hold something that must not leave your network, use [a model you host](configuration.md#the-llm-modelbinding).

## If nothing arrives

| Answer to the sender | Why |
|---|---|
| `202` | Received. `skipped` in the answer lists alerts that talam can't look into, with the reason |
| `401`, `403` | The token is wrong, or lacks the `alerter` role |
| `400` | The request isn't in the format above |
| `413` | The request is over 1 MiB. Alertmanager doesn't try again; lower `max_alerts` |
| `422` | talam doesn't know the cluster, or the token may not use it. Set `?cluster=` |
| `503` | talam couldn't save the alert. Alertmanager tries again |

Alertmanager's log shows these, and its metric `alertmanager_notifications_failed_total` counts them. talam-server logs each skipped alert with the reason.

PagerDuty's and Opsgenie's own webhooks have another format and don't work. Let the tool that alerts them call talam as well.
