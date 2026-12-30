# Alerts

_Read this page on the [talam website](https://nirvanagit.github.io/talam/docs/alerts/)._

**Related:** reads [ADR-0016](decisions/0016-alerts.md), [`concepts/finding-and-incident.md`](concepts/finding-and-incident.md), [`concepts/security-model.md`](concepts/security-model.md); read by [`install.md`](install.md), [`components/server/README.md`](components/server/README.md)

_For the other direction, an alert from your monitoring that talam should explain, see [Diagnose alerts](incoming-alerts.md)._

talam-server can tell you about urgent problems in Slack, PagerDuty or email, or call any other tool through a webhook. It is off until you add a destination.

```
problem  ->  urgent?  ->  told before?  ->  Slack
                                        ->  PagerDuty
                                        ->  email
                                        ->  webhook -> any other tool
```

Each destination hears about a problem once when it starts, and once when it has been over for 5 minutes.

## Add a destination

Destinations live in the `talam-alerts` Secret in `talam-system`. Each key is a destination's name, and its value is the settings in YAML. For example, write a file `team-slack`:

```yaml
type: slack
url: https://hooks.slack.com/services/T000/B000/XXXX
```

Create the Secret from one or more such files. Use `kubectl create`, not `apply`, which would copy the contents into an annotation:

```bash
kubectl -n talam-system create secret generic talam-alerts --from-file=team-slack
```

The server sees the change within about two minutes. If the Secret didn't exist when talam-server started, that can take as long too. Then send a test:

```bash
kubectl -n talam-system exec deploy/talam-server -- /talam -test-alert=team-slack
```

The console's **Alerts** page shows whether each destination works, and why not.

To change destinations later, create the Secret from all the files again and replace it:

```bash
kubectl -n talam-system create secret generic talam-alerts \
  --from-file=team-slack --from-file=oncall --dry-run=client -o yaml | kubectl replace -f -
```

## Settings for every type

| Setting | Default | |
|---|---|---|
| `type` | required | `slack`, `pagerduty`, `email` or `webhook` |
| `incidents` | `critical` | The least urgent incidents to send: `critical`, `warning`, `info` or `none` |
| `exploited` | `true` | A cluster runs a version of Istio, Kubernetes or ingress-nginx with a vulnerability on [CISA's exploited list](decisions/0013-vulnerability-watch.md). Not for a provider's build of Kubernetes, such as GKE's `v1.33.4-gke.1200`: it may already have the fix, so only the console shows it |
| `threats` | `true` | A workload called an [address that attackers use](threatfox.md). A workload's matches within an hour are one alert, for up to 50 addresses. Nothing is sent unless you add a ThreatFox key |
| `traffic` | `false` | Other [unusual traffic](decisions/0015-traffic-watch.md). Expect ordinary releases to cause some |
| `clusters` | all | A list of cluster names, for example `[prod-eu, prod-us]` |
| `when` | `immediately`; email: `daily 08:00` | `immediately`, or `daily HH:MM` in UTC for one summary a day. Not for PagerDuty |
| `hideNames` | `false` | `true` leaves out the names of clusters, namespaces, resources and policies, and the addresses that were called |
| `ca` | the system's | PEM certificates to trust, for a receiver with a private certificate |

An unknown setting, or one of another type, refuses the whole destination, so a typo can't silently turn alerts off. The console and the log say what is wrong.

Alerts link to the console if you start talam-server with `-console-url=https://…`, the address people open it at.

## Slack

Create an [incoming webhook](https://docs.slack.dev/messaging/sending-messages-using-incoming-webhooks) for the channel and use its address as `url`. Whoever has the address can post there, so treat it as a password.

## PagerDuty

Add an **Events API v2** integration to a service and copy its integration key:

```yaml
type: pagerduty
routingKey: 0123456789abcdef0123456789abcdef
```

talam opens a PagerDuty alert and resolves it when the problem is over. For an account in the EU region, also set `url: https://events.eu.pagerduty.com/v2/enqueue`.

Unusual traffic and calls to known bad addresses are never resolved by talam, because they are events that have already happened. Close those by hand.

## Email

```yaml
type: email
server: smtp.example.com:587
username: talam
password: …
from: talam <talam@example.com>
to: [platform@example.com]
```

The connection is always encrypted: with STARTTLS, or from the start on port 465. talam doesn't send over a server that offers neither. If the server refuses one address in `to`, the others still get the email and the console shows the problem. Leave out `username` and `password` if the server needs none.

By default you get one summary a day, with what is new, what was resolved and what is still open. A summary names at most 200 problems of each sort (20 in Slack) and counts the rest. On a day with nothing to say, no email is sent. Set `when: immediately` for an email per problem.

## Webhook

```yaml
type: webhook
url: https://tools.example.com/talam
secret: whsec_…
```

talam sends a `POST` with JSON:

```json
{
  "type": "talam.alerts",
  "timestamp": "2027-01-04T10:00:00Z",
  "data": {
    "alerts": [
      {
        "id": "c02ee4f54192bc8cc96c8cdd",
        "status": "open",
        "kind": "incident",
        "severity": "critical",
        "title": "istio.virtualservice.dangling-host on VirtualService/shop/web in cluster prod",
        "cluster": "prod",
        "resource": "VirtualService/shop/web",
        "rule": "istio.virtualservice.dangling-host",
        "openedAt": "2027-01-04T10:00:00Z",
        "url": "https://talam.example.com/#incident=inc-1798586008-1"
      }
    ]
  }
}
```

- `status` is `open` or `resolved`. A resolved alert has the same `id`, and a `resolvedAt`.
- `kind` is `incident`, `exploited-vulnerability`, `known-bad-address`, `unusual-traffic` or `test`.
- A daily summary has the type `talam.summary`, and `data.stillOpen` lists what you already know.
- Answer with any `2xx` status within 15 seconds. talam follows no redirect.
- The same alert can arrive twice, for example if your answer was lost. Use the alert's `id`, `status` and `openedAt` to recognize it.

**Check the signature.** With a `secret`, each request is signed as [Standard Webhooks](https://www.standardwebhooks.com) describes, and there are libraries for most languages. Make one with `echo "whsec_$(openssl rand -base64 32)"`.

## When a destination is down

talam tries again after 1, 2 and 5 minutes, then every 15 minutes, or later if the destination says so. A problem that ended in the meantime is sent once, as resolved, unless the destination is PagerDuty and was never called. After a restart, or when you change the settings, everything waiting is tried at once. What a destination hasn't accepted 7 days after the problem ended is dropped, and unusual traffic or a known bad address after a day (two for a daily summary). An alert that fails twice is sent on its own from then on, so one that a destination can't take doesn't hold up the others.

Two metrics on port 8081 help you notice: `talam_alert_destinations_failing` and `talam_alerts_waiting`. talam can't alert you when talam-server itself is down, so watch it from outside.

## Good to know

- **A new destination hears about everything that is already wrong,** except unusual traffic older than a day.
- **What a destination was told belongs to its name.** Change its address and the new receiver hears only about what is new. To send it everything that is open, use a new name.
- **Removing a destination closes nothing.** Open PagerDuty alerts stay open.
- **Alerts contain no LLM text.** The explanation is in the console.
