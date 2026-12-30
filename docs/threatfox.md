# Known bad addresses

_Read this page on the [talam website](https://nirvanagit.github.io/talam/docs/threatfox/)._

**Related:** reads [ADR-0018](decisions/0018-known-bad-addresses.md), [ADR-0015](decisions/0015-traffic-watch.md), [`concepts/security-model.md`](concepts/security-model.md); read by [`alerts.md`](alerts.md), [`components/server/README.md`](components/server/README.md)

[ThreatFox](https://threatfox.abuse.ch), by abuse.ch, is a public list of addresses that malware uses, for example to take orders from its owner. With your own key, talam-server downloads that list and tells you when a workload calls one of them.

```
ThreatFox's whole list  ->  talam-server  <-  who called what outside  <-  each cluster
                                 |
                     both name the same address?
                                 |
                     Security page, and an alert
```

No address your clusters call is sent anywhere, and nothing is blocked. It is off until you add a key.

## Turn it on

1. **Turn on the traffic watch** in each cluster: `spec.telemetry.enabled: true` in its `TalamAgent`. talam can only compare calls it knows about.
2. **Get a key.** Create a free account at [auth.abuse.ch](https://auth.abuse.ch) and copy its Auth-Key. **Confirm your email address** too: until then ThreatFox refuses the list, with "403 Forbidden". Read the [FAQ](https://threatfox.abuse.ch/faq/) first: ThreatFox is free under fair use, and commercial use may need a paid subscription.
3. **Give it to talam-server:**

   ```bash
   kubectl -n talam-system create secret generic talam-threatfox --from-file=key=/dev/stdin
   ```

   Paste the key, press Enter, then Ctrl-D. This way it doesn't end up in your shell's history.

The server reads the key within about two minutes and then the list, every 6 hours. The Security page says when it was last read, or why it couldn't be. After a failure it tries again every 15 minutes. talam-server needs outbound HTTPS to `threatfox-api.abuse.ch`.

## Also check encrypted calls

Istio knows the name behind an outside call in two cases: plain HTTP, and hosts you declared by name in a ServiceEntry (not with a wildcard). Every other call, which is most HTTPS, is counted as going to "unknown". **Without this step talam can't check those.**

Istio can add the address to its count:

```yaml
apiVersion: telemetry.istio.io/v1
kind: Telemetry
metadata:
  name: outside-addresses
  namespace: istio-system   # Istio's root namespace: the whole mesh
spec:
  metrics:
    - providers:
        - name: prometheus
      overrides:
        - match:
            metric: TCP_OPENED_CONNECTIONS
            mode: CLIENT
          tagOverrides:
            talam_outside_address:
              value: "xds.cluster_name == 'PassthroughCluster' ? upstream.address : ''"
        - match:
            metric: REQUEST_COUNT
            mode: CLIENT
          tagOverrides:
            talam_outside_address:
              value: "xds.cluster_name == 'PassthroughCluster' ? upstream.address : ''"
```

Before you apply it:

- **Upgrade talam-server first.** An older one would record each address as a new outside address.
- **Istio uses only one mesh-wide `Telemetry`.** If the root namespace already has one, add these overrides to it.
- **Each new address is a new time series in your Prometheus** too, if it scrapes the proxies. For a workload that calls thousands of addresses, such as a crawler, that adds up. To leave such workloads out, create the `Telemetry` in the namespaces you want instead.
- talam follows up to 300 such addresses per proxy. Calls beyond that still count, without their address, and the console says the picture is incomplete.

## What you get

| On ThreatFox's list | Security page | Alert |
|---|---|---|
| An attacker's own address, confidence 75% or more | Critical | Yes, by default. `threats: false` in a [destination](alerts.md) turns it off |
| Confidence under 75%, or marked as compromised, someone's real server that was taken over | Warning | Only with `traffic: true` |

Confidence is how sure the person who reported the address was. A workload's matches within an hour are one event and one alert; later addresses are added to the event on the page. A match counts from the first minute, also during the traffic watch's learning period, and calls from before the address was listed count too.

**A match is a strong hint, not proof.** Lists contain mistakes, and addresses change hands. **No match proves nothing:** new or private attacker addresses aren't on any list, and ThreatFox says that it leaves out entries older than 6 months. Its list of December 2026 still had some that were first seen in 2020, so an old address, now in other hands, can match too.

To turn it off, delete the Secret. What was recorded stays.

## A mirror

`-threatfox-url` is the address of the zipped CSV. `{key}` in it stands for your key; an address without `{key}` needs none. The file must have the columns of ThreatFox's full export, and both IP addresses and domains; talam refuses anything else rather than show a clean result. `-threatfox-interval` is how often to read it, 5 minutes or more; [`-threatfox-schedule`](cost-and-schedules.md#download-lists-at-set-times) sets times instead. The metric `talam_threatfox_failing` is 1 while the last try failed.
