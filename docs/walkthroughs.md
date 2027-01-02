# Walkthroughs

_Read this page on the [talam website](https://nirvanagit.github.io/talam/docs/walkthroughs/)._

**Related:** reads [`user-guide.md`](user-guide.md), [`configuration.md`](configuration.md), [`concepts/remediation-flow.md`](concepts/remediation-flow.md), [ADR-0014](decisions/0014-blast-radius.md), [ADR-0015](decisions/0015-traffic-watch.md)

Two complete stories, from cause to result. You can follow both on your own machine.

1. [A payment call breaks](#1-a-payment-call-breaks): find a fault, understand it, fix it. 10 minutes.
2. [A workload is taken over](#2-a-workload-is-taken-over): limit the damage in advance, then catch the attacker. 30 minutes, mostly waiting.

Prefer to watch first? [Both stories are on video](https://nirvanagit.github.io/talam/#videos), under two minutes each. The second video plays the attack first and closes the gaps afterwards.

## Before you start

You need the local cluster from [Getting started](getting-started.md): run `make up`, then leave `make port-forward` running in a second terminal. The first story also uses [`jq`](https://jqlang.org). These stories make a cluster insecure on purpose, so never use one you care about.

In your first terminal, from the root of the repository:

```bash
go build -o bin-host/talamctl ./cmd/talamctl
export PATH="$PWD/bin-host:$PATH"
export TALAM_TOKEN_FILE=.telltale/api-admin.token TALAM_CA_FILE=.telltale/ca-bundle.crt
kubectl config use-context kind-talam-demo
```

`make up` also creates a few problems of its own in the `demo` namespace and applies the baseline policies. You will see those next to the ones below, and your numbers will differ from the pictures.

<sub>About the pictures: they come from a real run on a local cluster. To avoid a paid call, the explanation and the patch are answers that claude-sonnet-5 gave for this same scenario in an earlier test, replayed with this cluster's pod name. That is why the LLM's name starts with `openai-compatible`. The one-line title and the risk of the fix were written for the picture. Yours will be worded differently. The ThreatFox list in the pictures is a sample with invented entries, `c2.attacker.example` among them.</sub>

---

## 1. A payment call breaks

**The story.** The `payments` team turned on strict mutual TLS: its workloads now refuse anything that isn't encrypted by the mesh. The `shop` team has an old setting, long forgotten, that says "send plain text to payments".

```
        shop                                   payments
   ┌────────────┐      plain text         ┌─────────────────┐
   │   client   │ ───────────────────► ✗  │ accepts mutual  │
   └────────────┘                         │ TLS only        │
   DestinationRule                        └─────────────────┘
   "tls: DISABLE"                         PeerAuthentication
                                          "STRICT"
```

Each setting is valid alone. Only together do they break, and they belong to different teams. That is why it's hard to find by hand.

### Step 1: break it

```bash
kubectl apply -f deploy/scenarios/00-healthy.yaml -f deploy/scenarios/20-mtls-mismatch.yaml
kubectl -n shop wait --for=condition=Available --timeout=120s deploy --all
kubectl -n payments wait --for=condition=Available --timeout=120s deploy --all
```

Call payments as the shop does:

```bash
kubectl -n shop exec deploy/client -c curl -- curl -s -w ' %{http_code}\n' http://payments.payments:8000/get
```

```
upstream connect error or disconnect/reset before headers. reset reason: connection termination 503
```

Now check the pods: `kubectl -n payments get pods` says `2/2 Running`. Kubernetes sees nothing wrong.

### Step 2: see what talam found

The agent scans every 30 seconds. Open https://localhost:8443 and select the incident for `DestinationRule/shop/payments-legacy`.

![The incident, with the LLM's explanation on the left and the trace on the right](images/incident.png)

Read it from top to bottom:

- **Agent reported.** A fixed rule, `istio.peerauth.mtls-mismatch`, found the conflict. No LLM was involved.
- **LLM: explain.** Open "evidence sent" to see all that the LLM got: resource names and TLS modes, not your traffic.
- **LLM: propose fix.** The drafted patch.

The explanation names both settings and says which one to change. It also says who is *not* affected.

If you set up [alerts](alerts.md), one arrived too:

```json
{"status": "open", "severity": "critical",
 "title": "istio.peerauth.mtls-mismatch on DestinationRule/shop/payments-legacy in cluster kind-local"}
```

### Step 3: decide

Open **Proposals**.

![The proposed patch: first a test of the resource's version, then one replaced value](images/proposal.png)

The patch has two operations:

1. `test` checks that the resource is still the version talam looked at. If someone changed it since, the whole patch fails and nothing happens.
2. `replace` changes one value: `DISABLE` becomes `ISTIO_MUTUAL`.

Ask yourself what you would ask about any change: is this the right resource, and does it do only what the explanation says? Then approve it, here or with:

```bash
talamctl proposals Pending      # find the one whose target is payments-legacy
talamctl approve <proposal-id> "checked with the payments team"
```

**Nothing has changed in the cluster yet.** Approving only releases the patch.

### Step 4: apply it

In production your deployment tool does this step. Here you play that part. First *claim* the fix, so nobody applies it at the same time:

```bash
ID=<proposal-id>
talamctl claim $ID > /tmp/proposal.json

kubectl patch "$(jq -r .target.kind /tmp/proposal.json)" "$(jq -r .target.name /tmp/proposal.json)" \
  -n "$(jq -r .target.namespace /tmp/proposal.json)" --type=json -p "$(jq -c .patch /tmp/proposal.json)"

talamctl outcome $ID applied "by hand"
```

### Step 5: check

Repeat the call from step 1. It now ends in `200`. Within 30 seconds the agent scans again, doesn't find the problem, and the incident closes by itself:

![The finished trace: reported, explained, proposed, approved by admin, claimed, applied, and no longer reported by the agent](images/incident-resolved.png)

**This trace is your record.** It says who approved what and when, and that the problem was really gone afterwards. "Applied" alone doesn't close an incident; only a scan that no longer finds it does.

```bash
kubectl delete namespace shop payments   # clean up
```

> **Explain it back:** Two teams' settings contradicted each other. A fixed rule found it, the LLM explained it, I approved a one-line patch, I applied it, and the next scan proved that it worked.

---

## 2. A workload is taken over

**The story.** An online store has three workloads. Only `web` is open to the internet. One day an attacker finds a hole in `web` and can run commands in its pod.

```
  internet ──► gateway ──► web ──► orders ──► payments
                            ▲
                            └── the attacker is here. Where can they go next?
```

You can't promise that this never happens. You can decide in advance how far it gets, and make sure that you notice.

### Step 1: turn on the traffic watch

```bash
kubectl patch talamagent kind-local --type merge -p '{"spec":{"telemetry":{"enabled":true}}}'
```

talam first learns which calls are normal, for 7 days. For this exercise, 5 minutes will do:

```bash
kubectl -n talam-system patch deploy talam-server --type=json \
  -p '[{"op":"add","path":"/spec/template/spec/containers/0/args/-","value":"-traffic-learning=5m"}]'
kubectl -n talam-system rollout status deploy/talam-server
```

The server restarts, so start `make port-forward` again and sign in again.

### Step 2: start the store

```bash
kubectl apply -f deploy/walkthrough/store.yaml
kubectl -n store wait --for=condition=Available --timeout=120s deploy --all
```

Each pod has an extra container, `shell`, to make calls from inside it. Make the store's normal calls, so that talam learns them:

```bash
from() { kubectl -n store exec "deploy/$1" -c shell -- curl -sk -o /dev/null -w "$1 -> $2 %{http_code}\n" --max-time 5 "$2"; }

from web http://orders/get
from orders http://payments/get
```

Both answer `200`.

### Step 3: ask what an attacker could reach

Open **Blast radius**.

![Blast radius before: store/web is reachable from outside and can reach all other workloads, the internet, the cloud's metadata address and the Kubernetes API](images/blast-radius-before.png)

`store/web` is on top, because it's reachable from outside. Read its row as the attacker would:

| Column | What it gives an attacker |
|---|---|
| Other workloads: 3 of 3 freely | `payments` directly, although `web` never needs it |
| Internet: open | A way to send stolen data out, and to fetch more tools |
| Cloud metadata: open | On a cloud, often the credentials of the whole node |
| Kubernetes API: open, with a token | A first step towards the cluster itself |

Try one yourself. This asks the Kubernetes API for its version, from inside `web`:

```bash
from web https://kubernetes.default.svc/version
```

It answers `200`.

### Step 4: write the rules down as policies

You want limits, and you want to know if they ever disappear. That is what policies are for. `make up` already applied the baseline. For this exercise, limit it to the store:

```bash
kubectl apply -f deploy/policies/baseline.yaml
for p in $(kubectl -n talam-system get talampolicies -o name); do
  kubectl -n talam-system patch $p --type merge \
    -p '{"spec":{"namespaces":{"matchLabels":{"kubernetes.io/metadata.name":"store"}}}}'
done
```

After a minute, open **Compliance**:

![Compliance before: four of seven policies are not met, with eight violations listed](images/compliance-before.png)

Four policies fail, and the list below says where and why. `mtls-strict` also opened an incident, because it sets `raiseIncident`.

### Step 5: close the ways out

> **Only for a test cluster.** The file switches the whole mesh to strict mutual TLS at once, which cuts off every client outside the mesh. On a real cluster, start with a NetworkPolicy for one workload.

[`deploy/walkthrough/store-locked.yaml`](../deploy/walkthrough/store-locked.yaml) does three things:

| What | Why |
|---|---|
| Mutual TLS is `STRICT` in the whole mesh | Every caller has to prove who it is. Without this, the next rule can be sidestepped |
| Nobody may call anything in the store, except gateway → web → orders → payments | `web` can no longer call `payments` |
| Connections may go to pods in the cluster only | No internet, no metadata address, no Kubernetes API |

```bash
kubectl apply -f deploy/walkthrough/store-locked.yaml
from web http://orders/get                        # 200: the store still works
from orders http://payments/get                   # 200
from web https://kubernetes.default.svc/version   # 000: no connection any more
```

**If the last one still answers `200`,** restart the store's pods with `kubectl -n store rollout restart deploy` and try again. If it still does, your network plugin doesn't enforce NetworkPolicies. talam reads the rules and can't see whether they are enforced. That's why you test it.

After the next scan every policy is met:

![Compliance after: all seven policies are met](images/compliance-after.png)

And the blast radius of `web` has shrunk:

![Blast radius after: for the store's workloads the internet, the cloud's metadata address and the Kubernetes API are blocked, and store/web can reach two workloads instead of three](images/blast-radius-after.png)

`web` can still reach two workloads: `orders`, which it needs, and `talam-server`, which is outside the mesh and that no rule protects yet. After `make up` there is a third, `demo/httpbin-v1`, which also has no rules. Open "which, and why" to see the reason for each.

### Step 6: play the attacker

Wait until the **Security** page no longer says "learning" next to the cluster. Then look around from inside `web`, as an attacker would. First, try `payments` 30 times:

```bash
kubectl -n store exec deploy/web -c shell -- sh -c \
  'for i in $(seq 30); do curl -s -o /dev/null -w "%{http_code} " http://payments/get; done; echo'
```

Every answer is `403`: the rule from step 5 holds.

Next, call home. This needs [a ThreatFox key](threatfox.md#turn-it-on); without one, skip it. Pick a domain from [ThreatFox's list](https://threatfox.abuse.ch/browse/) with a confidence of 75% or more that isn't marked as compromised, because only those send an alert. Put its name in a request to `192.0.2.1`. That address is reserved for examples and belongs to nobody, so the attacker's server is never contacted:

```bash
kubectl -n store exec deploy/web -c shell -- \
  curl -s -o /dev/null --max-time 3 -H 'Host: DOMAIN-FROM-THE-LIST' http://192.0.2.1/
```

### Step 7: see that you were told

Within about two minutes, **Security** shows it:

![Unusual traffic: store/web called a known bad address, called payments and an outside address for the first time, and was refused 30 times by payments](images/unusual-traffic.png)

| Event | What happened |
|---|---|
| **Known bad address** | `web` tried to call an address that ThreatFox lists as run by attackers |
| **New caller** | `web` called `payments` for the first time |
| **New outside address** | The call to the listed address, seen a second way: `web` never called anything outside before |
| **Many refused calls** | `payments` answered `web` with 401 or 403 at least 20 times in a minute |

**Known bad address** is also an alert, if you have [a destination](alerts.md). The others are sent only to a destination with `traffic: true`:

```json
{"status": "open", "severity": "critical", "kind": "known-bad-address",
 "title": "store/web called an address that ThreatFox lists as used by attackers, in cluster kind-local"}
```

**Both attempts failed, and you still heard about them.** That's the point of using the two together: limits stop the attacker, and the watch tells you that someone is there.

What would you do now? The event about refused calls shows the certificate that the caller presented, so you know that it really was `store/web`. Keep a copy of the pod for investigation, replace it, and look for the hole in `web`. The [versions table](user-guide.md#security) on the same page is a good place to start.

### Clean up

```bash
kubectl delete -f deploy/walkthrough/store-locked.yaml
kubectl delete namespace store
kubectl patch talamagent kind-local --type merge -p '{"spec":{"telemetry":{"enabled":false}}}'
for p in $(kubectl -n talam-system get talampolicies -o name); do   # check every namespace again
  kubectl -n talam-system patch $p --type merge -p '{"spec":{"namespaces":{"matchLabels":null}}}'
done
```

`make deploy` puts the 7 days of learning back. Or delete the whole cluster with `make down`.

> **Explain it back:** I looked at how far an attacker could get from the workload that faces the internet. I wrote limits, and policies that tell me if a limit disappears. Then I attacked myself: the limits held, and talam told me who tried what.

---

## More to try

`make scenarios` sets up 13 cases, the first story among them, and shows what a client sees for each. Eleven are faults, one of which appears only after 10 minutes. Two look like faults but aren't, and talam must not report them. Compare the list with the incidents that appear.
