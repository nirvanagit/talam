# Install a release

_Read this page on the [talam website](https://nirvanagit.github.io/talam/docs/install/)._

Install a published talam release on an existing Kubernetes cluster that runs Istio. To try talam on a throwaway local cluster built from source, use [Getting Started](getting-started.md) instead.

This page is for v0.2.0 and later. Agents, people and scripts all need credentials to talk to talam-server (step 2). To install v0.1.0 itself, follow [this page at v0.1.0](https://github.com/nirvanagit/talam/blob/v0.1.0/docs/install.md). To move from v0.1.0, see [Upgrade from v0.1.0](#upgrade-from-v010).

> **Preview.** Every connection to talam-server is encrypted and authenticated ([ADR-0010](decisions/0010-telltale-agent-server-protocol.md)), but there is no single sign-on, rate limiting or lockout yet. Keep port 8443 off the public internet. See [SECURITY.md](../SECURITY.md).

## Prerequisites

- A Kubernetes cluster with Istio installed, and `kubectl` access with permission to create CRDs and cluster RBAC
- A default StorageClass, for talam-server's 1 GiB volume (or set `storageClassName` on the `talam-server-data` PersistentVolumeClaim)
- An LLM for the explanations: an Anthropic API key, stored in a Kubernetes Secret (step 3), or [another provider](llm-providers.md)
- Optional: outbound HTTPS from talam-server to `api.github.com` and `raw.githubusercontent.com`, to check your Istio versions against published vulnerabilities ([ADR-0013](decisions/0013-vulnerability-watch.md)), and to `kubernetes.io` and `epss.empiricalsecurity.com`, for Kubernetes' vulnerabilities and the chance of an attack ([ADR-0017](decisions/0017-more-vulnerability-sources.md)). Without it the console's Security page shows that the sources can't be read; use `-advisories=false` to turn it off, or point the `-advisories-*-url` flags at a mirror.
- Optional: your own ThreatFox key and outbound HTTPS to `threatfox-api.abuse.ch`, to find calls to [addresses that attackers use](threatfox.md).
- `talamctl` from the same release, to create the Telltale credentials (step 2)

## 1. Install talam

`VERSION` is the release to install.

```bash
VERSION=v0.4.0
BASE=https://github.com/nirvanagit/talam/releases/download/$VERSION

kubectl apply -f $BASE/talam-crds.yaml
kubectl wait --for=condition=Established --timeout=60s -f $BASE/talam-crds.yaml

kubectl apply -f $BASE/talam-install.yaml
kubectl -n talam-system wait --for=condition=Available --timeout=300s deploy --all
```

The first file holds the CRDs. They have to be established before the second file, because the operator and the server read objects of those kinds. The second installs the `talam-system` namespace, talam-operator and talam-server. Its images are pinned by digest.

If talam-server stays unavailable, check its volume claim: `kubectl -n talam-system get pvc talam-server-data`. It stays `Pending` without a default StorageClass.

To check the files before applying them, download them and compare against `SHA256SUMS` on the [release page](https://github.com/nirvanagit/talam/releases).

## 2. Create the credentials

talam-server needs a certificate, used on both its ports, and two lists of token hashes (never the tokens themselves): one for agents and one for people and scripts. Agents report over Telltale (port 9443) with a token that identifies their cluster. The console, `talamctl` and your automation use the REST API (port 8443) with a token that identifies a person or a system.

Run these on a trusted machine. The CA key and the tokens stay in `./telltale`. Keep that directory safe, or delete it once the Secrets exist: you'll need the CA key again only to issue a new server certificate.

Create a CA, and a certificate for every name agents reach the server by. `CLUSTER` is the name the console shows for this cluster.

```bash
NS=talam-system
CLUSTER=this-cluster
umask 077

talamctl telltale ca -out telltale/ca
talamctl telltale server-cert -ca telltale/ca -out telltale/server \
  -hosts talam-server.$NS.svc,talam-server.$NS.svc.cluster.local,localhost
kubectl -n $NS create secret generic talam-server-tls --type=kubernetes.io/tls \
  --from-file=tls.crt=telltale/server/tls.crt --from-file=tls.key=telltale/server/tls.key
```

In the same terminal, create a token for this cluster. `talamctl` prints only its hash.

```bash
HASH=$(talamctl telltale token -out telltale/$CLUSTER.token)
kubectl -n $NS create secret generic talam-agent-tokens --from-literal=$CLUSTER=$HASH
kubectl -n $NS create secret generic talam-agent-credentials \
  --from-file=token=telltale/$CLUSTER.token --from-file=ca.crt=telltale/ca/ca.crt
```

Then create a REST API token for yourself. `talamctl` prints the entry the server needs.

```bash
talamctl auth token -roles approver -clusters '*' -out telltale/me.token > telltale/me.entry
kubectl -n $NS create secret generic talam-api-tokens --from-file=your-name=telltale/me.entry

kubectl -n $NS rollout restart deploy/talam-server
```

Use `kubectl create`, not `kubectl apply`, for Secrets: `apply` copies their data into an annotation.

- **More clusters.** Create a token for each one, add its hash as another key of `talam-agent-tokens`, and give its agent a `talam-agent-credentials` Secret with its own token. A remote agent needs to reach port 9443 only. Add the server's external name to `-hosts` if agents reach it through a load balancer. A cluster is identified only by its token.
- **Rotating a token.** Add the new token's hash to that cluster's key, on a line of its own after the old one. A key holds at most two hashes; with more, the server refuses the cluster. Wait about two minutes for the server to see it: the kubelet updates the mounted Secret, and the server rereads it every 10 seconds. Then replace the agent's Secret, which takes as long to reach the agent; it reconnects with the new token by itself. Wait again before you remove the old hash.
- **Revoking a cluster.** Delete its key from `talam-agent-tokens`. Its stream ends when the server sees the change, within about two minutes, and it can't reconnect. If it's urgent, also run `kubectl -n $NS rollout restart deploy/talam-server`.
- **Renewing the server certificate.** It's valid for 365 days, and no agent can connect once it expires. talam-server warns in its log during the last 30 days, and `talamctl stats` shows `telltaleCertNotAfter`. Run the `server-cert` command above again with the same CA, then replace the Secret. Agents and the server need no restart:

  ```bash
  kubectl -n $NS create secret generic talam-server-tls --type=kubernetes.io/tls \
    --from-file=tls.crt=telltale/server/tls.crt --from-file=tls.key=telltale/server/tls.key \
    --dry-run=client -o yaml | kubectl replace -f -
  ```

### People and automation

Each key of `talam-api-tokens` is a **principal**: a person or a system. talam records the key as the author of whatever that token does, so give each its own. The value is what `talamctl auth token` prints: a `roles=` line, a `clusters=` line, and one or two token hashes.

| Role | Allows |
|---|---|
| `viewer` | Read incidents, traces, proposals, policies and compliance. Every other role except `alerter` includes it. |
| `approver` | Approve and reject proposals. |
| `applier` | Claim an approved proposal and report its outcome. For the system that applies fixes. |
| `alerter` | Send alerts to be [diagnosed](incoming-alerts.md), and read nothing. For your monitoring system. |

`-clusters` is `*` or a comma-separated list. A principal sees nothing of other clusters: their incidents and proposals look like they don't exist. Policies apply to the whole fleet, so every principal that can read at all can read them.

To add, rotate or revoke a principal, edit the Secret as for agent tokens above. The server sees the change within about two minutes, and a console session ends with the token that opened it. A malformed entry is refused as a whole, and the server's log says which principal and why.

## 3. Give talam-server an LLM credential

```bash
kubectl -n talam-system create secret generic talam-llm-credentials \
  --from-literal=apiKey="$ANTHROPIC_API_KEY"
kubectl apply -f - <<'YAML'
apiVersion: talam.dev/v1alpha1
kind: ModelBinding
metadata:
  name: default
  namespace: talam-system
spec:
  provider: anthropic
  model: claude-sonnet-5
  apiKeySecretRef:
    name: talam-llm-credentials
    key: apiKey
YAML
```

To use Amazon Bedrock, Google Vertex AI, Azure, OpenAI or a model you host instead, see [Choose an LLM provider](llm-providers.md).

talam-server can read only the Secret its Role names, `talam-llm-credentials`. If your `ModelBinding` uses another name, add it to `resourceNames` in the `talam-server` Role.

talam-server picks up a `ModelBinding` within 30 seconds. Wait that long before the next step, so that the first incidents are explained right away. talam retries [explanations that failed](cost-and-schedules.md#when-an-llm-call-fails).

talam makes at most 100 LLM calls a day unless you choose another number, and can make them at set times only: see [Limit LLM costs](cost-and-schedules.md). This isn't in v0.2.1, which has no daily limit.

Without a credential, talam still scans, opens incidents and checks policies, but explanations and proposals fail. **v0.2.0 and earlier still send each new incident's evidence, including resource names and settings, to Anthropic without a key.** Anthropic refuses the request, but the evidence has left your network. Upgrade to v0.2.1 or later, which send nothing without a key, or block talam-server's outbound access to `api.anthropic.com`. See [`ModelBinding`](api/crds.md#modelbinding) for other providers.

## 4. Deploy the agent for this cluster

```bash
kubectl apply -f - <<'YAML'
apiVersion: talam.dev/v1alpha1
kind: TalamAgent
metadata:
  name: this-cluster
spec:
  clusterName: this-cluster
  telltale:
    address: talam-server.talam-system.svc:9443
    credentialsSecret: talam-agent-credentials
YAML
```

The operator deploys talam-agent from the same release. Use the same `clusterName` as `CLUSTER` in step 2. The server identifies the cluster by its token and logs a warning if the names differ.

Check that the agent connected:

```bash
kubectl get talamagent this-cluster \
  -o jsonpath='{range .status.conditions[*]}{.type}={.status} {.reason} {.message}{"\n"}{end}'
```

`Connected` should be `True`. `Superseded` is `True` if another agent is using the same token, and `ReportsAccepted` is `False` if the server refused a report. If the agent can't connect, `message` says why, for example `Unauthenticated` for a token the server doesn't know, or a certificate error for a CA that didn't sign the server's certificate. To check the token and CA from your machine without involving the agent, forward the port in a second terminal and leave it running:

```bash
kubectl -n talam-system port-forward svc/talam-server 9443:9443
```

Then run:

```bash
talamctl telltale ping -address localhost:9443 -server-name talam-server.talam-system.svc \
  -ca telltale/ca/ca.crt -token telltale/$CLUSTER.token
```

To explain incidents, talam-server calls read-only [tools](components/agent/tools.md) that this agent serves. `spec.tools` limits them or turns them off, and `spec.tools.llmFollowUps: true` lets the LLM choose up to 3 more calls per incident.

## 5. Optional: the baseline policies

```bash
kubectl apply -f $BASE/baseline-policies.yaml
```

These seven check strict mTLS, that workloads are in the mesh, deny-by-default authorization, that no rule lets everyone in, that nothing skips its proxy, that outbound traffic is restricted, and that the cloud's metadata address is blocked. Only `mtls-strict` opens incidents. Read [policy and compliance](concepts/policy-and-compliance.md) before applying them to a production mesh.

## 6. Open the console

```bash
kubectl -n talam-system port-forward svc/talam-server 8443:8443
```

Then open https://localhost:8443 and sign in with the token in `telltale/me.token`. Your browser warns about the certificate, because it doesn't know the CA from step 2. To avoid the warning, import `telltale/ca/ca.crt`, or give the server a certificate your browser trusts with its `-tls-dir` flag. The first scan runs within 30 seconds.

`talamctl` is on the release page for Linux and macOS:

```bash
export TALAM_CA_FILE=telltale/ca/ca.crt TALAM_TOKEN_FILE=telltale/me.token
talamctl -server https://localhost:8443 incidents
```

## 7. Optional: a standby server

talam-server elects one active replica with a Lease. A second replica takes over in about a second when the active one shuts down, and within about 20 seconds when it crashes:

```bash
kubectl -n talam-system scale deploy/talam-server --replicas=2
```

- The standby reports not ready on purpose, so the Service never sends it traffic: `kubectl get deploy` shows `1/2`. `/healthz` on port 8081 stays healthy.
- Both replicas mount the same volume. With the default `ReadWriteOnce` claim they must run on the same node, which covers a crash but not the loss of the node. For that, use a `ReadWriteMany` StorageClass.
- With one replica, leader election still applies. If the Kubernetes API server can't be reached for 10 seconds, talam-server exits, and it starts serving again only once the API server is back. The console, the REST API and agent reports are down until then; agents keep their latest report and send it afterwards. If you never run a second replica, you can avoid this by setting `-leader-elect=false` in the Deployment. Never scale up with that setting: two servers would overwrite each other's state.
- Console sessions live in the active replica's memory, so people sign in again after a failover.
- The Deployment uses the `Recreate` strategy, so an upgrade still stops both replicas for a few seconds. Agents reconnect by themselves.

## 8. Optional: alerts

talam-server can send urgent problems to Slack, PagerDuty, email or a webhook. Without this step you see them only in the console. See [Alerts](alerts.md).

It can also work the other way round: your monitoring calls talam when an alert fires, and talam looks for the cause. See [Diagnose alerts](incoming-alerts.md).

## Upgrade

Apply the newer release's `talam-crds.yaml` and `talam-install.yaml` the same way. Read its [changelog](changelog.md) entry first: some releases need RBAC applied before the new images roll out. talam-server's state is on its PersistentVolumeClaim and survives the upgrade.

`talam-install.yaml` puts back talam's own settings. If you changed talam-server's `args` or `replicas`, or added a Secret's name to its Role, make those changes again right after. On a cluster that only runs an agent, delete the `talam-server` Deployment again. Upgrade `talamctl` too.

### Upgrade from v0.1.0

This version changes how everything connects to talam-server, and renames `MeshDiagnostics` to `TalamAgent`. Incidents, proposals and history are kept.

What changes for you:

- Agents report over Telltale and need credentials.
- The REST API and console are HTTPS only and need a token. Scripts that call the API must send one.
- `MeshIncident` and `MeshResolution` are gone. A system that watched `MeshResolution` uses the [REST hand-off](concepts/remediation-flow.md#hand-off-to-the-system-that-applies-the-fix) instead. Move it over before step 4.

Install `talamctl` from the v0.4.0 release first; the v0.1.0 one can't create credentials. Then point these at v0.4.0, not at the release you have now:

```bash
VERSION=v0.4.0
BASE=https://github.com/nirvanagit/talam/releases/download/$VERSION
```

If you have several clusters:

- Do all the steps on the server's cluster first. Skip step 3 if it runs no agent. In step 1, create a token for every cluster, and add the name other clusters reach the server by to `-hosts`. Make port 9443 reachable from them.
- Then, on each other cluster that runs an agent, create its `talam-agent-credentials` Secret and do steps 2 to 5. In step 3, set `spec.telltale.address` to the server's external name and port 9443.
- The bundle also contains talam-server. On a cluster that doesn't need one, delete that Deployment after step 2 and wait only for `talam-operator`. Applying a bundle again brings it back.

1. Create the credentials as in [step 2](#2-create-the-credentials), in the existing `talam-system` namespace. Skip its last line; the server restarts in the next step. Use each cluster's existing `clusterName` as `CLUSTER`, so its incidents carry on under the same name.
2. Apply the new release's CRDs, then the install bundle:

   ```bash
   kubectl apply -f $BASE/talam-crds.yaml
   kubectl apply -f $BASE/talam-install.yaml
   kubectl -n talam-system rollout status deploy/talam-server deploy/talam-operator
   ```

   If your `ModelBinding` uses a Secret not named `talam-llm-credentials`, add its name to the `talam-server` Role now: the server no longer reads every Secret in its namespace.

   Until step 3 the old agent keeps running, but the server refuses its reports. Its incidents stay as they are; none is resolved by mistake.
3. Create a `TalamAgent` with **the same name** as the old `MeshDiagnostics`, as in [step 4 of the install](#4-deploy-the-agent-for-this-cluster). Copy `clusterName`, and leave out `serverEndpoint`. The operator then updates the existing agent instead of deploying a second one, and takes ownership of its objects. Wait for `Connected=True`:

   ```bash
   kubectl wait talamagent/this-cluster --for=condition=Connected --timeout=120s
   ```
4. Remove the old resources. Do this only after step 3: until the `TalamAgent` owns them, deleting the `MeshDiagnostics` deletes the agent. The first command must print `TalamAgent`; if it doesn't, stop there.

   ```bash
   kubectl get deploy -n talam-system -l talam.dev/component=agent \
     -o jsonpath='{.items[*].metadata.ownerReferences[*].kind}'
   ```

   ```bash
   kubectl delete crd meshdiagnostics.talam.dev meshincidents.talam.dev meshresolutions.talam.dev
   ```

   This deletes the in-cluster copies of incidents and proposals. The server has the originals.

5. Remove talam-mesh-mcp. The agent serves its tools now, and nothing else calls it:

   ```bash
   kubectl -n talam-system delete mcpserver mesh --ignore-not-found
   kubectl -n talam-system delete deploy,svc,serviceaccount talam-mesh-mcp --ignore-not-found
   kubectl delete clusterrole,clusterrolebinding talam-mesh-mcp --ignore-not-found
   ```

   `MCPServer` objects now belong in the namespace of the agent that uses them, not next to the server. For one of your own, remove `spec.toolset`, list its tools in `spec.tools`, and name its Secret `talam-mcp-…` ([`MCPServer`](api/crds.md#mcpserver)).

To roll back before step 4, delete the `TalamAgent`, then apply v0.1.0's `talam-crds.yaml` and `talam-install.yaml`, in that order. The operator then recreates the agent from the `MeshDiagnostics`. Proposals that are `InProgress` have a state v0.1.0 doesn't know, so finish them first.

## Uninstall

```bash
kubectl delete talamagents --all --wait
kubectl delete -f $BASE/talam-install.yaml
kubectl delete -f $BASE/talam-crds.yaml
kubectl delete clusterrole,clusterrolebinding -l talam.dev/managed-by=talam-operator
```

Each `TalamAgent` owns the agent objects the operator created for it: the Deployment, ServiceAccount, Role and RoleBinding, and the cluster-wide ClusterRole and ClusterRoleBinding. Deleting it lets Kubernetes garbage-collect them. Deleting `talam-install.yaml` removes the `talam-system` namespace, and with it talam-server's volume and all its history. Deleting `talam-crds.yaml` removes every remaining talam object. The last command removes agent RBAC created by an operator older than v0.1.0, which didn't set owners. It finds nothing on a cluster that only ever ran v0.1.0 or later.

## Related

- [Getting Started](getting-started.md): a local cluster built from source, with a deliberately broken demo mesh
- [Remediation flow](concepts/remediation-flow.md): connect the system that applies fixes
- [Security model](concepts/security-model.md)
- [Changelog](changelog.md)
