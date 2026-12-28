# Install a release

Install a published talam release on an existing Kubernetes cluster that runs Istio. To try talam on a throwaway local cluster built from source, use [Getting Started](getting-started.md) instead.

This page describes the current development version: agents report over Telltale, which needs credentials (step 2). To install v0.1.0 itself, follow [this page at v0.1.0](https://github.com/nirvanagit/talam/blob/v0.1.0/docs/install.md). To move from v0.1.0 to this version, see [Upgrade from v0.1.0](#upgrade-from-v010).

> **Preview.** Agents authenticate to talam-server and their traffic is encrypted ([ADR-0010](decisions/0010-telltale-agent-server-protocol.md)). The REST API and console still have no authentication. Anyone who can reach talam-server's port 8443 can read incidents and traces and approve proposals. Keep that port reachable only from a trusted network, for example via `kubectl port-forward`. See [SECURITY.md](../SECURITY.md).

## Prerequisites

- A Kubernetes cluster with Istio installed, and `kubectl` access with permission to create CRDs and cluster RBAC
- A default StorageClass, for talam-server's 1 GiB volume (or set `storageClassName` on the `talam-server-data` PersistentVolumeClaim)
- An Anthropic API key for the LLM explanations, stored in a Kubernetes Secret (step 3)
- `talamctl` from the same release, to create the Telltale credentials (step 2)

## 1. Install talam

```bash
VERSION=vX.Y.Z   # the release you're installing
BASE=https://github.com/nirvanagit/talam/releases/download/$VERSION

kubectl apply -f $BASE/talam-crds.yaml
kubectl wait --for=condition=Established --timeout=60s -f $BASE/talam-crds.yaml

kubectl apply -f $BASE/talam-install.yaml
kubectl -n talam-system wait --for=condition=Available --timeout=300s deploy --all
```

The first file holds the CRDs. They have to be established before the second file, because it contains an `MCPServer` object. The second installs the `talam-system` namespace, talam-operator, talam-server and talam-mesh-mcp, and registers mesh-mcp with the server. Its images are pinned by digest.

If talam-server stays unavailable, check its volume claim: `kubectl -n talam-system get pvc talam-server-data`. It stays `Pending` without a default StorageClass.

To check the files before applying them, download them and compare against `SHA256SUMS` on the [release page](https://github.com/nirvanagit/talam/releases).

## 2. Create the Telltale credentials

Agents report to talam-server over Telltale: TLS 1.3, with a bearer token that identifies their cluster. talam-server needs a certificate, and a list of token hashes (never the tokens themselves). Each agent needs its token and the CA that signed the server's certificate.

Run these on a trusted machine. The CA key and the tokens stay in `./telltale`. Keep that directory safe, or delete it once the Secrets exist: you'll need the CA key again only to issue a new server certificate.

```bash
NS=talam-system
CLUSTER=this-cluster   # the name the console shows for this cluster
umask 077

# A CA, and a certificate for every name agents reach the server by
talamctl telltale ca -out telltale/ca
talamctl telltale server-cert -ca telltale/ca -out telltale/server \
  -hosts talam-server.$NS.svc,talam-server.$NS.svc.cluster.local
kubectl -n $NS create secret generic talam-server-tls --type=kubernetes.io/tls \
  --from-file=tls.crt=telltale/server/tls.crt --from-file=tls.key=telltale/server/tls.key

# A token for this cluster. talamctl prints only its hash.
HASH=$(talamctl telltale token -out telltale/$CLUSTER.token)
kubectl -n $NS create secret generic talam-agent-tokens --from-literal=$CLUSTER=$HASH
kubectl -n $NS create secret generic talam-agent-credentials \
  --from-file=token=telltale/$CLUSTER.token --from-file=ca.crt=telltale/ca/ca.crt

kubectl -n $NS rollout restart deploy/talam-server
```

Use `kubectl create`, not `kubectl apply`, for Secrets: `apply` copies their data into an annotation.

- **More clusters.** Wait for the release that authenticates the REST API, or tunnel port 8443: a remote agent also needs that port for its incident mirror, and it's still plaintext and open to anyone who can reach it. Then create a token for each one, add its hash as another key of `talam-agent-tokens`, and give its agent a `talam-agent-credentials` Secret with its own token. Add the server's external name to `-hosts` if agents reach it through a load balancer. A cluster is identified only by its token.
- **Rotating a token.** Add the new token's hash to that cluster's key, on a line of its own after the old one. A key holds at most two hashes; with more, the server refuses the cluster. Replace the agent's Secret; the agent reconnects with the new token within seconds. Then remove the old hash. The server sees a change to `talam-agent-tokens` after about a minute: the kubelet updates the mounted Secret, and the server rereads it every 10 seconds.
- **Revoking a cluster.** Delete its key from `talam-agent-tokens`. Its stream ends when the server sees the change, after about a minute, and it can't reconnect. If it's urgent, also run `kubectl -n $NS rollout restart deploy/talam-server`.
- **Renewing the server certificate.** It's valid for 365 days, and no agent can connect once it expires. talam-server warns in its log during the last 30 days, and `talamctl stats` shows `telltaleCertNotAfter`. Run the `server-cert` command above again with the same CA, then replace the Secret. Agents and the server need no restart:

  ```bash
  kubectl -n $NS create secret generic talam-server-tls --type=kubernetes.io/tls \
    --from-file=tls.crt=telltale/server/tls.crt --from-file=tls.key=telltale/server/tls.key \
    --dry-run=client -o yaml | kubectl replace -f -
  ```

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

talam-server can read only the Secrets its Role names: `talam-llm-credentials` and `mesh-mcp-credentials`. If your `ModelBinding` or `MCPServer` uses another name, add it to `resourceNames` in the `talam-server` Role.

Without a credential, talam still scans, opens incidents and checks policies, but explanations and proposals fail. See [`ModelBinding`](api/crds.md#modelbinding) for other providers.

## 4. Deploy the agent for this cluster

```bash
kubectl apply -f - <<'YAML'
apiVersion: talam.dev/v1alpha1
kind: MeshDiagnostics
metadata:
  name: this-cluster
spec:
  serverEndpoint: http://talam-server.talam-system.svc:8443
  clusterName: this-cluster
  meshBackend: istio
  scanInterval: 30s
  telltale:
    address: talam-server.talam-system.svc:9443
    credentialsSecret: talam-agent-credentials
YAML
```

The operator deploys talam-agent from the same release. Use the same `clusterName` as `CLUSTER` in step 2. The server identifies the cluster by its token and logs a warning if the names differ.

Check that the agent connected:

```bash
kubectl -n talam-system port-forward svc/talam-server 8443:8443 &
talamctl -server http://localhost:8443 clusters
```

`connected` should be `true`. If it isn't, the agent's log says why, for example `Unauthenticated` for a token the server doesn't know, or a certificate error for a CA that didn't sign the server's certificate. To check the token and CA from your machine without involving the agent, run:

```bash
kubectl -n talam-system port-forward svc/talam-server 9443:9443 &
talamctl telltale ping -address localhost:9443 -server-name talam-server.talam-system.svc \
  -ca telltale/ca/ca.crt -token telltale/$CLUSTER.token
```

## 5. Optional: the baseline policies

```bash
kubectl apply -f $BASE/baseline-policies.yaml
```

These check strict mTLS, that workloads are in the mesh, and deny-by-default authorization. Only `mtls-strict` opens incidents. Read [policy and compliance](concepts/policy-and-compliance.md) before applying them to a production mesh.

## 6. Open the console

```bash
kubectl -n talam-system port-forward svc/talam-server 8443:8443
```

Then open http://localhost:8443. The first scan runs within `scanInterval`. `talamctl` is on the release page for Linux and macOS:

```bash
talamctl -server http://localhost:8443 incidents
```

## Upgrade

Apply the newer release's `talam-crds.yaml` and `talam-install.yaml` the same way. Read its [changelog](changelog.md) entry first: some releases need RBAC applied before the new images roll out. talam-server's state is on its PersistentVolumeClaim and survives the upgrade.

### Upgrade from v0.1.0

v0.1.0 agents post findings over plain HTTP. This version replaces that with Telltale, so the server and every agent need credentials, and each `MeshDiagnostics` needs a `telltale` section. Incidents, proposals and history are kept.

1. Create the credentials as in [step 2](#2-create-the-telltale-credentials), in the existing `talam-system` namespace. Skip its last line; the server restarts in the next step. Use each cluster's existing `clusterName` as `CLUSTER`, so its incidents carry on under the same name. If your `ModelBinding` or an `MCPServer` uses a Secret not named `talam-llm-credentials` or `mesh-mcp-credentials`, add its name to the `talam-server` Role after step 2, because the server no longer reads every Secret in its namespace.
2. Apply the new release's CRDs, then the install bundle:

   ```bash
   kubectl apply -f $BASE/talam-crds.yaml
   kubectl apply -f $BASE/talam-install.yaml
   kubectl -n talam-system rollout status deploy/talam-server deploy/talam-operator
   ```

   From here until step 3, the old agent keeps running but its reports are refused (`404` in its log): the endpoints it posts to are gone. Its last incidents stay open; none is resolved by mistake. The new operator reports `spec.telltale is required` in the `MeshDiagnostics`' `status.message` and leaves the old agent alone until step 3.
3. Add the `telltale` section to each `MeshDiagnostics`:

   ```bash
   kubectl patch meshdiagnostics this-cluster --type merge -p \
     '{"spec":{"telltale":{"address":"talam-server.talam-system.svc:9443","credentialsSecret":"talam-agent-credentials"}}}'
   ```

   The operator rolls the agent out with the new image and the credentials. Within one scan, `talamctl clusters` shows the cluster as connected, and incidents that were fixed during the upgrade resolve.

To roll back, apply v0.1.0's bundle again. Its server ignores the new Secrets, the `clusters` section of its state file, and the `telltale` field (its CRD doesn't know it).

## Uninstall

```bash
kubectl delete meshdiagnostics --all --wait
kubectl delete -f $BASE/talam-install.yaml
kubectl delete -f $BASE/talam-crds.yaml
# Agent RBAC created by an operator older than v0.1.0, which didn't set owners:
kubectl delete clusterrole,clusterrolebinding -l talam.dev/managed-by=talam-operator
```

Each `MeshDiagnostics` owns the agent objects the operator created for it: the Deployment, ServiceAccount, Role and RoleBinding, and the cluster-wide ClusterRole and ClusterRoleBinding. Deleting it lets Kubernetes garbage-collect them. Deleting `talam-install.yaml` removes the `talam-system` namespace, and with it talam-server's volume and all its history. Deleting `talam-crds.yaml` removes every remaining talam object. The last command finds nothing on a cluster that only ever ran v0.1.0 or later.

## Related

- [Getting Started](getting-started.md): a local cluster built from source, with a deliberately broken demo mesh
- [Security model](concepts/security-model.md)
- [Changelog](changelog.md)
