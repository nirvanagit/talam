# Install a release

Install a published talam release on an existing Kubernetes cluster that runs Istio. To try talam on a throwaway local cluster built from source, use [Getting Started](getting-started.md) instead.

> **Preview release.** The REST API and console have no authentication in v0.1. Anyone who can reach talam-server can read incidents and traces and approve proposals. Keep it reachable only from a trusted network, for example via `kubectl port-forward`. See [SECURITY.md](../SECURITY.md).

## Prerequisites

- A Kubernetes cluster with Istio installed, and `kubectl` access with permission to create CRDs and cluster RBAC
- A default StorageClass, for talam-server's 1 GiB volume (or set `storageClassName` on the `talam-server-data` PersistentVolumeClaim)
- An Anthropic API key for the LLM explanations, stored in a Kubernetes Secret (step 2)

## 1. Install talam

```bash
VERSION=v0.1.0
BASE=https://github.com/nirvanagit/talam/releases/download/$VERSION

kubectl apply -f $BASE/talam-crds.yaml
kubectl wait --for=condition=Established --timeout=60s -f $BASE/talam-crds.yaml

kubectl apply -f $BASE/talam-install.yaml
kubectl -n talam-system wait --for=condition=Available --timeout=300s deploy --all
```

The first file holds the CRDs. They have to be established before the second file, because it contains an `MCPServer` object. The second installs the `talam-system` namespace, talam-operator, talam-server and talam-mesh-mcp, and registers mesh-mcp with the server. Its images are pinned by digest.

If talam-server stays unavailable, check its volume claim: `kubectl -n talam-system get pvc talam-server-data`. It stays `Pending` without a default StorageClass.

To check the files before applying them, download them and compare against `SHA256SUMS` on the [release page](https://github.com/nirvanagit/talam/releases).

## 2. Give talam-server an LLM credential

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

Without a credential, talam still scans, opens incidents and checks policies, but explanations and proposals fail. See [`ModelBinding`](api/crds.md#modelbinding) for other providers.

## 3. Deploy the agent for this cluster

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
YAML
```

The operator deploys talam-agent from the same release. Rename `clusterName` to something you'll recognize in the console.

## 4. Optional: the baseline policies

```bash
kubectl apply -f $BASE/baseline-policies.yaml
```

These check strict mTLS, that workloads are in the mesh, and deny-by-default authorization. Only `mtls-strict` opens incidents. Read [policy and compliance](concepts/policy-and-compliance.md) before applying them to a production mesh.

## 5. Open the console

```bash
kubectl -n talam-system port-forward svc/talam-server 8443:8443
```

Then open http://localhost:8443. The first scan runs within `scanInterval`. `talamctl` is on the release page for Linux and macOS:

```bash
talamctl -server http://localhost:8443 incidents
```

## Upgrade

Apply the newer release's `talam-crds.yaml` and `talam-install.yaml` the same way. Read its [changelog](changelog.md) entry first: some releases need RBAC applied before the new images roll out. talam-server's state is on its PersistentVolumeClaim and survives the upgrade.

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
