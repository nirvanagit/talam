# Guides

_Read this page on the [talam website](https://nirvanagit.github.io/talam/docs/guides/)._

Step-by-step guides for common tasks with talam. New here? Start with the [user guide](user-guide.md). For every setting, see the [configuration reference](configuration.md).

## Quick Reference

Commands that go through talam-server assume `make port-forward` is running and these are set (see [Getting Started](getting-started.md); on a real cluster, use your own token and CA):

```bash
export TALAM_TOKEN_FILE=.telltale/api-admin.token TALAM_CA_FILE=.telltale/ca-bundle.crt
```

### Approve or reject a proposal

```bash
go run ./cmd/talamctl approve <proposal-id>
go run ./cmd/talamctl reject  <proposal-id> "reason"
```

This needs the `approver` role. talam records who the token belongs to.

### Apply an approved fix and report it

talam never applies a fix itself ([ADR-0007](decisions/0007-agent-never-applies-remediation.md)). With the `applier` role:

```bash
go run ./cmd/talamctl proposals Approved
go run ./cmd/talamctl claim <proposal-id>
```

The proposal is yours for 15 minutes. Apply the patch, then report `applied "how"` or `failed "why"`:

```bash
go run ./cmd/talamctl outcome <proposal-id> applied "how"
```

To connect a GitOps controller or pipeline, see [Remediation flow](concepts/remediation-flow.md#hand-off-to-the-system-that-applies-the-fix).

### Give someone access

```bash
go run ./cmd/talamctl auth token -roles viewer -clusters prod-east,prod-west -out alex.token > alex.entry
```

Add the entry to the `talam-api-tokens` Secret under the person's name, and give them the token file over a secure channel. [Install](install.md#people-and-automation) describes the roles.

### Restart talam-agent

The operator names the agent Deployment `talam-agent-<TalamAgent name>` (`talam-agent-kind-local` for the sample):

```bash
kubectl rollout restart deployment/talam-agent-kind-local -n talam-system
```

### List or inspect incidents

```bash
go run ./cmd/talamctl incidents
go run ./cmd/talamctl incidents | jq -r '.[] | select(.id == "<incident-id>") | .explanation'
```

### Write an RCA report

```bash
go run ./cmd/talamctl report <incident-id> > rca.md          # Markdown, to edit
go run ./cmd/talamctl report <incident-id> html > rca.html   # one file, to read or print
```

[What is in it](user-guide.md#share-an-rca-report).

### Declare a policy and read compliance

```bash
# On the cluster running talam-server:
kubectl apply -f deploy/policies/baseline.yaml
kubectl get talampolicies -n talam-system

# The REST API needs your token. This keeps it off the command line:
api() { curl -s --cacert "$TALAM_CA_FILE" -H @<(printf 'Authorization: Bearer %s' "$(cat "$TALAM_TOKEN_FILE")") "https://localhost:8443$1"; }

# Per-cluster results, as in the Compliance view:
api /v1/compliance | jq '.[] | {cluster, stale, summaries: .report.summaries}'

# Why a policy is failing:
api /v1/compliance | jq '.[].report.results[] | select(.status == "NonCompliant") | {policy, target, message}'

# Policies the server rejected as invalid, and why:
api /v1/policies | jq .invalid
```

To accept a known gap, add an exemption to the policy with a `reason`, `approvedBy` and `expires`; it shows as `Exempt` until it expires. See [Policies and compliance](concepts/policy-and-compliance.md).

### Limit what a taken-over workload can reach

The console's **Blast radius** page shows, for each workload, what an attacker who controls it could reach. With `api` as above:

```bash
api /v1/blast-radius | jq '.[] | {cluster, workloads: [.workloads[] | {name: "\(.namespace)/\(.name)", exposedBy, internet: .internet.verdict, metadata: .metadata.verdict, kubeApi: .kubeApi.verdict, open}]}'
```

Start with the workloads that are reachable from outside. For most of them one NetworkPolicy closes the internet, the cloud's metadata address and the Kubernetes API at once, and keeps traffic inside the cluster working, including DNS and istiod:

```yaml
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: { name: in-cluster-only, namespace: shop }
spec:
  podSelector: {}
  policyTypes: [Egress]
  egress:
    - to: [{ namespaceSelector: {} }]   # pods in any namespace, and nothing else
```

A workload that needs one outside partner gets that address range as an `ipBlock` next to it. One that needs the whole internet can still be kept from the metadata address:

```yaml
    - to: [{ ipBlock: { cidr: 0.0.0.0/0, except: [169.254.169.254/32] } }]
```

Before you rely on this:

- Your network plugin must enforce NetworkPolicies. talam can't tell; try a connection that should fail.
- Restart the pods afterwards. Connections that were already open can stay open.
- DNS outside the cluster's pods, such as a node-local cache, needs its own rule.

Then narrow who may call each workload with an [AuthorizationPolicy](https://istio.io/latest/docs/reference/config/security/authorization-policy/), and set mutual TLS to `STRICT`. Without `STRICT`, a caller can drop its identity and slip past a DENY rule that names it.

### See how talam reached a conclusion

Open the incident in the console, or, with `api` as above:

```bash
api /v1/incidents/<incident-id>/trace | jq '.[] | {at, kind, actor, summary, error}'
```

The `llm.explain` and `llm.propose` events hold the exact evidence sent to the model and its raw answer, including answers talam rejected. See [Investigation trace](concepts/investigation-trace.md).

## Limit what the LLM costs

```bash
kubectl -n talam-system patch modelbinding default --type merge -p '{"spec":{"callsPerDay": 30}}'
```

More, including explanations at set times only: [Limit LLM costs](cost-and-schedules.md).

## Coming Soon

More detailed how-to guides:
- Custom Analyzers — Write a new deterministic check
- MCP Integration — Add a custom MCP server for evidence enrichment
- Multi-Cluster Setup — Run talam across multiple Kubernetes clusters

Open an issue to [request a guide](https://github.com/nirvanagit/talam/issues).
