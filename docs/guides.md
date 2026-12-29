# Guides

Step-by-step guides for common tasks with talam.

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

### See how talam reached a conclusion

Open the incident in the console, or, with `api` as above:

```bash
api /v1/incidents/<incident-id>/trace | jq '.[] | {at, kind, actor, summary, error}'
```

The `llm.explain` and `llm.propose` events hold the exact evidence sent to the model and its raw answer, including answers talam rejected. See [Investigation trace](concepts/investigation-trace.md).

## Coming Soon

More detailed how-to guides:
- Custom Analyzers — Write a new deterministic check
- MCP Integration — Add a custom MCP server for evidence enrichment
- Multi-Cluster Setup — Run talam across multiple Kubernetes clusters
- Troubleshooting — Common problems and solutions

Open an issue to [request a guide](https://github.com/nirvanagit/talam/issues).
