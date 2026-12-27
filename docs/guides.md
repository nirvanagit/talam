# Guides

Step-by-step guides for common tasks with talam.

## Quick Reference

In v0.1, `MeshIncident` and `MeshResolution` live in `talam-system` in the agent's own cluster. Commands that go through talam-server assume `make port-forward` is running.

### Approve or reject a proposal

Decisions go through talam-server, not `kubectl` — the agent overwrites `MeshResolution.spec` from the server on every sync, so a direct `kubectl patch` of `spec.approved` is undone within 15 seconds.

```bash
go run ./cmd/talamctl approve <proposal-id> <your-name>
go run ./cmd/talamctl reject  <proposal-id> <your-name> "reason"
```

### View the LLM's explanation

```bash
kubectl get meshincident <name> -n talam-system -o jsonpath='{.status.explanation}'
```

### Check if a resolution has been applied

talam never applies a resolution itself ([ADR-0007](decisions/0007-agent-never-applies-remediation.md)) — this checks whether an external system has reported an outcome:

```bash
kubectl get meshresolution <name> -n talam-system -o jsonpath='{.status.outcome}'
# Empty until an external system reports; then "Applied" or "Failed"
```

### Report an outcome manually (no external system subscribed)

If nothing in the cluster is watching `MeshResolution` objects, apply the patch yourself and report it so talam's incident tracking closes:

```bash
kubectl patch meshresolution <name> -n talam-system --subresource=status --type=merge -p \
  '{"status":{"outcome":"Applied","appliedBy":"me","appliedAt":"'"$(date -u +%Y-%m-%dT%H:%M:%SZ)"'"}}'
```

### Restart talam-agent

The operator names the agent Deployment `talam-agent-<MeshDiagnostics name>` (`talam-agent-kind-local` for the sample):

```bash
kubectl rollout restart deployment/talam-agent-kind-local -n talam-system
```

### List, inspect, or watch incidents

```bash
kubectl get meshincidents -n talam-system
kubectl get meshincident <name> -n talam-system -o yaml
kubectl get meshincidents -n talam-system -w
```

Deleting a `MeshIncident` by hand doesn't help: the agent recreates it from talam-server on the next sync.

### Declare a policy and read compliance

```bash
# On the cluster running talam-server:
kubectl apply -f deploy/policies/baseline.yaml
kubectl get talampolicies -n talam-system

# Per-cluster results (also in the console's Compliance view):
curl -s localhost:8443/v1/compliance | jq '.[] | {cluster, stale, summaries: .report.summaries}'

# Why is a policy failing?
curl -s localhost:8443/v1/compliance | jq '.[].report.results[] | select(.status == "NonCompliant") | {policy, target, message}'

# Policies the server rejected as invalid, and why:
curl -s localhost:8443/v1/policies | jq .invalid
```

To accept a known gap, add an exemption to the policy with a `reason`, `approvedBy` and `expires`; it shows as `Exempt` until it expires. See [Policies and compliance](concepts/policy-and-compliance.md).

### See how talam reached a conclusion

Open the incident in the console, or:

```bash
curl -s localhost:8443/v1/incidents/<incident-id>/trace | jq '.[] | {at, kind, actor, summary, error}'
```

The `llm.explain` and `llm.propose` events hold the exact evidence sent to the model and its raw answer, including answers talam rejected. See [Investigation trace](concepts/investigation-trace.md).

## Coming Soon

More detailed how-to guides:
- Custom Analyzers — Write a new deterministic check
- MCP Integration — Add a custom MCP server for evidence enrichment
- Multi-Cluster Setup — Run talam across multiple Kubernetes clusters
- External System Integration — Subscribe a GitOps controller or custom operator to `MeshResolution` objects ([ADR-0007](decisions/0007-agent-never-applies-remediation.md))
- Troubleshooting — Common problems and solutions

Open an issue to [request a guide](https://github.com/nirvanagit/talam/issues).
