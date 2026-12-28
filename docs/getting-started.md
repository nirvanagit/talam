# Getting Started

talam detects mesh misconfigurations automatically and proposes fixes. This guide walks you through a local setup built from source. To install a published release on your own cluster, see [Install a release](install.md).

This describes v0.1 as implemented. [ADR-0010](decisions/0010-telltale-agent-server-protocol.md) (the Telltale protocol, which removes `MeshIncident`/`MeshResolution` and renames `MeshDiagnostics` to `TalamAgent`) is proposed but not built, so the steps below use the current CRDs.

## Prerequisites

- Go, Docker, [kind](https://kind.sigs.k8s.io/), [istioctl](https://istio.io/latest/docs/setup/getting-started/), and kubectl on your `PATH`
- An `ANTHROPIC_API_KEY` exported, so the in-cluster talam-server can reach an LLM (or see the [README](../README.md#run-it-locally) for the host-side `claude` CLI alternative)

## 1. Stand everything up

```bash
git clone https://github.com/nirvanagit/talam.git
cd talam
export ANTHROPIC_API_KEY=...
make up
```

`make up` creates a kind cluster (`talam-demo`), installs Istio, builds and loads the images, installs the CRDs, deploys talam-operator + talam-server + talam-mesh-mcp, applies a sample [`MeshDiagnostics`](../deploy/operator/meshdiagnostics-sample.yaml) (which makes the operator deploy talam-agent), applies a demo mesh with two deliberately broken configs, and waits until the server has an LLM explanation for each. `make help` lists the individual targets.

## 2. Look at what talam found

The demo mesh trips two analyzers: `istio.destinationrule.orphaned-subset` (a `DestinationRule` subset that matches no pods) and `istio.virtualservice.dangling-host` (a `VirtualService` routing to a host that doesn't exist). See the [analyzer catalog](api/analyzer-catalog.md).

```bash
kubectl get meshincidents -n talam-system
kubectl get meshincident <name> -n talam-system -o jsonpath='{.status.explanation}'
```

Or through talam-server:

```bash
make port-forward          # console at http://localhost:8443, leave it running
go run ./cmd/talamctl incidents
go run ./cmd/talamctl proposals Pending
```

(`make build` compiles everything in `bin/` for Linux, because that's what the cluster runs, so use `go run` for `talamctl` on your machine.)

## 3. Approve a remediation

```bash
go run ./cmd/talamctl approve <proposal-id> <your-name>
```

Within one sync interval (15s) the agent mirrors the approval onto the matching `MeshResolution` as `spec.approved: true`. That field is advisory ([ADR-0007](decisions/0007-agent-never-applies-remediation.md)):

```bash
kubectl get meshresolutions -n talam-system
kubectl get meshresolution <proposal-id> -n talam-system -o yaml
```

`spec.patch` is the proposed fix. Its first operation is a JSON Patch `test` on the target's `metadata.resourceVersion`, so applying it fails cleanly if the target has changed since the proposal was made, or if the patch was already applied.

## 4. Apply it yourself, then report back

**talam does not apply this patch.** `MeshResolution` is the artifact you, or a custom operator watching it, acts on. For this walkthrough, apply it by hand. The demo produces proposals for two different objects (a `DestinationRule` and a `VirtualService`), so read the target from the resolution rather than assuming it:

```bash
RES=<proposal-id>
KIND=$(kubectl get meshresolution $RES -n talam-system -o jsonpath='{.spec.target.kind}' | tr '[:upper:]' '[:lower:]')
NS=$(kubectl get meshresolution $RES -n talam-system -o jsonpath='{.spec.target.namespace}')
NAME=$(kubectl get meshresolution $RES -n talam-system -o jsonpath='{.spec.target.name}')
kubectl patch "$KIND" "$NAME" -n "$NS" --type=json \
  -p "$(kubectl get meshresolution $RES -n talam-system -o jsonpath='{.spec.patch}')"
```

Then report the outcome so the incident closes:

```bash
kubectl patch meshresolution $RES -n talam-system --subresource=status --type=merge -p \
  '{"status":{"outcome":"Applied","appliedBy":"me","appliedAt":"'"$(date -u +%Y-%m-%dT%H:%M:%SZ)"'"}}'
```

The agent relays the outcome to talam-server and records it in `status.reportedOutcome`; once every resolution for the incident has an outcome, `MeshIncident.status.complete` flips to `true`:

```bash
make logs-agent
kubectl get meshincident <incident-name> -n talam-system -o jsonpath='{.status.complete}'
```

## Next steps

- **[Read the docs](README.md)** — understand the architecture and design decisions
- **[Explore the API](api/crds.md)** — all CRD schemas and configuration options
- **[Set up MCP](components/mesh-mcp/README.md)** — enable evidence enrichment for smarter proposals
- **[Contribute](contribute.md)** — add analyzers, fix bugs, write docs

## Troubleshooting

**No incidents showing up?**
- Check server logs: `make logs-server`
- Check the operator deployed the agent: `kubectl get meshdiagnostics` should show `Healthy: true`
- Check `ANTHROPIC_API_KEY` was set before `make deploy` — without it, findings are ingested but explanations fail

**Resolution's outcome isn't showing up on the incident?**
- Verify `status.outcome` is actually set on the `MeshResolution` (talam-agent never sets this itself — see [ADR-0007](decisions/0007-agent-never-applies-remediation.md))
- Compare `status.outcome` with `status.reportedOutcome`. If they differ, the agent hasn't relayed it yet; if `status.relayError` is set, talam-server refused it and the error says why
- Check agent logs for relay errors: `make logs-agent`

**Can't see mesh resources?**
- Verify Istio is installed: `kubectl get ns istio-system`
- Check resources exist: `kubectl get destinationrules -A`

Need help? Open an issue on [GitHub](https://github.com/nirvanagit/talam/issues).
