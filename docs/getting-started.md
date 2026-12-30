# Getting Started

_Read this page on the [talam website](https://nirvanagit.github.io/talam/docs/getting-started/)._

talam detects mesh misconfigurations automatically and proposes fixes. This guide walks you through a local setup built from source. To install a published release on your own cluster, see [Install a release](install.md).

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

`make up` creates a kind cluster (`talam-demo`), installs Istio, builds and loads the images, installs the CRDs, creates local credentials in `.telltale/`, deploys talam-operator and talam-server, applies a sample [`TalamAgent`](../deploy/operator/talamagent-sample.yaml) (which makes the operator deploy talam-agent), applies a demo mesh with two deliberately broken configs, and waits until the server has an LLM explanation for each. `make help` lists the individual targets.

## 2. Look at what talam found

The demo mesh trips two analyzers: `istio.destinationrule.orphaned-subset` (a `DestinationRule` subset that matches no pods) and `istio.virtualservice.dangling-host` (a `VirtualService` routing to a host that doesn't exist). See the [analyzer catalog](api/analyzer-catalog.md). You'll also see an incident from the baseline policy `mtls-strict` for each namespace that accepts plaintext.

Forward the port and leave it running:

```bash
make port-forward
```

Open https://localhost:8443 and sign in with the token in `.telltale/api-admin.token`. Your browser warns about the certificate, because `make up` created its own CA. The console shows each incident with its explanation and how talam reached it.

Or use the CLI from another terminal:

```bash
export TALAM_TOKEN_FILE=.telltale/api-admin.token TALAM_CA_FILE=.telltale/ca-bundle.crt
go run ./cmd/talamctl incidents
go run ./cmd/talamctl proposals Pending
```

(`make build` compiles everything in `bin/` for Linux, because that's what the cluster runs, so use `go run` for `talamctl` on your machine.)

## 3. Approve a remediation

```bash
go run ./cmd/talamctl approve <proposal-id>
```

talam records the name of the token's principal, here `admin`, as the approver. You can also approve in the console.

## 4. Apply it yourself, then report back

**talam does not apply this patch** ([ADR-0007](decisions/0007-agent-never-applies-remediation.md)). In production a GitOps controller or pipeline claims approved fixes and applies them. For this walkthrough, be that system. Claim the proposal, so nobody else applies it at the same time:

```bash
ID=<proposal-id>
go run ./cmd/talamctl claim $ID > /tmp/proposal.json
```

The demo produces proposals for two different objects (a `DestinationRule` and a `VirtualService`), so read the target from the proposal:

```bash
kubectl patch "$(jq -r .target.kind /tmp/proposal.json)" "$(jq -r .target.name /tmp/proposal.json)" \
  -n "$(jq -r .target.namespace /tmp/proposal.json)" --type=json -p "$(jq -c .patch /tmp/proposal.json)"
```

The patch's first operation is a `test` on the target's `metadata.resourceVersion`, so it fails cleanly if the target has changed since the proposal was made, or if the patch was already applied.

Then report the outcome:

```bash
go run ./cmd/talamctl outcome $ID applied "by hand"
```

On its next scan, within 30 seconds, the agent no longer finds the problem and the incident is resolved.

## Next steps

- **[User guide](user-guide.md)** — what each page of the console tells you, and what to turn on first
- **[Walkthroughs](walkthroughs.md)** — follow a broken call and a taken-over workload from start to finish
- **[Configuration reference](configuration.md)** — every setting, policy check and analyzer
- **[All documentation](README.md)**
- **[Explore the API](api/crds.md)** — all CRD schemas and configuration options
- **[The agent's tools](components/agent/tools.md)** — what talam-server can look at, and how to let the LLM ask follow-up questions
- **[Contribute](contribute.md)** — add analyzers, fix bugs, write docs

## Troubleshooting

**No incidents showing up?**
- Check server logs: `make logs-server`
- Check the operator deployed the agent: `kubectl get talamagents` should show `Healthy: true`
- Check `ANTHROPIC_API_KEY` was set before `make deploy` — without it, findings are ingested but explanations fail

**`talamctl` answers `401 Unauthorized`?**
- The token is wrong or new. A token you just added works within about two minutes, once the kubelet has updated the Secret in the server's pod.

**The agent isn't connected?**
- `kubectl get talamagent kind-local -o yaml` shows why, under `status.conditions`

**Can't see mesh resources?**
- Verify Istio is installed: `kubectl get ns istio-system`
- Check resources exist: `kubectl get destinationrules -A`

Need help? Open an issue on [GitHub](https://github.com/nirvanagit/talam/issues).
