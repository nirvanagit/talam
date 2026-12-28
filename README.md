# talam — Take A Look At Mesh

talam is a k8sgpt-style diagnostics and remediation copilot for service meshes. It watches Istio the way a senior SRE would: reading proxy config, control-plane state, and mTLS posture, turning what it finds into plain-language diagnosis, and proposing fixes a human reviews before they touch the cluster.

This repository is organized as a **documentation graph**, not a flat wiki. Every doc is a node with a stated purpose and explicit links to the nodes it depends on or informs — start at any doc and you can walk to everything connected to it. See [`docs/README.md`](docs/README.md) for the map and the conventions that keep it that way.

## Start here

- **New to talam?** Read [`docs/architecture/overview.md`](docs/architecture/overview.md) — the single artifact this repo was seeded from.
- **Looking for a specific component?** [`docs/components/`](docs/components/) has one doc per deployable: [operator](docs/components/operator/README.md), [agent](docs/components/agent/README.md), [server](docs/components/server/README.md).
- **Why was X built this way?** [`docs/decisions/`](docs/decisions/) holds the ADRs — each one links to the components and concepts it affects.
- **What does term Y mean here?** [`docs/glossary/README.md`](docs/glossary/README.md) is the shared vocabulary every other doc links back to.

## Install a release

Apply `talam-crds.yaml`, then `talam-install.yaml`, from the [release](https://github.com/nirvanagit/talam/releases), create the credentials, and create a `TalamAgent` for the cluster. [`docs/install.md`](docs/install.md) has the commands. v0.1.0 has no authentication, so keep that release on a trusted network ([SECURITY.md](SECURITY.md)).

## Run it locally

Requires Go, Docker, [kind](https://kind.sigs.k8s.io/), and [istioctl](https://istio.io/latest/docs/setup/getting-started/) on your `PATH`.

```bash
make up
```

This creates a local kind cluster, installs Istio, builds and deploys talam-operator + talam-server + (via the operator) talam-agent, applies a demo mesh with two deliberately broken configs, and polls until the LLM gateway has produced a real explanation for each — proving the full collector → analyzer → ingest → correlation → LLM pipeline against a live cluster.

- `make deploy` — build/load images and install talam without the demo workload.
- `make demo` — apply just the broken demo mesh (after `make deploy`).
- `make port-forward` — expose the console at https://localhost:8443 (sign in with the token in `.telltale/api-admin.token`): incidents with how talam reached each one, proposals, and per-cluster policy compliance.
- `go run ./cmd/talamctl -token-file .telltale/api-admin.token -ca-file .telltale/ca-bundle.crt proposals` — list/approve/reject remediation proposals from the CLI. (`bin/` holds Linux builds for the cluster, so use `go run` on your machine.)
- `make down` — delete the kind cluster.
- `make help` — full target list.

talam-server needs an LLM credential to explain findings. `make up` deploys it *inside* the cluster, so it needs `ANTHROPIC_API_KEY` set before you run `make up`/`make deploy` (or a [`ModelBinding`](docs/api/crds.md#modelbinding) with `provider: openai-compatible` pointed at something cluster-reachable) — without one, the in-cluster server has no way to reach an LLM and every explain call will fail.

The `claude`-CLI fallback (`provider: claude-cli`, or automatic when no key/`ModelBinding` is found) only works when talam-server runs on the **host**, not in the container `make up` deploys, since it shells out to a `claude` binary that isn't in that image. If you don't have an API key but do have an authenticated `claude` CLI, run talam-server on the host instead: `go run ./cmd/talam-server -kubeconfig ~/.kube/config` (defaults to `--model-binding-namespace talam-system --model-binding-name default`, so `kubectl apply -f deploy/server/modelbinding-claude-cli.yaml` picks it up), point the in-cluster `TalamAgent`'s `telltale.address` at `host.docker.internal:9443` (with `-telltale-tls-dir`, `-agent-tokens-dir` and `-api-tokens-dir` pointing at local copies of the credentials Secrets, and `host.docker.internal` among the certificate's `-hosts`) instead of the in-cluster Service, and skip `deploy/server/deployment.yaml`. This is exactly how this repo's own local validation was run — see the PR description for the full trace.

talam-server itself can run in or out of the cluster either way — see [`docs/components/server/README.md`](docs/components/server/README.md).

`make deploy`/`make up` also deploy **talam-mesh-mcp**, a purpose-built read-only [MCP](https://modelcontextprotocol.io) server exposing live Istio introspection, and register it as an `MCPServer` so talam-server's LLM gateway explains findings with live cluster state, not just the analyzer's point-in-time snapshot — always via a deterministic, server-side lookup table, never the LLM deciding what to fetch (see [ADR-0006](docs/decisions/0006-mcp-evidence-enrichment.md)).

## Status

v0.1.0 is the first release, a preview: talam-agent, talam-server, talam-operator and talam-mesh-mcp, eight Istio analyzers ([catalog](docs/api/analyzer-catalog.md)), each checked against a live cluster by the scenario lab (`make scenarios`), three built-in policy checks, and the console. v0.1.0 has no authentication; `main` authenticates and encrypts every connection. See the [changelog](docs/changelog.md) and [roadmap](docs/roadmap.md).

## License

[Apache-2.0](LICENSE).
