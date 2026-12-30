# talam — Take A Look At Mesh

talam is a k8sgpt-style diagnostics and remediation copilot for service meshes. It watches Istio the way a senior SRE would: reading proxy config, control-plane state, and mTLS posture, turning what it finds into plain-language diagnosis, and proposing fixes a human reviews before they touch the cluster.

The name also sounds like "tell 'em", and that is the other half of the job: telling the people who run a mesh what it is doing.

**Using talam? Read the [documentation](https://nirvanagit.github.io/talam/docs/) on the website.** This repository also holds what you need to work on talam itself.

The [`docs/`](docs/) folder is organized as a **documentation graph**, not a flat wiki. Every doc is a node with a stated purpose and explicit links to the nodes it depends on or informs — start at any doc and you can walk to everything connected to it. See [`docs/README.md`](docs/README.md) for the map and the conventions that keep it that way.

## Start here

- **Want to use it?** The [user guide](https://nirvanagit.github.io/talam/docs/user-guide/) explains it with pictures, the [walkthroughs](https://nirvanagit.github.io/talam/docs/walkthroughs/) show two complete scenarios, and the [configuration reference](https://nirvanagit.github.io/talam/docs/configuration/) lists every setting.
- **Working on talam?** Read [`docs/architecture/overview.md`](docs/architecture/overview.md) — the single artifact this repo was seeded from.
- **Looking for a specific component?** [`docs/components/`](docs/components/) has one doc per deployable: [operator](docs/components/operator/README.md), [agent](docs/components/agent/README.md), [server](docs/components/server/README.md).
- **Why was X built this way?** [`docs/decisions/`](docs/decisions/) holds the ADRs — each one links to the components and concepts it affects.
- **What does term Y mean here?** The [glossary](https://nirvanagit.github.io/talam/docs/glossary/) is the shared vocabulary every other doc links back to.

## Install a release

Apply `talam-crds.yaml`, then `talam-install.yaml`, from the [release](https://github.com/nirvanagit/talam/releases), create the credentials, and create a `TalamAgent` for the cluster. The [install guide](https://nirvanagit.github.io/talam/docs/install/) has the commands. To move from v0.1.0, which has no authentication, follow its [upgrade steps](https://nirvanagit.github.io/talam/docs/install/#upgrade-from-v010).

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

talam-server needs an LLM credential to explain findings. `make up` deploys it *inside* the cluster, so it needs `ANTHROPIC_API_KEY` set before you run `make up`/`make deploy` (or a [`ModelBinding`](https://nirvanagit.github.io/talam/docs/api/crds/#modelbinding) with `provider: openai-compatible` pointed at something cluster-reachable) — without one, the in-cluster server has no way to reach an LLM and every explain call will fail.

The `claude`-CLI fallback (`provider: claude-cli`, or automatic when no key/`ModelBinding` is found) only works when talam-server runs on the **host**, not in the container `make up` deploys, since it shells out to a `claude` binary that isn't in that image. If you don't have an API key but do have an authenticated `claude` CLI, run talam-server on the host instead: `go run ./cmd/talam-server -kubeconfig ~/.kube/config` (defaults to `--model-binding-namespace talam-system --model-binding-name default`, so `kubectl apply -f deploy/server/modelbinding-claude-cli.yaml` picks it up), point the in-cluster `TalamAgent`'s `telltale.address` at `host.docker.internal:9443` (with `-telltale-tls-dir`, `-agent-tokens-dir` and `-api-tokens-dir` pointing at local copies of the credentials Secrets, and `host.docker.internal` among the certificate's `-hosts`) instead of the in-cluster Service, and skip `deploy/server/deployment.yaml`. This is exactly how this repo's own local validation was run — see the PR description for the full trace.

talam-server itself can run in or out of the cluster either way — see [`docs/components/server/README.md`](docs/components/server/README.md).

talam-agent also serves read-only [tools](https://nirvanagit.github.io/talam/docs/components/agent/tools/) to talam-server over the connection it opened, so explanations use the cluster's current state and not only what the analyzer saw. Code chooses which to call. A cluster's owner can also allow the LLM up to 3 calls per incident ([ADR-0010](docs/decisions/0010-telltale-agent-server-protocol.md)).

## Status

v0.4.0 is a preview: talam-agent, talam-server and talam-operator, with an encrypted and authenticated REST API, console and agent connection; ten Istio analyzers ([catalog](https://nirvanagit.github.io/talam/docs/api/analyzer-catalog/)), seven built-in policy checks, vulnerability, blast-radius and traffic reports, alerts, diagnoses of alerts from your monitoring, RCA reports, and the console. The scenario lab (`make scenarios`) shows the failures on a live cluster. See the [changelog](https://nirvanagit.github.io/talam/docs/changelog/) and [roadmap](https://nirvanagit.github.io/talam/docs/roadmap/).

## License

[Apache-2.0](LICENSE).
