# Contribute

talam is early and welcomes contributors. Here's how to help.

## Code of Conduct

Be kind. Assume good intent. If you experience or witness a problem, [reach out](https://github.com/nirvanagit/talam/discussions).

## Getting Started

### Prerequisites

- Go (the version in `go.mod`)
- Docker, [kind](https://kind.sigs.k8s.io/), [istioctl](https://istio.io/latest/docs/setup/getting-started/), kubectl — only for running against a live cluster

### Clone and Build

```bash
git clone https://github.com/nirvanagit/talam.git
cd talam

make build
make test
make up
```

`make build` puts all binaries in `bin/`. `make test` runs the unit tests and needs no cluster. `make up` creates a kind cluster with Istio, talam and a broken demo mesh, and verifies it end to end.

### Project Structure

```
talam/
├── api/v1alpha1/          # CRD type definitions
├── cmd/
│   ├── talam-operator/    # Operator binary
│   ├── talam-server/      # Server binary
│   ├── talam-agent/       # Agent binary
│   └── talamctl/          # CLI for incidents and approve/reject
├── internal/
│   ├── analyzers/istio/   # Detection logic (deterministic); registered in All()
│   ├── collect/istio/     # Builds the mesh snapshot analyzers run against
│   ├── operator/          # Operator reconciler (agent RBAC + Deployment)
│   ├── agent/             # Scan loop, Telltale client, status conditions, read-only MCP tools — never applies remediation
│   ├── apiauth/           # REST API principals, roles and token hashes
│   ├── leader/            # Leader election for talam-server
│   ├── server/            # REST API, store, LLM gateway, evidence enrichment
│   └── telltale/          # Agent-server protocol: TLS, tokens, MCP over the Tools RPC
├── pkg/                   # Shared wire types and the Analyzer interface
├── deploy/                # Kubernetes manifests (CRDs, RBAC, deployments, demo mesh)
├── scripts/               # kind config, Istio install, end-to-end verify
├── site/                  # Project website, one HTML file; .github/workflows/pages.yaml publishes it
└── docs/                  # Architecture and design documentation (markdown)
```

## Contribution Types

### 1. Bug Reports

Found a problem? [Open an issue](https://github.com/nirvanagit/talam/issues) with:

- **What you were doing** — exact steps to reproduce
- **What you expected** — the correct behavior
- **What happened** — error message, logs, screenshot
- **Environment** — Kubernetes version, Istio version, talam version

### 2. Feature Requests

Have an idea? [Discuss it first](https://github.com/nirvanagit/talam/discussions) to get feedback. Then:

- Check [ADRs](decisions/) to understand the design philosophy
- If it's an analyzer, see [analyzer interface](concepts/analyzer-interface.md)
- Open an issue or draft PR with a sketch of the solution

### 3. Code Changes

**Small fixes (tests, docs, typos):**
1. Fork the repo
2. Create a branch: `git checkout -b fix/thing`
3. Make changes
4. Run tests: `make test`
5. Commit with clear message
6. Push and open a PR

**Larger features (new analyzer, new CRD, new component):**
1. Open an issue first — discuss the approach
2. Create an ADR if it affects architecture (see [template](decisions/0000-template.md))
3. Submit a draft PR early for feedback
4. Iterate based on review
5. Once approved, merge to main

### 4. Documentation

- **Architecture docs:** See [docs/](.)
- **API docs:** Update [api/crds.md](api/crds.md) if you change CRDs
- **README files:** Update component READMEs in [components/](components/)

### 5. Analyzers

Analyzers are deterministic rule-based checks. To add one:

1. Implement the [analyzer interface](concepts/analyzer-interface.md) in `internal/analyzers/istio/`
2. Add fixture-based tests alongside it (see `analyzers_test.go`)
3. Document the check in [analyzer-catalog.md](api/analyzer-catalog.md)
4. Say what it means for users, and how to prevent it, in `internal/server/report/kinds.go`, for the RCA report. A test fails without it
5. Register it in `All()` in `internal/analyzers/istio/helpers.go` — analyzers run in the agent, not the server

## Review Process

PRs are reviewed for:

- **Correctness:** Does the code do what it claims?
- **Tests:** Are new features tested? Do tests pass?
- **Design:** Does it follow [ADR principles](decisions/)?
- **Docs:** Are docs updated? Is the change clear to future readers?

Maintainers will request changes, ask questions, or approve. Respond to feedback within a week or ping us.

## Commit Messages

Follow conventional commits:

```
type(scope): short summary

Longer explanation of why this change is needed. Reference issues:
Closes #123

Co-Authored-By: Your Name <your.email@example.com>
```

Types: `feat`, `fix`, `docs`, `test`, `refactor`, `perf`, `chore`

## Running Tests Locally

```bash
make test
make lint
make verify
```

`make test` runs the unit tests, and `make lint` runs `go vet` and the tests. `make verify` is an end-to-end check against a running `make up` cluster.

### Measure the LLM's accuracy

`cmd/talam-eval` asks the LLM about the 11 scenarios in `deploy/scenarios` that open an incident, and scores the answers. It loads the scenarios into a fake API server, so it needs no cluster.

```bash
go run ./cmd/talam-eval -dry-run
ANTHROPIC_API_KEY=... go run ./cmd/talam-eval -runs 3
```

The first command shows the evidence and calls nothing. The second makes 66 requests, billed to the key.

- An **explanation** passes if it states the scenario's facts and makes none of its known wrong claims (`internal/eval/cases.go`). This matches wording, so read the answers behind a failure (`-out answers.json`) before you trust it.
- A **fix** passes if, once applied, the finding is gone, no new one appears, and the resource still serves its other traffic. If the fault is in another resource, or talam can't patch the reported one, proposing nothing is the right answer.
- A reply that was cut off or refused counts as wrong. Network and API errors aren't scored. The same model can answer differently each time, so compare several runs.

Run it before and after you change a prompt, the notes in `internal/server/llm/notes.go`, an analyzer's evidence or the default model. The notes were written with these scenarios in mind, so a good score doesn't show how talam does on faults outside the lab. It also doesn't cover tool calls or reopened incidents.

## Development Workflow

```bash
# 1. Create a branch
git checkout -b feat/thing-you-are-adding

# 2. Make changes and test
make test

# 3. Commit
git commit -m "feat(server): add new thing"

# 4. Push and open PR
git push origin feat/thing-you-are-adding

# 5. Address review feedback
git commit -m "Address review comments"
git push

# 6. Maintainer merges when ready
```

## Releasing

Maintainers only.

1. Move the changelog's `[Unreleased]` entries under a new `## [vX.Y.Z] — <date>` heading. The release notes are taken from that section, and the release fails without it.
2. Merge it, then tag `main` and push the tag: `git tag vX.Y.Z && git push origin vX.Y.Z`.
3. The `release` workflow builds everything, pushes the images and creates a **draft** release. The `publish` job then checks that the images can be pulled without credentials and publishes the draft.
4. **First release only:** GHCR creates new packages as private, so `publish` fails. Make each `talam-*` package public (the package's settings page on GitHub), then use **Re-run failed jobs** on the workflow run.

## Asking for Help

- **Architecture questions?** Open an [issue](https://github.com/nirvanagit/talam/issues)
- **Stuck on a bug?** Comment on the issue
- **Want to pair on something?** Reach out in the issue

We're here to help.

## License

By contributing, you agree that your changes are licensed under the same license as talam (check [LICENSE](https://github.com/nirvanagit/talam/blob/main/LICENSE)).

---

Thank you for contributing! 💙
