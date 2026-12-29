# Architecture Decision Records

**Related:** read by [`../architecture/overview.md`](../architecture/overview.md) and every doc under [`../components/`](../components/).

ADRs capture *why*, not *what* — the "what" lives in [`architecture/`](../architecture/) and [`components/`](../components/) and changes as the system evolves. An ADR is accepted once and stays as a historical record; a later decision that changes course adds a new ADR that supersedes it, it doesn't edit the old one.

| ID | Title | Status | Affects |
|---|---|---|---|
| [ADR-0001](0001-server-agent-operator-split.md) | Split into server, agent, and operator instead of one binary | Accepted | [operator](../components/operator/README.md), [agent](../components/agent/README.md), [server](../components/server/README.md) |
| [ADR-0002](0002-deterministic-analyzers-then-llm.md) | Analyzers stay deterministic; LLM only explains and proposes | Accepted | [analyzer-interface](../concepts/analyzer-interface.md), [server](../components/server/README.md) |
| [ADR-0003](0003-human-in-the-loop-remediation.md) | Remediation requires human approval before apply | Accepted | [remediation-flow](../concepts/remediation-flow.md), [server](../components/server/README.md), [agent](../components/agent/README.md) |
| [ADR-0004](0004-mesh-agnostic-analyzer-interface.md) | Analyzer interface is mesh-agnostic; Istio ships as the first backend | Accepted | [analyzer-interface](../concepts/analyzer-interface.md) |
| [ADR-0005](0005-crd-native-incidents-and-resolutions.md) | Incidents and remediation are Kubernetes CRDs, agent-owned, synced from server | Superseded by 0010 | [agent](../components/agent/README.md), [server](../components/server/README.md), [finding-and-incident](../concepts/finding-and-incident.md), [remediation-flow](../concepts/remediation-flow.md) |
| [ADR-0006](0006-mcp-evidence-enrichment.md) | MCP-backed evidence enrichment stays deterministic, server-side, and pre-fetch | Accepted, partly superseded by 0010 | [server](../components/server/README.md), [agent tools](../components/agent/tools.md) |
| [ADR-0007](0007-agent-never-applies-remediation.md) | talam-agent never applies remediation; external systems subscribe and act | Accepted | [agent](../components/agent/README.md), [remediation-flow](../concepts/remediation-flow.md), [security-model](../concepts/security-model.md); supersedes the apply mechanism in [ADR-0003](0003-human-in-the-loop-remediation.md) |
| [ADR-0008](0008-kubernetes-native-fleet-transport.md) | Fleet coordination is Kubernetes-native — agent and server exchange objects, not REST calls | Withdrawn (see 0010) | [agent](../components/agent/README.md), [server](../components/server/README.md), [operator](../components/operator/README.md); supersedes the REST transport in [ADR-0001](0001-server-agent-operator-split.md) and the agent-owned CRD mechanism in [ADR-0005](0005-crd-native-incidents-and-resolutions.md) |
| [ADR-0009](0009-agent-side-evidence-gathering-and-fleet-correlation.md) | Evidence gathering moves to the agent; the server's job becomes fleet-wide correlation | Accepted, partly superseded by 0010 | [agent](../components/agent/README.md), [server](../components/server/README.md), [agent tools](../components/agent/tools.md); supersedes the server-side placement in [ADR-0006](0006-mcp-evidence-enrichment.md) |
| [ADR-0010](0010-telltale-agent-server-protocol.md) | Telltale: agent and server talk over one agent-initiated gRPC connection; incident state lives only on the server | Accepted | [agent](../components/agent/README.md), [server](../components/server/README.md), [operator](../components/operator/README.md); replaces [ADR-0005](0005-crd-native-incidents-and-resolutions.md) and [ADR-0008](0008-kubernetes-native-fleet-transport.md) |
| [ADR-0011](0011-mesh-policies-and-compliance.md) | Mesh policies are declared on the server, checked by agents, and reported as compliance | Accepted | [agent](../components/agent/README.md), [server](../components/server/README.md), [policy-and-compliance](../concepts/policy-and-compliance.md), [policy-catalog](../api/policy-catalog.md); extends [ADR-0010](0010-telltale-agent-server-protocol.md) |
| [ADR-0012](0012-fleet-console-and-investigation-trace.md) | The server's console shows how each conclusion was reached, and treats everything it shows as untrusted | Accepted | [server](../components/server/README.md), [investigation-trace](../concepts/investigation-trace.md), [security-model](../concepts/security-model.md) |
| [ADR-0013](0013-vulnerability-watch.md) | The server watches published Istio vulnerabilities and matches them to running versions in code | Accepted | [server](../components/server/README.md), [agent](../components/agent/README.md), [security-model](../concepts/security-model.md) |
| [ADR-0014](0014-blast-radius.md) | The agent works out what each workload could reach if it were taken over | Accepted | [agent](../components/agent/README.md), [server](../components/server/README.md), [policy-catalog](../api/policy-catalog.md), [security-model](../concepts/security-model.md) |

## Template

New ADRs follow [`0000-template.md`](0000-template.md).
