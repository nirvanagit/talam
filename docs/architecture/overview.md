# Architecture overview

**Related:** reads [`0001`](../decisions/0001-server-agent-operator-split.md), [`0002`](../decisions/0002-deterministic-analyzers-then-llm.md), [`0003`](../decisions/0003-human-in-the-loop-remediation.md), [`0004`](../decisions/0004-mesh-agnostic-analyzer-interface.md), [`0007`](../decisions/0007-agent-never-applies-remediation.md), [`0008`](../decisions/0008-kubernetes-native-fleet-transport.md), [`0009`](../decisions/0009-agent-side-evidence-gathering-and-fleet-correlation.md), [`0010`](../decisions/0010-telltale-agent-server-protocol.md), [`0011`](../decisions/0011-mesh-policies-and-compliance.md), [`0012`](../decisions/0012-fleet-console-and-investigation-trace.md); links out to every node under [`../components/`](../components/) and [`../concepts/`](../concepts/)

> Everything below is implemented.

talam reads Kubernetes and Istio API objects, runs deterministic analyzers against them, and hands the results to an LLM to explain in plain English — the same loop k8sgpt runs one layer down the stack. talam's failures live one layer up: not "pod won't schedule" but "pod is healthy, mesh routing is not."

## Design principles

1. **Deterministic first.** Every finding starts as a rule-based check against real API/xDS state ([ADR-0002](../decisions/0002-deterministic-analyzers-then-llm.md)). The LLM explains and proposes — it never originates a diagnosis.
2. **No blind writes.** talam never mutates cluster state at all — every proposed fix requires explicit human approval, then is applied by an external system talam only exposes it to, never by talam itself ([ADR-0003](../decisions/0003-human-in-the-loop-remediation.md), [ADR-0007](../decisions/0007-agent-never-applies-remediation.md)).
3. **Fleet-native.** One server, many clusters, many agents ([ADR-0001](../decisions/0001-server-agent-operator-split.md)). A mesh boundary spanning clusters is a first-class case.
4. **Mesh-agnostic core.** The analyzer interface doesn't know Istio exists ([ADR-0004](../decisions/0004-mesh-agnostic-analyzer-interface.md)).

## System topology

### Telltale (ADR-0010)

Each cluster runs an operator and an agent; one talam-server serves the fleet. The agent detects problems and answers questions; the server does all the reasoning. Incident state lives only on the server, so the only CRDs are configuration: `TalamAgent`, `ModelBinding`, `MCPServer` and `TalamPolicy`.

```mermaid
flowchart LR
    subgraph Cluster["Each cluster"]
        direction TB
        TA[("TalamAgent")]
        Op(["talam-operator"])
        Ag(["talam-agent<br/>analyzers + MCP tools"])
        K8s{{"Kubernetes API + Istio"}}
        MCP["MCPServer<br/>optional, e.g. metrics"]
    end
    Server(["talam-server<br/>correlation + LLM"])
    LLM["LLM provider<br/>via ModelBinding"]
    Ext(["Your system<br/>GitOps · pipeline · kubectl"])

    Op -- "reads" --> TA
    Op -- "deploys" --> Ag
    Ag -- "watches, read-only" --> K8s
    Ag -- "proxies" --> MCP
    Ag == "Telltale: agent dials out" ==> Server
    Server -- "explain / propose" --> LLM
    Ext -- "fetch approved fixes,<br/>report outcome (REST)" --> Server

    classDef op fill:#0891b2,color:#fff,stroke:#075985
    classDef ag fill:#0f766e,color:#fff,stroke:#075985
    classDef srv fill:#134e4a,color:#fff,stroke:#075985
    classDef ext fill:#7c3aed,color:#fff,stroke:#5b21b6
    classDef crd fill:#fff8dc,stroke:#f59e0b
    classDef k8s fill:#f3f4f6,stroke:#0b1220
    class Op op
    class Ag ag
    class Server srv
    class Ext ext
    class TA crd
    class K8s,MCP,LLM k8s
    linkStyle 4 stroke:#0f766e,stroke-width:3px
```

- **talam-operator** reads a `TalamAgent` and deploys the agent.
- **talam-agent** watches the cluster read-only, runs the analyzers, and hosts read-only MCP tools (its own, plus any registered `MCPServer`). It has no LLM.
- **Telltale** is one gRPC connection the agent opens to the server (TLS, per-cluster token). The server never connects into a cluster.
- **talam-server** groups findings into incidents, asks the LLM (configured by `ModelBinding`) to explain them and propose fixes, and holds approvals.
- **Your system** claims approved fixes over the server's authenticated REST API, applies them itself (talam never does), and reports the outcome.

What travels over the stream:

```mermaid
sequenceDiagram
    participant A as talam-agent
    participant S as talam-server
    A->>S: Connect over TLS with per-cluster token, open Report and Tools RPCs
    A->>S: Hello (agent version, mesh backend)
    S-->>A: Welcome
    loop every scan
        A->>S: FindingsReport (version, nonce, findings, analyzer status)
        S-->>A: Ack (nonce)
    end
    Note over S: new incident → LLM explains it
    S->>A: MCP request on Tools RPC (e.g. get_destination_rule)
    A-->>S: MCP result
    Note over S: LLM proposes a fix
```

Every report is the agent's *complete* current set of findings from the analyzers that ran, and says which ran, so the server resolves an incident only when its analyzer ran and no longer reports it. The server identifies the cluster from its token, not from anything in the messages. Before an explanation, the server calls the agent's MCP tools over a second RPC on the same connection, so a large tool response can't delay reports. Code chooses the first calls; the LLM may choose up to 3 more in clusters that allow it. The agent enforces the limits ([tools](../components/agent/tools.md)).

### Fleet-wide view

Each agent dials out to one talam-server. Each cluster has its own external system, or shares one, that applies approved fixes.

```mermaid
flowchart TB
    User(["👤 SRE / CLI"])
    Server["<b>talam-server</b><br/><i>findings aggregation · LLM coordination<br/>proposal broker · fleet history</i>"]
    LLM["<b>LLM Provider</b><br/><i>Claude, GPT, etc — pluggable</i>"]

    User == "approves" ==> Server
    Server == "explain + propose" ==> LLM
    LLM == "response" ==> Server

    subgraph ClusterA["Cluster A — EKS / GKE / on-prem"]
        direction TB
        OpA(["⚙️ operator"])
        AgentA(["🔄 agent"])
        ExtA(["🔌 external system"])
        ApiA{{"K8s API + Istio"}}
        OpA -. "provisions read-only RBAC for" .-> AgentA
        AgentA == "read" ==> ApiA
        ExtA == "applies" ==> ApiA
    end

    subgraph ClusterB["Cluster B"]
        direction TB
        OpB(["⚙️ operator"])
        AgentB(["🔄 agent"])
        ExtB(["🔌 external system"])
        ApiB{{"K8s API + Istio"}}
        OpB -. "provisions read-only RBAC for" .-> AgentB
        AgentB == "read" ==> ApiB
        ExtB == "applies" ==> ApiB
    end

    AgentA == "findings (Telltale)" ==> Server
    AgentB == "findings (Telltale)" ==> Server
    ExtA == "claim, outcome (REST)" ==> Server
    ExtB == "claim, outcome (REST)" ==> Server

    classDef serverStyle fill:#0f766e,color:#fff,stroke:#075985,stroke-width:2px
    classDef llmStyle fill:#0891b2,color:#fff,stroke:#075985,stroke-width:2px
    classDef userStyle fill:#f3f4f6,color:#0b1220,stroke:#94a3b8
    classDef clusterStyle fill:#f8fafc,stroke:#0f766e,stroke-width:2px
    classDef opStyle fill:#0891b2,color:#fff,stroke:#075985
    classDef agStyle fill:#0f766e,color:#fff,stroke:#075985
    classDef extStyle fill:#7c3aed,color:#fff,stroke:#5b21b6,stroke-width:2px
    classDef apiStyle fill:#fff8dc,stroke:#f59e0b,stroke-width:2px

    class Server serverStyle
    class LLM llmStyle
    class User userStyle
    class ClusterA,ClusterB clusterStyle
    class OpA,OpB opStyle
    class AgentA,AgentB agStyle
    class ExtA,ExtB extStyle
    class ApiA,ApiB apiStyle
```

**Key insight:** every arrow into talam-server starts in a cluster or with a person; the server never connects to a cluster. The agent reads the mesh and never writes it, and the external system is the only writer of mesh resources ([ADR-0007](../decisions/0007-agent-never-applies-remediation.md)). Clusters never talk to each other. Each agent, person and system has its own token, which decides what it can see and do ([security model](../concepts/security-model.md)).

Component-level detail: [operator](../components/operator/README.md) · [agent](../components/agent/README.md) · [server](../components/server/README.md).

## Policies and compliance

Analyzers find what's broken; policies state what admins require. A mesh admin declares a `TalamPolicy` on the server, for example "mTLS is STRICT everywhere". The server sends each agent the policies that select its cluster; the agent evaluates them against the same snapshot its analyzers read and sends back a compliance report. Checks resolve configuration the way Istio does, so a Compliant result reflects what Istio actually applies rather than what objects exist, and talam never enforces anything itself. A policy can also open incidents for its violations, which then follow the normal explain, propose and approve path. See [ADR-0011](../decisions/0011-mesh-policies-and-compliance.md) and [`../concepts/policy-and-compliance.md`](../concepts/policy-and-compliance.md).

## Console and investigation trace

talam-server's built-in console shows incidents, proposals and per-cluster compliance. For each incident it shows the **trace**: what the agent reported, which MCP tools were called and what they returned, what the LLM was sent and answered (including answers talam rejected), and who decided what. Everything displayed is treated as untrusted and is never interpreted as HTML. See [ADR-0012](../decisions/0012-fleet-console-and-investigation-trace.md) and [`../concepts/investigation-trace.md`](../concepts/investigation-trace.md).

## LLM integration

The [server](../components/server/README.md)'s LLM gateway makes two calls per finding, never one, and both are schema-validated before storage — see [`../concepts/finding-and-incident.md`](../concepts/finding-and-incident.md) for the shapes involved:

1. **Explain** — evidence in, plain-language root cause out.
2. **Propose** — explanation in, a structured `RemediationProposal` out (patch, risk tier, resourceVersion pin). See [`../concepts/remediation-flow.md`](../concepts/remediation-flow.md) for what happens to a proposal next — including why talam itself never applies it ([ADR-0007](../decisions/0007-agent-never-applies-remediation.md)).

A malformed or hallucinated patch is rejected at the schema boundary and surfaced as "explanation only" rather than shown to a user.

## Roadmap

| Phase | Scope |
|---|---|
| **v0.1** | Single-cluster Istio, core analyzer catalog ([`../api/analyzer-catalog.md`](../api/analyzer-catalog.md)), manual-approval remediation talam only proposes and exposes, never applies ([ADR-0003](../decisions/0003-human-in-the-loop-remediation.md), [ADR-0007](../decisions/0007-agent-never-applies-remediation.md)) |
| **v0.2** | Encrypted and authenticated connections, access control, a standby server, tools served by the agent ([ADR-0010](../decisions/0010-telltale-agent-server-protocol.md)), and seven more analyzers |
| **Next** | Multi-cluster correlation into incidents, richer xDS-drift analyzers, more policy checks and compliance history ([ADR-0011](../decisions/0011-mesh-policies-and-compliance.md)) |
| **v0.3** | Policy-gated auto-approval for allowlisted low-risk classes (still handed off, never applied by talam); GitOps-native mode (proposals rendered as PRs against the repo an external controller already reconciles from) |
| **v0.4** | Linkerd analyzer set behind the existing interface ([ADR-0004](../decisions/0004-mesh-agnostic-analyzer-interface.md)); ambient/sidecar-less (Cilium) support with new eBPF-aware collectors |

See [`../roadmap.md`](../roadmap.md) for the fuller breakdown.

## See also

- Full visual version of this document: [talam Architecture artifact](https://claude.ai/code/artifact/7038ccdf-cd29-4692-bba9-e3cd1add674f)
