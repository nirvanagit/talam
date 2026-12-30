# Object model

_Read this page on the [talam website](https://nirvanagit.github.io/talam/docs/concepts/object-model/)._

**Related:** reads [`ADR-0001`](../decisions/0001-server-agent-operator-split.md), [`ADR-0007`](../decisions/0007-agent-never-applies-remediation.md), [`ADR-0010`](../decisions/0010-telltale-agent-server-protocol.md), [`ADR-0011`](../decisions/0011-mesh-policies-and-compliance.md), [`finding-and-incident.md`](finding-and-incident.md), [`remediation-flow.md`](remediation-flow.md); read by [`../api/crds.md`](../api/crds.md), [`../components/agent/README.md`](../components/agent/README.md), [`../components/server/README.md`](../components/server/README.md), [`../components/agent/tools.md`](../components/agent/tools.md)

talam keeps two kinds of state, in two places:

- **Configuration is Kubernetes objects.** What to deploy, which model to use and which policies apply are declared in custom resources, so they can be reviewed, versioned and applied like everything else in the cluster.
- **Incidents and everything that follows from them live on talam-server only.** Findings, incidents, proposals, decisions, outcomes, compliance reports and traces have one home and one owner.

In v0.1 incidents and proposals were also mirrored into each cluster as `MeshIncident` and `MeshResolution`. [ADR-0010](../decisions/0010-telltale-agent-server-protocol.md) removed them: two copies needed sync loops and rules about which side owns which field, and the hand-off had no way to stop two systems from applying the same fix.

## Objects

| Object | Lives in | Written by | Read by |
|---|---|---|---|
| [`TalamAgent`](../api/crds.md#talamagent) | Each cluster | A human or GitOps; the operator and the agent write its status | [Operator](../components/operator/README.md) |
| [`ModelBinding`](../api/crds.md#modelbinding) | Server's cluster | A human or GitOps | talam-server's LLM gateway |
| [`MCPServer`](../api/crds.md#mcpserver) | Each cluster | A human or GitOps; the agent writes its status | talam-agent, which exposes its listed [tools](../components/agent/tools.md) |
| [`TalamPolicy`](../api/crds.md#talampolicy) | Server's cluster | A human or GitOps | talam-server's policy registry, which sends each agent its policy set |
| `Finding` | Agent's memory, then the server's store inside its incident | Agent | talam-server |
| `Incident` | Server's store | talam-server | Console, `talamctl`, REST |
| `RemediationProposal` | Server's store | talam-server; people and external systems through the REST API | Console, `talamctl`, REST |

```mermaid
flowchart TB
    subgraph spoke["Each cluster"]
        TA[("TalamAgent")]
        Op(["talam-operator"])
        Ag(["talam-agent"])
        MCP[("MCPServer")] --> Ag
        TA --> Op -->|deploys| Ag
        Ag -->|status conditions| TA
    end
    subgraph hub["talam-server"]
        S[("Incidents, proposals,<br/>compliance, traces")]
        Cfg[("ModelBinding,<br/>TalamPolicy")]
    end
    Ag ==>|"Telltale: findings, compliance"| S
    Cfg -->|policy set, over Telltale| Ag
    S -.->|read-only tool calls, over Telltale| Ag
    People(["People"]) -->|"console, talamctl"| S
    Ext(["System that applies fixes"]) -->|"REST: claim, outcome"| S
```

## Which cluster an object belongs to

Each cluster's agent has its own token, and talam-server takes the cluster's name from the token alone. Everything the agent sends is stored under that name. `TalamAgent.spec.clusterName` is only the agent's own label; the server warns when the two differ. People and external systems are limited to clusters in the same way: the [principal](security-model.md#rest-api-and-console) behind a token lists the clusters it may see.

## One incident, end to end

1. The agent's scan finds an orphaned `DestinationRule` subset and sends its complete set of findings over Telltale. The server saves it and acknowledges.
2. The server groups the finding into an `Incident`, looks up related resources through the agent's tools, asks the LLM to explain it and then to propose a fix, and stores the proposal as `Pending`.
3. Someone with the `approver` role reads the explanation and the patch in the console and approves it.
4. A system with the `applier` role lists approved proposals, claims this one, applies the patch, and reports the outcome ([remediation flow](remediation-flow.md)).
5. The next scan no longer finds the problem, so the server resolves the incident.

talam doesn't perform or control step 4's change ([ADR-0007](../decisions/0007-agent-never-applies-remediation.md)).
