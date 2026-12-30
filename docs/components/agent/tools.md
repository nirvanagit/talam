# The agent's tools

_Read this page on the [talam website](https://nirvanagit.github.io/talam/docs/components/agent/tools/)._

**Related:** reads [`ADR-0010`](../../decisions/0010-telltale-agent-server-protocol.md), [`ADR-0006`](../../decisions/0006-mcp-evidence-enrichment.md); links to [`README.md`](README.md), [`../server/README.md`](../server/README.md), [`../../api/crds.md`](../../api/crds.md#mcpserver), [`../../concepts/security-model.md`](../../concepts/security-model.md#tools-what-the-server-can-look-at)

Before talam-server asks the LLM to explain an incident, it looks at the cluster again through read-only [MCP](https://modelcontextprotocol.io) tools that talam-agent serves. The calls travel over the connection the agent opened (the `Tools` RPC of [Telltale](../../decisions/0010-telltale-agent-server-protocol.md)), so they work in every cluster, and nothing needs to reach into one. In v0.1.0 this was a separate deployment, `talam-mesh-mcp`.

## Built-in tools

| Tool | Returns |
|---|---|
| `get_destination_rule` | One DestinationRule: host, subsets with their labels, TLS modes |
| `get_virtual_service` | One VirtualService: hosts, gateways, and each route's destinations and match conditions (which header, path or port they look at, never the value) |
| `get_service` | One Service: type, selector, ports |
| `list_pods` | Pods in a namespace, optionally by label: name, labels, phase, readiness, whether they have a sidecar |
| `list_service_entries` | ServiceEntries in a namespace: hosts, ports, location, resolution |
| `list_gateways` | Istio Gateways in a namespace: selector and servers |
| `list_sidecars` | Istio Sidecars in a namespace: which workloads they select and which egress hosts those see |
| `get_mtls_status` | PeerAuthentication modes next to DestinationRule TLS modes in a namespace |

Each returns selected fields only. None returns a whole object, a Secret, an environment variable or an annotation, and there is no tool that fetches any resource by name.

## Who chooses the calls

1. **Code, always.** A table in `internal/server/enrich` maps an analyzer to the calls that help explain its findings, with arguments taken from the finding.
2. **The LLM, if the cluster allows it.** With `spec.tools.llmFollowUps: true` on the [`TalamAgent`](../../api/crds.md#talamagent), the LLM may then ask for up to 3 more calls per incident, within 30 seconds including its own thinking time. It is off by default.

Both kinds are in the incident's [trace](../../concepts/investigation-trace.md). A failed or refused call never stops the explanation.

## What the agent enforces

The agent checks every call itself and doesn't rely on the server having done so:

- the namespace is one of `spec.tools.namespaces`, if that is set;
- the namespace belongs to the incident, and to a resource in the agent's own last findings report (an agent with no findings answers no calls);
- a call the server says the LLM chose is refused unless the cluster opted in;
- at most 4 calls at once and 60 a minute (`spec.tools.callsPerMinute`), 10 seconds each, and 256 KiB per result.

It writes one log line per call with the incident, who chose it, the tool, its arguments, the number of bytes returned, and the reason if it was refused.

`spec.tools.enabled: false` turns the tools off. Explanations then use only what the analyzers reported.

## Adding your own MCP server

An [`MCPServer`](../../api/crds.md#mcpserver) object in the agent's namespace adds the tools of another MCP server in the cluster, such as one for metrics, as `<mcpserver>/<tool>`. Only the tools you list are exposed. They run with that server's permissions, not the agent's, so list only tools that read. The agent checks the `namespace` argument and nothing else: a tool that can reach another namespace some other way, such as through a query, isn't limited by it. The built-in table never calls them: they are there for the LLM's follow-up calls.
