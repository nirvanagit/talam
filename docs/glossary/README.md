# Glossary

_Read this page on the [talam website](https://nirvanagit.github.io/talam/docs/glossary/)._

**Related:** read by every node in this repo — link here on first use of a term rather than redefining it inline.

**Agent** — the per-cluster component that collects mesh state and runs analyzers locally. See [`../components/agent/README.md`](../components/agent/README.md).

**Analyzer** — the unit of deterministic detection; reads a `MeshSnapshot`, returns `Finding`s. See [`../concepts/analyzer-interface.md`](../concepts/analyzer-interface.md).

**Check** — deterministic code that evaluates one kind of policy against a `MeshSnapshot`, e.g. `istio.mtls.strict`. See [`../api/policy-catalog.md`](../api/policy-catalog.md).

**Compliance report** — one agent's evaluation of every policy that applies to its cluster: a result per target and a summary per policy. See [`../concepts/policy-and-compliance.md`](../concepts/policy-and-compliance.md).

**Exemption** — an attributed, time-boxed acceptance of non-compliance for a namespace or resource. See [`../concepts/policy-and-compliance.md#exemptions`](../concepts/policy-and-compliance.md#exemptions).

**Finding** — the output of one analyzer run against one resource. See [`../concepts/finding-and-incident.md#finding`](../concepts/finding-and-incident.md#finding).

**Incident** — a server-side correlation of one or more Findings describing the same underlying problem. See [`../concepts/finding-and-incident.md#incident`](../concepts/finding-and-incident.md#incident).

**MeshSnapshot** — the point-in-time collected state an analyzer reads; built once per scan tick from that backend's collectors. See [`../concepts/analyzer-interface.md`](../concepts/analyzer-interface.md).

**Operator** — the per-cluster Kubernetes controller that installs and keeps the agent healthy; does not read mesh data or call an LLM. See [`../components/operator/README.md`](../components/operator/README.md).

**Policy (TalamPolicy)** — a control a mesh or cluster admin requires, declared on the server and checked by every agent it selects. talam audits policies; it never enforces them. See [`../concepts/policy-and-compliance.md`](../concepts/policy-and-compliance.md).

**RemediationProposal** — an LLM-generated, schema-validated candidate fix for a Finding/Incident, held pending human approval. See [`../concepts/remediation-flow.md`](../concepts/remediation-flow.md).

**Server (talam-server)** — the fleet-wide aggregation, correlation, LLM gateway, and remediation broker component. See [`../components/server/README.md`](../components/server/README.md).

**Trace** — the per-incident record of what the agent reported, which MCP tools were called, what the LLM was asked and answered, and who decided what. See [`../concepts/investigation-trace.md`](../concepts/investigation-trace.md).
