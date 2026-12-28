# ADR-0012: The server's console shows how each conclusion was reached, and treats everything it shows as untrusted

**Status:** Accepted. Implemented for the v0.1 server. Access control waits for REST authentication, which is part of [ADR-0010](0010-telltale-agent-server-protocol.md) Phase 1 and lands in its second pull request. The first one authenticates only agents, on the separate Telltale port.
**Related:** reads [ADR-0002](0002-deterministic-analyzers-then-llm.md), [ADR-0006](0006-mcp-evidence-enrichment.md), [ADR-0011](0011-mesh-policies-and-compliance.md); affects [`../components/server/README.md`](../components/server/README.md), [`../concepts/security-model.md`](../concepts/security-model.md), [`../concepts/investigation-trace.md`](../concepts/investigation-trace.md)

## Context

The v0.1 dashboard showed an incident's final explanation and proposal, but not how talam got there:

- what the agent reported;
- which MCP tools were called, with which arguments, and what they returned;
- what the LLM was sent and what it answered, including answers talam rejected at its schema boundary;
- who decided what.

An SRE asked to approve a patch has to trust it blind, and a wrong explanation can't be traced to bad evidence, a failed tool call, or the model. That record is also the audit trail that approvals and [ADR-0011](0011-mesh-policies-and-compliance.md)'s compliance exemptions need.

The dashboard also inserted that same content (resource names from clusters, MCP results, LLM output, reasons typed by people) into the page as HTML. A resource name or model response containing markup would run as script in an approver's browser. Once ADR-0010 adds authentication, that script could approve proposals as that user.

## Decision

### Every step of an investigation is recorded as a trace

The server keeps an append-only **trace** per incident: one event per step, with time, kind, actor, a one-line summary, structured detail, duration and error. ([concept doc](../concepts/investigation-trace.md))

| Kind | Actor | Detail |
|---|---|---|
| `incident.opened` / `reopened` / `resolved` | `agent:<cluster>` | The finding as reported |
| `mcp.call` | `mcp:<toolset>` | Tool, arguments, result, size |
| `llm.explain` / `llm.propose` | `llm:<provider>` | System prompt, evidence sent, raw model response |
| `proposal.created` | `talam-server` | Target and patch |
| `proposal.decided` | the person | Decision and reason |
| `proposal.outcome` | the applier | Reported outcome; whether it was ever approved |

- **Failures are recorded, not hidden.** A failed tool call records its error. A model answer that fails schema validation records both the answer and the rejection reason, so "why is there no proposal?" has an answer.
- **Recording happens at the component that does the work**: the store records lifecycle and decisions, the MCP enricher records tool calls, and the LLM gateway records exchanges. A new step can't skip the trace by going around one central place.
- **Bounded:** 100 events per incident, with strings over 16 KiB truncated with a marker. Traces are persisted with the incident.
- `GET /v1/incidents/{id}/trace` serves the trace, and the console shows it as a timeline.

### One console for incidents, proposals and compliance

The embedded console (still static files in the server binary, no build step) has three views:

- **Incidents:** each incident with its investigation trace. LLM exchanges expand to show the system prompt, the evidence sent and the response; MCP calls expand to show arguments and results.
- **Proposals:** patches with their decision and outcome. A fix applied without approval is flagged as such, not shown as a plain "Applied".
- **Compliance:** per cluster, a summary for each policy; non-compliant and errored results with the reason; exempt results with who approved the exception and when it expires; reports marked stale; `TalamPolicy` objects rejected as invalid.

### Everything displayed is untrusted, and the page can't be made to run it

Cluster content, tool results, model output and typed reasons can all be written by someone other than the viewer. Two layers ensure none of it can run in the viewer's browser:

1. **No HTML parsing of data.** The console builds the page only through a helper that sets text with `textContent`. A test fails the build if `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write`, `eval` or `new Function` appears in the console's code.
2. **A strict Content-Security-Policy:** `default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'`. No inline script or style, nothing loaded from elsewhere, no framing. Even markup that got into the page couldn't run, load anything, or be clickjacked. A test checks the header and that the page has no inline code.

### Access control comes with ADR-0010's authentication

A trace **widens what talam stores and serves.** Before it, MCP tool results and full prompts were sent to the LLM and dropped; the store kept only the findings agents reported. The trace persists every tool result and every prompt and response (up to 16 KiB per field) and serves them on `/v1/incidents/{id}/trace`, which in v0.1 is unauthenticated. Today's tools return mesh configuration, so the sensitivity is modest. But `MCPServer` toolsets are pluggable by admins, and a tool that returns logs or metrics labels would put that content in the trace too. Register tools with that in mind. With ADR-0010 Phase 1:

- the console and the REST API authenticate users;
- a user sees incidents, traces and compliance only for clusters they're authorized for;
- decisions are attributed to the authenticated user instead of a typed name.

Until then, the console must not be reachable from outside a trusted network, as is already true of v0.1's API.

### Not chosen: a frontend framework and build pipeline

A framework would make richer views easier and would escape by default. But it would add a Node toolchain to a Go project whose UI is three files, and a framework's escape hatches (`dangerouslySetInnerHTML`, `v-html`) need the same review rule that this ADR's test already enforces. We'll revisit when the console needs routing or client state beyond a refresh loop.

## Consequences

**Gains**
- An approver can check a proposal against the evidence it came from, and a bad explanation can be traced to its cause.
- An audit trail of who reported, called, asked, decided and applied what, per incident.
- Compliance posture across the fleet in the same place as incidents.
- An entire class of injection bugs is closed by construction, with tests to keep it closed.

**Costs**
- The store grows with traces, up to 100 events of at most 16 KiB of text per field per incident, until there's a retention policy, which comes with the Postgres store. When an incident hits the cap, MCP, LLM and reopen/resolve events are evicted oldest-first; the audit events (opened, proposal created, decided, outcome) are kept.
- The v0.1 store rewrites its whole JSON file on every write. Trace events alone would multiply that several times per LLM round, so they are written in batches (every 5 seconds, at shutdown, or with the next other change). A crash can lose up to 5 seconds of trace events, never decisions or outcomes, which are written immediately. The rewrite cost still grows with fleet size until the Postgres store.
- Prompts and tool results become visible to anyone who can open the console. That's acceptable on a trusted network and must be scoped per cluster once there is authentication.
- Building DOM by hand is more verbose than templates.
