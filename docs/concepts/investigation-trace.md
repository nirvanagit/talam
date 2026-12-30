# Investigation trace

_Read this page on the [talam website](https://nirvanagit.github.io/talam/docs/concepts/investigation-trace/)._

**Related:** reads [ADR-0012](../decisions/0012-fleet-console-and-investigation-trace.md), [`finding-and-incident.md`](finding-and-incident.md), [`remediation-flow.md`](remediation-flow.md); read by [`../components/server/README.md`](../components/server/README.md), [`security-model.md`](security-model.md)

Every incident carries a **trace**: the ordered record of how talam reached what it shows. It records what the agent reported, which MCP tools were called and what they returned, what the LLM was asked and answered, and who decided what. Open an incident in the console to see it as a timeline, or fetch it with:

```bash
curl -s --cacert "$TALAM_CA_FILE" -H @<(printf 'Authorization: Bearer %s' "$(cat "$TALAM_TOKEN_FILE")") \
  "https://localhost:8443/v1/incidents/<incident-id>/trace" | jq
```

## Events

| Kind | Actor | Recorded by | Detail |
|---|---|---|---|
| `incident.opened`, `incident.reopened` | `agent:<cluster>` | store, on ingest | The finding, as the agent reported it |
| `incident.resolved` | `agent:<cluster>` | store, on ingest | |
| `mcp.request` | `talam-server` | evidence enrichment | The LLM asked for a tool call: `tool`, `arguments`. Recorded before the call is sent |
| `mcp.call` | `mcp:<cluster>` | evidence enrichment | `tool`, `arguments`, `result`, `resultBytes`; `error` if it failed or the agent refused it |
| `llm.plan` | `llm:<provider>` | LLM gateway | The LLM deciding what to look at next: `system`, `prompt`, `response` |
| `llm.explain`, `llm.propose` | `llm:<provider>` | LLM gateway | `system` prompt, `prompt` (the evidence sent), `response` (raw model output); `error` if the call failed or talam rejected the answer |
| `alert.matched` | who sent the alert | diagnosis | An [alert from your monitoring](../incoming-alerts.md) names what the incident is about: `diagnosisId`, `labels` |
| `llm.diagnose` | `llm:<provider>` | LLM gateway | Whether incidents explain an alert: `system`, `prompt`, `response`. In the trace of the incident that fits best |
| `proposal.created` | `talam-server` | store | proposal ID, target, patch |
| `proposal.decided` | the person | store | proposal ID, reason |
| `proposal.claimed` | the system that claimed it | store | proposal ID, when the lease ends |
| `proposal.claim_expired` | talam-server | store | proposal ID, who held the claim |
| `proposal.outcome` | the reporting system | store | proposal ID, detail, `unapprovedApply` |

Every event also has `at`, `summary` and, where it applies, `durationMs`.

## Reading a trace

- **"Why is there no proposal?"** Look at the `llm.propose` event. Its error says whether the call failed, the model declined (`noPatch`), or talam rejected the answer at the schema boundary. The raw response is kept in each case.
- **"Is this explanation grounded?"** Compare the `llm.explain` prompt (exactly what the model saw) with the `mcp.call` results before it.
- **"Was this fix approved?"** Look at `proposal.decided` and `proposal.outcome`. An outcome on a proposal that was never approved says so.

For someone who only needs the outcome, there is the [RCA report](../user-guide.md#share-an-rca-report): the same incident on one page, without prompts and tool results.

## Limits

- At most 100 events per incident; the oldest are dropped first.
- Any string in an event longer than 16 KiB is cut, with a marker saying how much was dropped.
- Traces are stored with the incident, in the same store. There's no retention policy yet; it arrives with the Postgres store.

## Treat trace content as data

Resource names, tool results and model output can be written by people other than the viewer. The console never interprets them as HTML, and it runs under a strict Content-Security-Policy ([ADR-0012](../decisions/0012-fleet-console-and-investigation-trace.md#everything-displayed-is-untrusted-and-the-page-cant-be-made-to-run-it)). Tools built on `/v1/incidents/{id}/trace` must do the same.
