# ADR-0021: An incident's report is put together in code, and says what talam doesn't know

**Status:** Accepted
**Related:** reads [ADR-0002](0002-deterministic-analyzers-then-llm.md), [ADR-0012](0012-fleet-console-and-investigation-trace.md), [ADR-0019](0019-llm-limits-and-schedules.md), [ADR-0020](0020-diagnose-incoming-alerts.md); affects [`../user-guide.md`](../user-guide.md#share-an-rca-report), [`../components/server/README.md`](../components/server/README.md)

## Context

After an incident, a team writes an RCA (root cause analysis): what broke, who was affected, why, what fixed it, and how to prevent it. talam has most of the answers, but spread over an incident, its trace and its proposals. The trace is made for checking talam's work, with prompts and raw tool results. Nobody would send it to a manager or another team, and only people with a token can open it.

## Decision

### Code writes the report, not an LLM

Everything in it is either recorded, or a sentence that talam's authors wrote for that kind of problem (`internal/server/report/kinds.go`): what clients notice, and how to prevent it. So a report costs no LLM call, is the same each time, and can't add a new mistake. The LLM's explanation is in it, marked as such and separate from what was measured.

We considered letting the LLM write the whole text. It would read better, but would also fill gaps, such as the impact, with guesses that look like facts.

### What talam doesn't know, it asks

talam sees configuration. It doesn't count failed requests, know who was affected, or see who changed what. The report says so and leaves room for the answers. If the record of when a problem came and went is incomplete, because a trace keeps 100 events, the report gives no total time instead of a wrong one. If the cluster hasn't been scanned lately, or the check fails, it says that it doesn't know the state. If the evidence changed after the LLM was asked, it says so next to the explanation.

That a problem went away after a fix was applied doesn't prove that the fix was the reason, and an alert that names the same resource doesn't prove a cause. The report gives the times and leaves it there.

### A file, not a public link

The report is made on request and never stored. The HTML version is one file with no script and nothing loaded from elsewhere, so it can be mailed, attached or printed. A link that works without signing in would need its own expiry, revocation and record of who opened it, and would put names of a cluster's resources on an address that can leak.

### Everything in it is untrusted

Names, alerts and LLM output are escaped, in Markdown too: pasted into a wiki, text from a cluster must not become a link, an image or a mention. An address in it is therefore set as code. The HTML page has a Content-Security-Policy that allows only its own style, by hash, and carries it along in a downloaded copy.

## Consequences

- A downloaded report can't be taken back, and doesn't change when the incident does. It says when it was made.
- It leaves out prompts, tool results and claim IDs. It does name clusters, resources and people.
- What a team adds lives in their copy. talam doesn't store it.
- A new analyzer needs an entry in `kinds.go`; a test fails without one.
- Advice about `istioctl analyze` was tried with Istio 1.30.1 on `deploy/scenarios`, and may need another look with later versions.
