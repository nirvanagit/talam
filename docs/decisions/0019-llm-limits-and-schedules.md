# ADR-0019: LLM calls have a daily limit, and checks can follow a schedule

**Status:** Accepted
**Related:** extends [ADR-0002](0002-deterministic-analyzers-then-llm.md); reads [ADR-0010](0010-telltale-agent-server-protocol.md), [ADR-0013](0013-vulnerability-watch.md), [ADR-0015](0015-traffic-watch.md), [ADR-0018](0018-known-bad-addresses.md); affects [`../cost-and-schedules.md`](../cost-and-schedules.md), [`../components/server/README.md`](../components/server/README.md), [`../components/agent/README.md`](../components/agent/README.md), [`../api/crds.md`](../api/crds.md)

## Context

Users pay for each LLM call. talam makes one or more whenever an incident opens or reopens, so the bill depended on what breaks in their clusters. Retries of one incident were limited, but nothing limited the total. A problem that came and went with every scan could cause over a thousand calls a day.

Users also asked to choose when talam works.

## Decision

### A hard limit per day, on by default

A schedule alone can't limit cost: a run at 6:00 can find a thousand incidents. So the limit is a number of calls per calendar day, `ModelBinding.spec.callsPerDay`, and the schedule is separate and optional. The default is 100. A user who never read about it is the one who needs it.

- **One place counts every call,** in the LLM gateway, right before it is made. The count is on disk first. If it can't be written, the call isn't made.
- **Until the `ModelBinding` has been read, nothing is asked.** The same goes for one whose limits were invalid from the start. A guess could cost money; waiting costs time. Later mistakes keep the last valid limits.
- **A clock or time zone moved back** doesn't start a new count.
- **Follow-up calls leave two calls** for the explanation and the proposal, which are worth more.

It counts calls and not dollars. talam doesn't know the price of a call, and prices change.

### An incident over the limit waits; it hasn't failed

It keeps its place in the store, with all its attempts, and the console says what it waits for. Critical incidents go first. If an incident reopened and the explanation shown is about an earlier report, the console says that too.

### The schedule decides when waiting incidents are looked at

`ModelBinding.spec.schedule` is a cron expression. An incident waits for the first run after it opened. Whether its turn has come is worked out from the current schedule each time, so a changed one applies to what already waits. Retries of a failed call aren't bound to the schedule.

### The same evidence is explained once

If an incident returns and its newest finding is identical to the one that was explained, talam keeps the explanation. This removes the most common waste, and what the LLM would be sent is the same.

### Scans and downloads can have a schedule

`TalamAgent.spec.scan` and two server flags take an interval or a cron expression. The defaults don't change. `scanInterval` stays without effect: older CRDs wrote `5m` into every object as its default, so obeying it now would slow every existing agent down.

Two things relied on frequent scans:

- **"Out of date"** meant that the last scan was over 15 minutes ago. The agent now tells the server when its next scan is (`FindingsReport.next_scan_at`), and the 15 minutes count from then.
- **The traffic watch** learned of new pods from scans. With a schedule, the agent lists the proxies every minute on its own, so a daily scan doesn't leave new pods unwatched.

## Consequences

- An upgrade limits existing users to 100 calls a day. A large fleet may need more, and the console shows when incidents wait.
- With a schedule, a critical incident may go unexplained for hours. It is still shown, and alerted, at once.
- With rare scans, fixed problems stay open until the next one.
- An older server ignores `next_scan_at` and shows clusters with rare scans as out of date. Upgrade the server first.
- Agents with the same schedule report at the same time. Nothing spreads them out yet.
- One new dependency, `robfig/cron`, which reads the expressions. The time zone database is built into the binaries.
