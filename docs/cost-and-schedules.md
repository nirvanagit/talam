# Limit LLM costs, and choose when talam works

_Read this page on the [talam website](https://nirvanagit.github.io/talam/docs/cost-and-schedules/)._

**Related:** reads [`ADR-0019`](decisions/0019-llm-limits-and-schedules.md), [`api/crds.md`](api/crds.md), [`components/server/README.md`](components/server/README.md), [`components/agent/README.md`](components/agent/README.md); linked from [`install.md`](install.md), [`guides.md`](guides.md)

Only talam-server's calls to the LLM cost money. Scans, policy checks, downloads and alerts never use it.

```
agent scans ──► server opens an incident ──► schedule reached? ──► calls left today? ──► LLM explains, then proposes
   free                  free                      │ no                   │ no                    1 + 1 calls
                                                   └──── the incident is shown, and waits ───┘
```

## What causes a call

| Event | Calls |
|---|---|
| An incident opens | 1 to explain it, 1 to propose a fix |
| The same, in a cluster with [`llmFollowUps`](api/crds.md#talamagent) | Up to 3 more |
| An incident comes back with the same evidence as before | None, if talam had finished with it: it keeps the explanation |
| An incident comes back with other evidence | As if it were new, but no second proposal while there is one |
| Your monitoring [sends an alert](incoming-alerts.md) that a problem may explain | 1, or 2 if more problems show up. All alerts together at most half of the daily limit, and none with a schedule |
| A call fails | [A few retries](#when-an-llm-call-fails) |

## Set a limit

talam makes at most **100 calls a day** unless you set another number, for all clusters together:

```bash
kubectl -n talam-system patch modelbinding default --type merge -p '{"spec":{"callsPerDay": 30}}'
```

- It applies within 30 seconds, without a restart, and `0` turns the LLM off.
- It is a hard limit. Retries and follow-ups count, and the count survives a restart.
- Incidents over the limit are shown at once and explained the next day, critical ones first.
- The day begins at midnight in `spec.timeZone`, by default UTC.

**It limits calls, not money.** What a call costs depends on the model and on how much evidence there is. For a limit in dollars, also set one in your LLM provider's account.

Without a `ModelBinding`, start talam-server with `-llm-calls-per-day`.

## Ask the LLM on a schedule

By default an incident is explained as soon as it opens. With a schedule, all that opened since the last run are explained together. One that is over by then costs nothing.

```bash
kubectl -n talam-system patch modelbinding default --type merge \
  -p '{"spec":{"schedule": "0 6 * * 1-5", "timeZone": "Europe/Berlin"}}'
```

This is a [cron expression](https://en.wikipedia.org/wiki/Cron): 6:00, Monday to Friday. A schedule delays explanations, never detection or alerts. Critical incidents wait for it too. To go back, set `schedule` to `null`; what waits is then explained at once, within the limit.

The top of the console shows today's calls, how many incidents wait, and the next run. `GET /v1/stats` has the same under `llm`, and the [metrics](api/rest-api.md#metrics) are `talam_llm_calls_today`, `talam_llm_calls_per_day` and `talam_llm_incidents_waiting`.

## Scan less often

Agents scan every 30 seconds. To put less load on the Kubernetes API, give a cluster's `TalamAgent` an interval of 10 seconds or more, or a cron expression:

```yaml
spec:
  scan:
    schedule: "0 6 * * *"      # or 10m
    timeZone: Europe/Berlin    # default UTC
```

**Between scans talam sees nothing new.** A problem is found, and a fixed one resolved, only at the next scan. The same goes for policies, versions and the blast radius. An agent also scans when it starts, so to scan now, restart it:

```bash
kubectl -n talam-system delete pod -l app=talam-agent-NAME
```

`NAME` is the `TalamAgent`'s. A scan that couldn't read the cluster is tried again after a minute. The [traffic watch](decisions/0015-traffic-watch.md) isn't affected and still reads every minute.

The older field `scanInterval` never had an effect. Remove it if your file has it.

## Download lists at set times

talam-server reads the [vulnerability sources](configuration.md#talam-server-flags) and [ThreatFox's list](threatfox.md) when it starts and then every 6 hours. These flags change that. Each takes an interval or a cron expression:

| Flag | At least |
|---|---|
| `-advisories-schedule` | 1 minute apart |
| `-threatfox-schedule` | 5 minutes apart |
| `-schedule-time-zone` | the time zone of both, default UTC |

A failed download is tried again after 15 minutes.

## Not on a schedule

Alerts are checked every 10 seconds, so that urgent ones aren't late. The email summary goes out at 08:00 UTC.

When summer time begins, a run in the hour that is skipped doesn't happen that day. When it ends, a run in the repeated hour happens twice.

## When an LLM call fails

If the explain or propose call fails for an open incident, talam-server tries it again. Each attempt can cost money, so the number is small and kept in the store:

| What failed | Attempts in total |
|---|---|
| No reply: a refused key, a rate limit, an outage, a timeout | 5, waiting at least 1, 5, 15 and 60 minutes in between |
| An explanation that can't be used: cut off, declined, empty or unreadable | 2 |
| A proposal that can't be used: also one that fails validation | 1 |

- **Every attempt counts towards the [daily limit](#set-a-limit).** An incident that waits for the limit or the schedule hasn't failed, and keeps its attempts.
- **Retries run one at a time.** If an incident gets no reply, the others wait for the next round 15 seconds later. During an outage that is one incident per round, so with many incidents the waits are longer.
- **A provider may bill a call that timed out,** although talam never got the reply.
- **A changed `ModelBinding` or key starts over at once,** with all attempts, or at the next run if there is a schedule. The binding is read every 30 seconds.
- **A restart** gives each incident talam had given up on one more attempt, a minute after the start, because the restart may have brought a new key. An incident whose first explanation was cut short gets one too. If the first read of the `ModelBinding` after the restart fails, the next good one counts as a change, so those incidents get all their attempts.
- **An attempt repeats the step from the latest scan.** With follow-up calls on, repeating an explanation can include up to 3 of those LLM calls. An attempt counts from its start, even if the server is killed during it.
- **A resolved incident isn't retried.** If the problem comes back, it starts over.

Every attempt is in the incident's trace. The server's log says when the next one is, or that talam has given up.
