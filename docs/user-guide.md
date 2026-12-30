# User guide

_Read this page on the [talam website](https://nirvanagit.github.io/talam/docs/user-guide/)._

**Related:** reads [`concepts/finding-and-incident.md`](concepts/finding-and-incident.md), [`concepts/remediation-flow.md`](concepts/remediation-flow.md), [`architecture/overview.md`](architecture/overview.md); leads to [`walkthroughs.md`](walkthroughs.md), [`configuration.md`](configuration.md), [`install.md`](install.md)

This guide takes you from "what is talam?" to a setup you can work with every day.

| You want to | Read |
|---|---|
| Understand talam and find your way around | This page |
| See it solve a real problem, step by step | [Walkthroughs](walkthroughs.md) |
| Look up a setting or a policy | [Configuration](configuration.md) |
| Try it on your machine | [Getting started](getting-started.md) |
| Put it on a real cluster | [Install a release](install.md) |

## The problem talam solves

In a service mesh, every pod can be healthy while requests still fail. The fault is in the configuration *between* the pods: a route to a version that doesn't exist, or a client that sends plain text to a server that wants encryption. Nothing crashes, so nothing tells you.

talam reads that configuration, finds the fault, explains it in plain English, and drafts a fix for you to approve. With the same data it answers three more questions:

| Question | Console page |
|---|---|
| What is broken, and why? | **Incidents**, **Proposals** |
| Does each cluster follow our rules? | **Compliance** |
| Do we run versions with known holes, and is anything behaving oddly? | **Security** |
| If someone takes over one workload, how far can they get? | **Blast radius** |

## How it works

Three parts, each with one job:

```mermaid
flowchart TB
    subgraph c1["Each cluster"]
        op["talam-operator<br/>starts the agent"] --> ag["talam-agent<br/>reads and checks,<br/>never changes anything"]
        mesh["Istio and Kubernetes<br/>configuration"] --> ag
    end
    srv["talam-server<br/>in one cluster of your choice:<br/>history, console, alerts"]
    ag -- "problems and reports,<br/>encrypted" --> srv
    srv -- "explain this" --> llm["LLM"]
    srv --> you(["You"])
```

**Fixed rules find problems. The LLM only explains them.** The rules are ordinary code, so the same configuration always gives the same result, and a wrong LLM answer can't create or hide a problem.

**talam never changes your mesh or your workloads.** In a cluster it creates only its own agent. You approve a fix, and then you or your own deployment tool apply it:

```
 broken           agent            LLM             you            your tool        agent
 config  ──────►  finds it  ───►  explains, ───►  approve  ───►  applies   ───►   sees it is
                                  drafts a fix    or reject      the fix          gone
                  INCIDENT        PROPOSAL        APPROVED       APPLIED          RESOLVED
```

### Words you will meet

| Word | Meaning |
|---|---|
| **Finding** | One problem that one check saw in one scan |
| **Incident** | A problem over time: when it began, its explanation, everything done about it, and when it ended |
| **Proposal** | A drafted fix: a small patch to one resource. It waits until a person decides |
| **Policy** | A rule *you* require, such as "mutual TLS everywhere" |
| **Trace** | The full record of an incident, including exactly what the LLM was asked and what it answered |

## A tour of the console

<sub>The pictures come from a test cluster. [How they were made](walkthroughs.md#before-you-start).</sub>

Sign in with your API token. The numbers at the top cover every cluster your token may see. The box beside them shows which LLM is in use and how many calls it has made today.

### Incidents

The list is on the left. Select an incident to see its trace on the right: what the agent reported, what the LLM was sent and said, and who decided what.

![The Incidents page: one critical incident with its explanation, and next to it the trace of how talam reached it](images/incident.png)

### Share an RCA report

An RCA (root cause analysis) says what broke, why, and what to do about it. Select an incident and click **RCA report** to get all of that on one page, for people who don't use talam:

![The RCA report of a resolved incident: what happened, what was measured, what the AI model says, and the fix that was applied. How to prevent it and a timeline follow further down](images/rca-report.png)

- **To pass it on, download it.** The page itself opens only for people who are signed in to talam. For a PDF, print it. From the command line: `talamctl report <incident-id> > rca.md`.
- **What was measured and what the AI model says are kept apart.** The first comes from fixed rules. The second can be wrong.
- **Some questions stay open for your team:** what it cost your users, which change caused it, and what you will do about it. talam can't know these. Take the Markdown version and write the answers in.
- **It costs nothing.** talam puts the report together from its records and doesn't call the LLM. Each time you open it, it is made again, so a downloaded copy shows how things were at that moment.
- **It holds names** of clusters, resources and people. Share it only with those who may know them.

### Diagnoses

Alerts that your monitoring sent, and what talam found out about each: a likely cause, possible ones, or nothing in the mesh. Empty until you [let Alertmanager or Grafana call talam](incoming-alerts.md).

### Proposals

Each card shows the exact patch and its risk. **Approve** doesn't apply it. It releases the patch to whoever applies fixes. **Read the patch first: the LLM can be wrong.**

![The Proposals page: a pending patch that changes one TLS setting, with buttons to approve or reject it](images/proposal.png)

### Compliance

One row per policy, per cluster. Below it is every place that breaks a policy, and why.

![The Compliance page: seven policies, of which four are not met, and the list of eight violations with the reason for each](images/compliance-before.png)

### Security

Three things are on this page: which versions you run that have published vulnerabilities, unusual traffic, and the bulletins themselves. "Attacks (EPSS)" is the estimated chance that someone, somewhere, uses that vulnerability in the next 30 days.

![The Security page: the versions of Istio and Kubernetes in a cluster, with how many bulletins list each and the first version that none lists](images/security-versions.png)

### Blast radius

One row per workload. It answers: *if an attacker controlled this one, what could they reach?* Workloads that can be called from outside come first, because they are the likeliest way in.

![The Blast radius page: every workload can freely reach every other one, the internet, the cloud's metadata address and the Kubernetes API](images/blast-radius-before.png)

### Alerts

Where alerts go, and whether they arrive.

![The Alerts page: one destination, a webhook, that is working](images/alerts.png)

## What is on, and what you turn on

| Feature | Out of the box | To change it |
|---|---|---|
| Finding broken configuration | On, every 30 seconds | [`scan.schedule`](configuration.md#an-agent-one-per-cluster-talamagent) |
| Explanations and drafted fixes | On once you add a `ModelBinding` and a key or cloud role for [your LLM provider](llm-providers.md), at most 100 calls a day | [`ModelBinding`](configuration.md#the-llm-modelbinding) |
| Vulnerable versions | On, if the server can reach the internet | [`-advisories`](configuration.md#talam-server-flags) |
| Blast radius | On | |
| Policies | **Off** until you apply some | [`TalamPolicy`](configuration.md#policies-talampolicy) |
| Alerts | **Off** | [`talam-alerts`](configuration.md#alerts) |
| Diagnosing alerts from your monitoring | **Off** | [A token for the sender](incoming-alerts.md) |
| Unusual traffic | **Off** | [`telemetry.enabled`](configuration.md#an-agent-one-per-cluster-talamagent) |
| Calls to attackers' addresses | **Off**, needs your own free key | [ThreatFox](threatfox.md) |
| The LLM choosing its own lookups | **Off** | [`tools.llmFollowUps`](configuration.md#an-agent-one-per-cluster-talamagent) |

`make up`, the local setup, also applies the baseline policies.

## Your first week

1. **Day 1: install, and only watch.** [Install the server and one agent](install.md), then look at what is already broken. Nothing changes in the cluster.
2. **Day 1: add a second person.** Give each their own [token](configuration.md#who-may-do-what-api-tokens), so the trace shows who decided what.
3. **Day 2: send alerts** to [one channel](alerts.md). The default sends only what is critical.
4. **Day 2: turn on the traffic watch.** It needs 7 days to learn what is normal, so start early.
5. **Day 3: apply one policy to one team.** [Start small, then widen](configuration.md#start-small-then-widen).
6. **Day 5: look at Blast radius** and close the way out of the workloads at the top. The [second walkthrough](walkthroughs.md#2-a-workload-is-taken-over) shows the method. Its files are for a test cluster: on a real one, start with a NetworkPolicy for one workload.
7. **Then add your other clusters.** Each needs [its own token](install.md#2-create-the-credentials) and one `TalamAgent`.

## What leaves your network

| To | What | Turn it off |
|---|---|---|
| Your LLM provider | The evidence of each incident: resource names and the settings involved. Never Secrets. If your monitoring [sends alerts to talam](incoming-alerts.md), also their labels and annotations. If you add an [`MCPServer`](configuration.md#more-tools-for-the-llm-mcpserver), also what its tools return | Don't add a `ModelBinding`, or [host the model yourself](configuration.md#the-llm-modelbinding) |
| Public vulnerability lists | Nothing about you. Whole lists are downloaded and compared locally | `-advisories=false` |
| ThreatFox | Your key, to download its list. Never an address that you call | Don't add a key |
| Your alert destinations | The problem and the resource's name, no LLM text | `hideNames`, or no destination |

## When something looks wrong

| You see | Look at |
|---|---|
| No cluster in the console | `kubectl get talamagents`. If `CONNECTED` isn't `True`, `kubectl get talamagent NAME -o yaml` says why under `conditions` |
| An incident without an explanation | The incident's trace shows the LLM's error. The box at the top shows whether today's calls are used up |
| An explanation without a proposal | Normal when no safe patch exists. The trace has the LLM's reason |
| A policy with status `Error` | talam couldn't look, for example because the agent lacks a permission. It is never counted as compliant |
| "agent not connected" or "as of ..." next to a cluster | Its agent isn't connected, or hasn't reported lately. What you see is its last report |
| "stale policy set" on Compliance | The agent hasn't checked your latest policies yet. Wait for its next scan |
| `Unknown` in Blast radius | talam couldn't work it out. Treat it as open |
| `no API token` from `talamctl` | `TALAM_TOKEN_FILE` isn't set |
| `401 Unauthorized` from `talamctl` | The token is wrong, revoked or new. A new one works after about two minutes |

More fixes are in [Getting started](getting-started.md#troubleshooting). The limits of this preview are in the [roadmap](roadmap.md).

## Explain it back

If you can say this to a colleague, you know talam:

> An agent in each cluster reads the mesh's configuration and finds problems with fixed rules. A server collects them, and an LLM explains each one and drafts a fix. A person approves, our own tools apply it, and the agent confirms that the problem is gone. talam itself never changes our mesh or workloads.
