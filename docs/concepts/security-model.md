# Security model

_Read this page on the [talam website](https://nirvanagit.github.io/talam/docs/concepts/security-model/)._

**Related:** reads [`ADR-0001`](../decisions/0001-server-agent-operator-split.md), [`ADR-0007`](../decisions/0007-agent-never-applies-remediation.md), [`ADR-0011`](../decisions/0011-mesh-policies-and-compliance.md), [`ADR-0012`](../decisions/0012-fleet-console-and-investigation-trace.md), [`ADR-0013`](../decisions/0013-vulnerability-watch.md), [`ADR-0014`](../decisions/0014-blast-radius.md), [`ADR-0016`](../decisions/0016-alerts.md); read by [`../components/agent/README.md`](../components/agent/README.md), [`../components/server/README.md`](../components/server/README.md), [`finding-and-incident.md`](finding-and-incident.md)

The server/agent/operator split ([ADR-0001](../decisions/0001-server-agent-operator-split.md)) exists partly to keep trust boundaries small and legible. These mechanisms enforce it:

## Agent RBAC

The agent's `ClusterRole` is **read-only** (`get`/`list`/`watch`) on core resources and Istio API groups — full stop. Since [ADR-0007](../decisions/0007-agent-never-applies-remediation.md), the agent never applies remediation itself, so it holds no write verb on any mesh resource, not even a scoped one — never `Secret`, never RBAC objects, and now never `DestinationRule`/`VirtualService`/`Gateway`/`ServiceEntry` either. Its only write access is the `status` of its own `TalamAgent`, by name, and the `status` of `MCPServer` objects in its namespace. A compromised or buggy agent cannot mutate mesh configuration; the worst it can do is misreport its own cluster's findings. Defined alongside the agent's Deployment; see [`../components/agent/README.md`](../components/agent/README.md).

## Agent ↔ server transport

Agents report over **Telltale** ([ADR-0010](../decisions/0010-telltale-agent-server-protocol.md)), a gRPC stream the agent opens to the server's port 9443. The server never connects to a cluster.

- **Encrypted, TLS 1.3 only.** The port refuses plaintext and older TLS versions. The agent verifies the server's certificate against the CA bundle in its own Secret, so a server that can't present a certificate from that CA never sees the token.
- **Authenticated per cluster.** Each cluster has its own bearer token. The server stores only SHA-256 hashes of tokens and takes the cluster's identity from the token alone, never from message contents. One cluster can't report as another, and a stream with no token or an unknown one is refused (`UNAUTHENTICATED`) before any message is read.
- **Rotation and revocation.** A cluster can hold two valid tokens while one is rotated. Removing a hash ends that cluster's stream once the server sees the change: the kubelet first updates the mounted Secret (up to about two minutes), and the server rereads it every 10 seconds. A stream still in its handshake is refused too. For an urgent revocation, also restart talam-server (`kubectl -n talam-system rollout restart deploy/talam-server`): the new pod mounts the current Secret. Every stream ends after at most 30 minutes anyway, so it reauthenticates. A token file with more than two hashes, or a hash listed under two clusters, is refused rather than guessed at.
- **Nothing secret in logs.** Neither side logs a token or a hash. The server logs refused streams with the peer address only. `talamctl telltale token` writes the token to a file with mode 0600 and prints only the hash.
- **Bounded.** One stream per cluster; at most 16 handshakes in progress; a Hello within 10 seconds; messages over 4 MiB refused.

The CA key never enters the cluster: `talamctl telltale ca` writes it to the admin's machine. The server's certificate Secret and the token-hash Secret are mounted read-only into talam-server. The server's Role reads one Secret by name (the LLM credential), so it can't read the plaintext token of an agent in the same namespace; if you add names to that Role, never add `talam-agent-credentials`. On AWS and Google Cloud, a role for the server's service account can [replace the LLM key](../llm-providers.md). Allow that role to call models and nothing else. The agent's credentials Secret is mounted read-only into the agent, which runs as a non-root user with a read-only root filesystem and no capabilities.

**The server certificate expires** (365 days by default), and nothing can connect once it has. The server logs the expiry date, warns every hour during the last 30 days, and shows it as `telltaleCertNotAfter` in `GET /v1/stats`. [Renewing it](../install.md#2-create-the-credentials) with the same CA needs no change on the agents.

## REST API and console

People, `talamctl` and the systems that apply fixes use the REST API on port 8443. It serves HTTPS only, with Telltale's certificate unless `-tls-dir` names another. Every endpoint needs a principal; only the console's static files, which hold no data, are public.

- **Principals.** The `talam-api-tokens` Secret maps a name to its roles, its clusters and up to two token hashes. As for agents, the server never holds a token, rereads the Secret every 10 seconds, and refuses a malformed entry as a whole. If the Secret is missing, nobody has access.
- **Roles.** `viewer` reads, `approver` decides, `applier` claims and reports outcomes. Give the system that applies fixes `applier` only, so it can't approve its own changes. `alerter` sends [alerts to diagnose](../incoming-alerts.md) and is the only role that can't read, because its token is kept in a monitoring system. What an alert says is untrusted: it is cut to a fixed size, shown as text, and marked as data for the LLM.
- **Cluster scope.** A principal limited to some clusters gets the same `404` for another cluster's incident as for one that doesn't exist, and counts in `/v1/stats` cover its own clusters only. Policies are fleet-wide and readable by every principal.
- **Identity comes from the token.** `decidedBy`, `claimedBy` and `appliedBy` are the principal's name. A request that tries to set them is refused.
- **Console sessions.** Signing in exchanges the token for a random session in an `HttpOnly`, `Secure`, `SameSite=Strict` cookie, for at most 12 hours. The page never stores the token. Sessions live in the server's memory, and each request looks the principal up again, so revoking a token ends its sessions. A principal has at most 20 sessions; signing in again ends its oldest one. State-changing requests from other sites are refused.
- **What it doesn't do.** No single sign-on, no rate limiting, and no lockout; tokens are 256 bits of randomness, so guessing isn't practical. A token never expires by itself: rotate it.

Port 8081 serves `/healthz`, `/readyz` and `/metrics` over plain HTTP, without authentication, for the kubelet and Prometheus. It returns counts only, never the name of a cluster or resource. The `talam-server` Service doesn't expose it.

## One active server

Replicas elect a leader with a Lease, and only the leader opens the store or listens for connections. Each write goes to a temporary file first. Just before that file replaces the store, the leader checks that it renewed the lease recently enough that no other replica can have taken it. So a paused replica that wakes up stops instead of overwriting its successor's state. What remains is a pause between that check and the rename that follows it immediately; opening the store closes most of that gap too, by deleting the temporary files of earlier leaders. The server's Role allows it to read and update that one Lease by name.

## Tools: what the server can look at

talam-server can call read-only tools that the agent serves over the connection the agent opened ([tools](../components/agent/tools.md)). They are what the server, and an LLM working for it, can see of a cluster beyond the findings.

- **The cluster's owner decides**, in `TalamAgent.spec.tools`: whether tools run at all, in which namespaces, how many calls a minute, and whether the LLM may choose any (off by default).
- **The agent enforces it** on every call: those settings, the incident's namespaces, and that the namespace appears in the agent's own last findings report. It caps concurrency, time and size, and logs each call.
- **Built-in tools return selected fields**, never whole objects, Secrets, environment variables or annotations.
- **A compromised server** can still make any call these settings allow: name any incident, and claim that code chose a call the LLM chose. `namespaces`, `callsPerMinute` and the findings check hold regardless. The 3 calls per incident are the server's own limit, for a misled LLM.
- **Prompt injection.** Whoever can create a resource controls some of the text a tool returns. The prompts mark it as data. If it still steers the LLM, the LLM can reach only what is above, and a person approves every fix.
- **`MCPServer` tools run with their own credentials**, so the agent's read-only role doesn't limit them; the list in `spec.tools` does. Calls without a `namespace` argument are refused unless `allowUnscopedCalls` is set, and always if `spec.tools.namespaces` is. The agent can't see other ways a tool may reach a namespace, such as a query language. Creating an `MCPServer` is an administrator's action. Its Secret must be named `talam-mcp-*`, so one can't be used to send the agent's token or a TLS key to an endpoint. The operator mounts that Secret; neither it nor the agent can read Secrets through the API.

## What talam-server fetches from the internet

Besides the LLM provider, talam-server reads four public lists over HTTPS, from `api.github.com`, `raw.githubusercontent.com`, `kubernetes.io` and `epss.empiricalsecurity.com` ([ADR-0013](../decisions/0013-vulnerability-watch.md), [ADR-0017](../decisions/0017-more-vulnerability-sources.md)). It downloads whole lists and compares them itself, so the requests say nothing about your clusters beyond the server's address and talam's version. `-advisories=false` turns this off, and the addresses can point at a mirror.

What the lists say is untrusted: talam keeps only the fields it parses, limits their size, shows them as text, and doesn't send them to the LLM. Someone who can change those sources, or your mirror, can make talam miss or invent a vulnerability; they can't change anything in a cluster.

The agent reports the image tags of mesh components for this, to talam-server only.

## Traffic counts

If the cluster's owner sets `TalamAgent.spec.telemetry.enabled`, the agent reads request counters from the mesh's proxies and sends talam-server who called whom, with counts ([ADR-0015](../decisions/0015-traffic-watch.md)). It never sends paths, headers, bodies or client addresses, but the map itself, and the names of outside hosts, are sensitive: anyone with the `viewer` role for the cluster can read the events made from it.

The agent opens these connections itself, over plain HTTP, to pod addresses that Kubernetes reports. It follows no redirect, limits time and size, and believes a proxy only about its own pod. The events are evidence for a person, not proof: an intruder who knows the rules can stay under them.

### Known bad addresses

If you add your own ThreatFox key, talam-server downloads ThreatFox's whole list from `threatfox-api.abuse.ch` and compares the outside calls with it itself ([ADR-0018](../decisions/0018-known-bad-addresses.md)). No address your clusters call is sent.

- **The key** is in the `talam-threatfox` Secret, mounted read-only. ThreatFox wants it inside the web address, so talam follows no redirect, sends it only over TLS, and leaves it out of errors, the log, the store and the API.
- **The list is untrusted.** Its size is limited, only a few fields are kept, and they are shown as text. Someone who can change it can cause a false alert or hide a match, nothing more.
- With the optional Istio label, the addresses behind outside calls also leave the cluster, to talam-server only.

## The blast-radius report

The agent reports what each workload could reach if it were taken over ([ADR-0014](../decisions/0014-blast-radius.md)): workload and ServiceAccount names, how they are exposed, and the names of the policies that decide. It reads NetworkPolicies for this, and whether a Kubernetes API token is mounted, never the token. IP addresses of pods stay in the cluster.

This is a useful map for an attacker too. It is stored on talam-server's volume, and any principal with the `viewer` role for a cluster can read it, so give that role only to people who may know the cluster's weak spots. It isn't sent to the LLM. A violation of one of its policy checks is, like any other incident, if the policy sets `raiseIncident`.

## Evidence redaction

Collectors strip `Secret` contents and header/payload bodies before evidence ever reaches the [`Finding.RawEvidence`](finding-and-incident.md#finding) field — only config shape and metadata are eligible to leave the cluster, and only config shape and metadata are what the LLM gateway ever sees. For a VirtualService's match conditions, that is the kind of condition and the name of the header, query parameter or label, never the value it is compared with.

## Approval audit trail

Every [`RemediationProposal`](remediation-flow.md), who approved it, who claimed it, and the outcome reported by whatever external system applied it are retained in the server's history store — remediation is always attributable to a person and a system, not just to "talam." Since talam never executes the apply itself ([ADR-0007](../decisions/0007-agent-never-applies-remediation.md)), a second boundary applies here too: talam's audit trail covers everything up to and including approval and the reported outcome, not the mechanics of the apply itself — that's the subscribing system's own audit responsibility.

## Policies audit, never enforce

A `TalamPolicy` adds no permission anywhere. The agent evaluates policies with the same read-only RBAC its analyzers use (plus `get`/`list`/`watch` on namespaces, for namespace scoping) and reports the result. It never blocks, admits or changes a resource ([ADR-0011](../decisions/0011-mesh-policies-and-compliance.md)). Policy incidents are derived on the server from its own copy of the policy set, so an agent can't choose which violations get escalated, and a findings report can't create or close a policy incident.

## Console: displayed data is untrusted

Resource names from clusters, MCP tool results, LLM output and typed reasons all reach the console, and any of them can be written by someone other than the viewer. The console builds the page with `textContent` only, a test forbids HTML-parsing APIs in its code, and it is served with a Content-Security-Policy that allows no inline script or style, no third-party loads and no framing ([ADR-0012](../decisions/0012-fleet-console-and-investigation-trace.md)). Injected markup is shown as text and could not run even if it reached the page.

The investigation trace stores and serves the prompts and tool results behind each incident. Anything a tool returns, including the tools of a registered `MCPServer`, ends up in the store and the console. Anyone with the `viewer` role for a cluster can read its traces.

## Alerts

Alerts are the one thing talam-server sends about your clusters to somewhere other than the LLM provider ([ADR-0016](../decisions/0016-alerts.md)). Nothing is sent until an administrator adds a destination to the `talam-alerts` Secret.

- **What leaves.** The kind and severity of a problem, the rule or CVE, the names of the cluster and resource, and for unusual traffic and known bad addresses up to 5 of the addresses called. With `hideNames` only the kind, severity, rule, CVE and the release to upgrade to, times, and a link with an incident number. Never evidence, configuration or LLM text.
- **Credentials.** A Slack address, a PagerDuty key and a mail password are all in that Secret, mounted read-only. The console, the REST API and the log never show them, not even in an error. Whoever can edit the Secret decides where alerts go.
- **Encrypted only.** HTTPS or SMTP over TLS, with the certificate checked. Redirects aren't followed.
- **Text from a cluster is untrusted.** Whoever controls a workload chooses some of the names in an alert. Control characters are removed, and a name can't mention people in Slack or hide a link behind other text. Addresses that a workload called aren't clickable in Slack and email.
- **A webhook receiver can check the sender** if the destination has a `secret`: each request is signed.
