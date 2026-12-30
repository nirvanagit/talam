# Changelog

_Read this page on the [talam website](https://nirvanagit.github.io/talam/docs/changelog/)._

All notable changes to talam are documented here. This project follows [semantic versioning](https://semver.org/).

## [Unreleased]

## [v0.4.0] — 2026-12-30

**From an alert to its cause, and from an incident to a report you can pass on.** Your monitoring can now ask talam why an alert fired, every incident has an RCA report, and the LLM can run in your own cloud account.

Still a preview: there is no single sign-on, rate limiting, backup or retention yet.

**Not tried with the real services yet,** only with stand-ins on a test cluster: Amazon Bedrock, Google Vertex AI and Azure; Slack and PagerDuty; Grafana as a sender of alerts. Real Prometheus and Alertmanager were used, but no real LLM has judged an alert yet. If something doesn't work, please [open an issue](https://github.com/nirvanagit/talam/issues).

### Upgrade from v0.3.0

**1. Check for a leftover `baseURL`** in a `ModelBinding` with `provider: anthropic`. It was ignored. From now on the key from `apiKeySecretRef` and the evidence go to that address, and without an `apiKeySecretRef` the `ModelBinding` is refused.

```bash
kubectl -n talam-system get modelbinding default -o jsonpath='{.spec.provider} {.spec.baseURL}'
```

If this prints `anthropic` and an address, remove `baseURL`, unless you want that address. With `openai-compatible`, keep it.

**2. Apply this release's `talam-crds.yaml`, then its `talam-install.yaml`.** Incidents, decisions, history and credentials are kept, and nothing needs new credentials. Agents restart with the new version by themselves, unless `spec.agentImage` is set. If you apply the files one by one, apply the operator's new `ClusterRole` before its new image.

**3. Make your own changes to talam-server again.** As in every upgrade, `talam-install.yaml` puts back talam's `args` and `replicas`, and the Secret names in the `talam-server` Role. On a cluster that only runs an agent, delete the `talam-server` Deployment again.

**4. Install this release's `talamctl`.** The old one can't create an `alerter` token or a report.

- **On without any setting:** the RCA report. **Off until you turn them on:** diagnoses of alerts, and the new LLM providers.
- **To go back to v0.3.0,** first change the `ModelBinding` if it uses something new. v0.3.0 doesn't know `amazon-bedrock` and `google-vertex`, and falls back to Anthropic if talam-server has an `ANTHROPIC_API_KEY`. With `provider: anthropic` it ignores `baseURL`, so the evidence and the key would go to Anthropic. Then apply v0.3.0's two files again. Incidents and decisions are kept, diagnoses are lost, and tokens with the role `alerter` are refused.
- **From an older version:** you can go straight to this one. Read the upgrade notes of [v0.3.0](#v030--2026-12-30) too. From v0.1.0, follow [the upgrade steps](install.md#upgrade-from-v010).

### Added

- **Use the LLM through your own cloud** ([guide](llm-providers.md), [ADR-0022](decisions/0022-managed-llm-services.md)). The `ModelBinding` has two new providers, `amazon-bedrock` and `google-vertex`. With an IAM role on EKS or Workload Identity on GKE, no key is stored at all; a Bedrock API key or a Google service account key works too. Claude in Microsoft Foundry works with `provider: anthropic` and a `baseURL`. One Secret can hold a key for each provider.
- **talam looks for the cause of alerts from your monitoring.** Let Prometheus Alertmanager or Grafana call `POST /v1/diagnoses` when an alert fires. talam compares it with the problems it found in that cluster, asks the LLM whether one of them explains the alert, and shows the result on the new **Diagnoses** page. It is off until you create a token with the new role `alerter`, which can send alerts and nothing else. When a problem matches, the LLM also sees the alert's labels and annotations. Alerts use at most half of the daily LLM limit ([guide](incoming-alerts.md), [ADR-0020](decisions/0020-diagnose-incoming-alerts.md)).
- **An RCA report for each incident, on one page to pass on.** Click **RCA report** on an incident, or run `talamctl report <incident-id>`. It says what happened and for how long, why, which fix was applied, and how to prevent it, and leaves room for what only your team knows. Download it as a page or as Markdown, or print it. It needs no LLM call ([guide](user-guide.md#share-an-rca-report), [ADR-0021](decisions/0021-incident-report.md)).
- **The documentation is on the [website](https://nirvanagit.github.io/talam/docs/),** in the same design, with a menu and on small screens too. New there: a [REST API and metrics reference](api/rest-api.md). Links in the install files and in the operator's messages now lead to the website.

### Changed

- **`baseURL` now has an effect with `provider: anthropic`.** It was ignored. If your `ModelBinding` has one, remove it, unless it is the address you want. With it, `apiKeySecretRef` is required, so that the server's `ANTHROPIC_API_KEY` isn't sent there.
- **talam no longer follows a redirect from an LLM provider,** which could send the evidence and the key to another host. If your `baseURL` redirects, for example from `http` to `https`, set the final address.
- **Agents run an exact build.** `talam-install.yaml` now gives the operator the agent's image with its digest, as it already did for the operator and the server. Until now the agent was started by its version tag. **If you change the operator's image yourself,** for a new version or your own registry, change `-agent-image` in its Deployment too, or agents stay on the old one. A `spec.agentImage` still wins.
- **The agent no longer uses Kubernetes' deprecated `Endpoints` API.** It finds the API server's address, for the blast radius, in `EndpointSlice` objects. Its permission to read `endpoints` is replaced by one for `endpointslices`. An older agent kept with `spec.agentImage` shows "unknown" for access to the Kubernetes API until it is upgraded.

### Deprecated

- **Four `TalamAgent` fields that never did anything are gone from the docs and will be removed with the next version of the API:** `analyzers`, `upgradePolicy`, `meshBackend` and `scanInterval`. Files that still have them apply as before. If one is set to something else than its old default, `status.message` now says that it is ignored.

## [v0.3.0] — 2026-12-30

**Know about an attack sooner, and see how far it could get.** talam now shows what each workload could reach if it were taken over, records unusual traffic, lists the Kubernetes vulnerabilities your clusters have, and sends urgent problems to Slack, PagerDuty, email or a webhook. It also limits how often it calls the LLM.

Still a preview: there is no single sign-on, rate limiting, backup or retention yet.

### Upgrade from v0.2.1

Apply this release's `talam-crds.yaml`, then its `talam-install.yaml`. That also gives the operator and agents the new read permissions (`nodes` and `networkpolicies`). Agents restart with the new version by themselves, unless `spec.agentImage` is set. Incidents, decisions, history and credentials are kept, and nothing needs new credentials.

- **On without any setting:** the Blast radius page, and the check for Kubernetes vulnerabilities. For the second, talam-server also calls `kubernetes.io` and `epss.empiricalsecurity.com`. It sends nothing about your clusters.
- **At most 100 LLM calls a day,** for all clusters together. An incident needs 2, or up to 5 with follow-ups, so a large fleet may need [a higher limit](cost-and-schedules.md#set-a-limit).
- **Off until you turn them on:** alerts, the traffic watch, ThreatFox and schedules.
- **Four new policy checks** arrive only if you apply the new `baseline-policies.yaml`. The four open no incidents. The file also holds the three older policies: applying it overwrites your changes to them, and `mtls-strict` does open incidents.
- **To go back to v0.2.1,** first remove `spec.scan` from each `TalamAgent`, and delete the four new policies if you applied them, because v0.2.1 reports them as `Error`: `kubectl -n talam-system delete talampolicy authz-no-allow-all proxy-no-bypass egress-restricted metadata-blocked`. Then apply v0.2.1's two files again. Incidents and decisions are kept. The traffic watch's data, the day's count of LLM calls and the record of sent alerts are lost, so close open PagerDuty alerts by hand. v0.2.1 has no limit and asks the LLM about every waiting incident.
- **From v0.2.0 or v0.1.0:** you can go straight to this version. From v0.1.0, follow [the upgrade steps](install.md#upgrade-from-v010).
### Changed

- **talam-server makes at most 100 LLM calls a day** ([guide](cost-and-schedules.md), [ADR-0019](decisions/0019-llm-limits-and-schedules.md)). Until now nothing limited the total. Set `spec.callsPerDay` in the `ModelBinding` to change it; with many clusters you may need more. Incidents over the limit are still shown at once, and explained the next day. Until talam-server has read the `ModelBinding`, or found that there is none, it now asks the LLM nothing; if it may not read `ModelBinding` objects, that means never.
- **An incident that returns with the same evidence keeps its explanation** instead of costing another LLM call.

### Added

- **A user guide with pictures** ([guide](user-guide.md)), two [walkthroughs](walkthroughs.md) to follow on a local cluster, and a [configuration reference](configuration.md) with every setting, policy check and analyzer.
- **Explanations at set times** ([guide](cost-and-schedules.md#ask-the-llm-on-a-schedule)). With `spec.schedule` in the `ModelBinding`, such as `"0 6 * * *"`, talam asks the LLM about all new incidents together. The console shows today's calls, how many incidents wait and the next run; three new metrics do too.
- **Scans and downloads at set times.** `spec.scan.schedule` in a `TalamAgent`, and talam-server's `-advisories-schedule` and `-threatfox-schedule`, take an interval or a cron expression. The defaults stay as they were: scans every 30 seconds, downloads every 6 hours. `scanInterval` is deprecated; it never had an effect.
- **Before you set a scan schedule,** upgrade the server, or it shows that cluster as out of date. The agent must be new too: if `spec.agentImage` names an older one, it doesn't start with a schedule.
- **Calls to addresses that attackers use** ([setup](threatfox.md), [ADR-0018](decisions/0018-known-bad-addresses.md)). Give talam-server your own [ThreatFox](https://threatfox.abuse.ch) key, and it compares every outside call it knows of with ThreatFox's list of malware addresses. A match shows on the Security page, and one listed as an attacker's own with at least 75% confidence is an alert. The list is downloaded whole; no address is sent, and nothing is blocked. Off by default. It needs the traffic watch below, and an optional Istio setting lets it check encrypted calls too. To use it, apply the new `talam-install.yaml`, which mounts the `talam-threatfox` Secret. Alert destinations have a new setting for it, `threats`, on by default.
- **Kubernetes' own vulnerabilities, and how likely an attack is** ([ADR-0017](decisions/0017-more-vulnerability-sources.md)). The Security page now also shows which clusters run a version of Kubernetes, a node or ingress-nginx that the Kubernetes project's CVE feed lists. Next to every vulnerability is its [EPSS](https://www.first.org/epss/) score: FIRST's estimate of the chance that someone, somewhere, attacks it in the next 30 days. Kubernetes CVEs on CISA's exploited list send the same alert as Istio's.
- **To turn those sources off,** start talam-server with `-advisories-kubernetes-url=` and `-advisories-epss-url=`, with nothing after the `=`. Of a node, the agent reports only the version.
- **Alerts in Slack, PagerDuty and email, or through a webhook** ([setup](alerts.md), [ADR-0016](decisions/0016-alerts.md)). Add a destination to the new `talam-alerts` Secret, and talam-server tells it about critical incidents and about Istio versions with a vulnerability that attackers are known to use. Each problem is one alert, with another when it is over. Failed deliveries are retried, and the console's new Alerts page shows whether each destination works. Off by default. To use it, apply the new `talam-install.yaml`, which mounts the Secret.
- **Unusual traffic on the Security page** ([ADR-0015](decisions/0015-traffic-watch.md)). Set `spec.telemetry.enabled: true` in a `TalamAgent`, and its agent reads Envoy's request counters every minute. After learning a cluster's normal calls for 7 days, talam-server records workloads that call something new, reach a new outside address or send unencrypted calls. Bursts of refused or not-found requests are recorded from the start. Also at `GET /v1/security/events` and in `/metrics`. Off by default; nothing is blocked and no incident is opened. To use it, apply the new `TalamAgent` CRD and upgrade the operator, the agent and the server.
- **Blast radius page: if a workload is taken over, what can it reach?** ([ADR-0014](decisions/0014-blast-radius.md)). For each workload: which others it can call, whether it can connect to the internet, to the cloud's metadata address and to the Kubernetes API, and which policy decides. It assumes an attacker who can skip the pod's own sidecar. Also at `GET /v1/blast-radius`. It reports only: it opens no incident and changes nothing.
- **Four policy checks** ([catalog](api/policy-catalog.md)), in `deploy/policies/baseline.yaml`: `network.egress.restricted`, `network.metadata.blocked`, `istio.proxy.no-bypass` and `istio.authz.no-allow-all`.
- **A lab that checks the report against real traffic**: `deploy/blast-radius/lab.yaml` and `scripts/blast-radius-lab.py`.
- **If you apply the files one by one,** apply the operator's new `ClusterRole` before its new image. Until the agent has the permission, the page shows "unknown" and the two `network.*` checks report `Error`. Server and agents can be upgraded in either order.

### Fixed

- **Better proposed fixes.** On the scenario lab with claude-sonnet-5, all 6 patches were right where a patch was possible (3 of 6 in v0.2.0), and the LLM proposed none in all 27 cases where that is right (22 of 27). Explanations stay at 31 of 33. The lab is small and its faults are known to the prompts, so check every patch. The next two entries are the reason.
- **The LLM is told which resources it may patch.** It sometimes proposed a fix for a resource that talam only mentions, such as a DestinationRule that isn't exported. talam refused those patches.
- **`missing-subset` says whether the subset is defined anywhere (`subsetDefinedElsewhere`), and which route takes over if the broken one is removed (`fallbackRoute`).** The LLM is told to propose removing the broken route only if no DestinationRule for the host defines the subset and such a route exists.

### Known limitations

- `TalamAgent` accepts `spec.analyzers`, `spec.upgradePolicy`, `spec.meshBackend` and `spec.scanInterval`, but they have no effect yet, as in earlier versions: every analyzer runs, the agent follows the operator's version, and the mesh is always Istio.

## [v0.2.1] — 2026-12-29

A privacy fix. Upgrade if you run talam-server without an LLM key.

### Fixed

- **Without an API key, talam-server no longer calls Anthropic.** v0.1.0 and v0.2.0 sent each new incident's evidence, including resource names and settings, without a key. Anthropic refused the request, but the evidence had left your network.
- Spaces and newlines around an API key are ignored. A key stored with a trailing newline failed on every call.
- An incident reported just as talam-server starts is no longer explained twice.
- **Install guide:** all commands can be pasted into zsh (step 1 hung, and step 2 lost the cluster's name), the connection check no longer runs before its port-forward is ready, and step 3 says that failed explanations are retried.

To upgrade from v0.2.0, apply this release's `talam-crds.yaml`, then its `talam-install.yaml`. The CRDs, the credentials and the stored data don't change.

## [v0.2.0] — 2026-12-29

**Secure connections, and more to find.** The REST API, the console and agent connections are encrypted and need a token. Incidents live on the server, a second server can stand by, and the server can look at any cluster through its agent. Seven new analyzers cover common production failures, and the console shows which clusters run an Istio version with a published vulnerability.

**This release breaks v0.1.0 setups.** Agents need new credentials, the REST API and console need HTTPS and a token, and `MeshDiagnostics` is now `TalamAgent`. Follow [Upgrade from v0.1.0](install.md#upgrade-from-v010); incidents and proposals are kept.

Still a preview: there is no single sign-on, rate limiting, backup or retention yet.

### Changed — Breaking

The design is in [ADR-0010](decisions/0010-telltale-agent-server-protocol.md).

- **The REST API and console need HTTPS and a token.** Port 8443 no longer accepts plain HTTP. Create principals with `talamctl auth token` in the `talam-api-tokens` Secret; without it nobody has access. Requests that send `decidedBy` or `appliedBy` get `400`, because those names now come from the token.
- **`MeshDiagnostics` is renamed to `TalamAgent`**, without `spec.serverEndpoint`. Create a `TalamAgent` with the same name and the operator takes over the running agent.
- **`MeshIncident` and `MeshResolution` are removed**, with the agent's sync loops. A system that watched `MeshResolution` now [claims approved proposals over the REST API](concepts/remediation-flow.md#hand-off-to-the-system-that-applies-the-fix) and reports the outcome there.
- **`talamctl`**: `approve` and `reject` no longer take a name. `-server` must be an `https://` URL. Set `-token-file` and `-ca-file`, or `TALAM_TOKEN_FILE` and `TALAM_CA_FILE`.
- **Flags.** Server: new `-tls-dir` (a separate certificate for REST and the console; default: the Telltale one), `-api-tokens-dir`, `-health-addr`, `-leader-elect` and `-leader-elect-namespace`. `/healthz` moved to port 8081. Agent: `-server`, `-namespace`, `-sync-interval` and `-reconcile-interval` are gone; new `-talamagent`, `-tools`, `-tools-*` and `-mcp-*`, which the operator sets.
- **Decisions and outcomes must be explicit.** `POST …/decision` without `approve` and `POST …/outcome` without `success` get `400`. Before, a missing field meant "reject" or "failed".
- **Other REST changes.** Any unknown field in a request body gets `400`. A successful `POST …/outcome` returns `204`, not `200`. Only the principal that reported an outcome can correct it; anyone else gets `409`. A decision on an unknown proposal returns `404`, not `409`. Proposals have a new state, `InProgress`.
- **talam-server needs the Kubernetes API server.** It exits if it can't renew its lease for 10 seconds, even as the only replica, and serves again once the API server is back. A single-replica install can opt out with `-leader-elect=false`; see [install](install.md#7-optional-a-standby-server).
- **`talam-mesh-mcp` is gone.** The agent serves its tools. Delete the old deployment when you upgrade; there is no `mesh-mcp` image any more.
- **`MCPServer` belongs to the agent's cluster and namespace** and is read by the agent. `spec.toolset` is removed; `spec.tools` lists the tools to expose, and without it none is. Its Secret's name must start with `talam-mcp-`.
- **RBAC.** The agent's Role in `talam-system` no longer covers `MeshIncident` and `MeshResolution`; it now reads `MCPServer` objects and updates their status. The agent can also update the status of its own `TalamAgent`. The server can create Leases and update its own, and no longer reads `MCPServer`.

Agents talk to talam-server over **Telltale**: one gRPC stream that the agent opens, encrypted with TLS 1.3 and authenticated with a per-cluster token. Agents from v0.1.0 can't report to this server, and agents from this release can't report to a v0.1.0 server.

- **Removed REST endpoints:** `POST /v1/findings`, `GET /v1/policysets/{cluster}` and `POST /v1/compliance`. Findings, policy sets and compliance reports travel only over Telltale, on a new port, **9443** (`tls-telltale` on the `talam-server` Service).
- **`TalamAgent.spec.telltale` is required**: `address` (host:port of the server's Telltale port) and `credentialsSecret` (a Secret in `talam-system` holding `token` and `ca.crt`), plus an optional `serverName`. The operator refuses a `TalamAgent` without them, sets `status.message`, and leaves the existing agent Deployment untouched.
- **talam-server needs two Secrets:** `talam-server-tls` (its certificate) and `talam-agent-tokens` (one key per cluster, holding the SHA-256 hash of that cluster's token; never the token itself). Without the first nothing can connect; without the second the server refuses every agent.
- **The cluster's identity is its token.** The server ignores the cluster name the agent was configured with and logs a warning when they differ. A token can't report as another cluster.
- **`pkg/api`:** `ReportRequest` and `ReportResponse` are removed. `ClusterStatus` and `Nack` are added.
- **Agent flags:** `-telltale-address` (required), `-telltale-credentials`, `-telltale-server-name`. **Server flags:** `-telltale-addr`, `-telltale-tls-dir`, `-agent-tokens-dir`, `-telltale-max-stream-age`. The operator sets the agent flags from `spec.telltale`.
- **talam-server reads one Secret by name:** `talam-llm-credentials`. Before, its Role could read every Secret in `talam-system`, which would now include a co-located agent's plaintext token. If your `ModelBinding` names another Secret, add it to the Role's `resourceNames`.
- **Agent pods** run as a non-root user (65532), with a read-only root filesystem and every capability dropped. The talam-server container also has a read-only root filesystem and drops every capability.

### Added: connections, access and the server

- **Tools over Telltale.** talam-server looks at an incident's cluster through read-only MCP tools the agent serves, so explanations use live state in every cluster, not only the server's own. Eight tools return selected fields of Istio resources, Services and pods. The agent enforces `TalamAgent.spec.tools` (namespaces, calls per minute) and logs every call. See [the agent's tools](components/agent/tools.md).
- **LLM follow-up calls, off by default.** With `spec.tools.llmFollowUps: true`, the LLM may choose up to 3 more tool calls per incident before it explains it. The trace shows each request before it is sent.
- The fix is now proposed from the same evidence as the explanation, and prompts mark text from the cluster as data.
- **Roles and cluster scope** for the REST API and console: `viewer`, `approver` and `applier`, each limited to a list of clusters. The console has a sign-in page and sessions that end with the token behind them. `GET /v1/whoami` shows who a token is.
- **Claims.** A system claims an approved proposal for a limited time before applying it (`POST /v1/proposals/{id}/claim`, `talamctl claim`), so two workers don't apply the same fix, even when they share a token. `talamctl outcome` reports the result. The trace records both, including an outcome that is refused because the claim had passed to someone else.
- **A standby server.** Replicas elect a leader; a second one takes over in about a second on a clean shutdown and within about 20 seconds after a crash. See [install](install.md#7-optional-a-standby-server).
- **`TalamAgent` status conditions** `Connected`, `Superseded` and `ReportsAccepted` show in `kubectl` why a cluster isn't reporting.
- **Metrics** on port 8081 (`/metrics`), with `/healthz` and `/readyz`.
- The server's store survives a node power failure: every write is synced to disk before it is acknowledged.
- **Telltale** (`api/telltale/v1/telltale.proto`, generated code committed, `make proto` to regenerate, checked in CI by `make proto-check`):
  - Every report is acknowledged (ACK) or refused with a reason (NACK).
  - The server applies an unchanged report only once, including after a restart, and resolves an incident only when the analyzer that raised it ran.
  - One agent per cluster: a newer stream supersedes an older one, and the superseded agent waits 5 minutes before trying again.
  - Tokens can be rotated with no downtime (two per cluster), and a revoked token ends its stream once the kubelet has updated the mounted Secret (up to about two minutes), or at once if you restart talam-server.
  - Streams end after at most 30 minutes, and on shutdown the server says Goodbye.
  - Agents reconnect with jittered exponential backoff.
  - Policy sets are pushed to agents as soon as they change.
- **`talamctl telltale`** `ca`, `server-cert`, `token`, `hash` and `ping` create credentials and check a cluster's connection from outside it. `talamctl clusters` and **`GET /v1/clusters`** show each cluster's agent: connected, or stale since when, agent version, checks, and the last refused report.
- **Certificate expiry:** talam-server logs when its Telltale certificate expires, warns every hour in the last 30 days, and shows `telltaleCertNotAfter` in `GET /v1/stats`.
- `make proto-breaking` (in CI) refuses an incompatible change to `telltale.proto`. `ResourceRef` has an API `group`, so a Gateway API `Gateway` and an Istio `Gateway` can't share an incident.
- `make deploy` creates the Telltale credentials for the local kind cluster once (`scripts/telltale-credentials.sh`) and keeps them on later runs.

### Added: LLM accuracy

- **The LLM gets facts it used to guess.** `missing-subset` and `dangling-host` say which routes are broken, which requests take them (the header or path they match on, never its value) and where the route is in the VirtualService, so a patch can name it. `missing-subset` also lists the DestinationRules these clients don't get and why, and calls the clients `clientsWithThisRoute` instead of `affectedClients`. `deny-all-shadow` says which rule has no conditions.
- **Notes on Istio's behavior** for each analyzer are part of the prompt, for example that no ALLOW policy can override a matching DENY.
- `get_virtual_service` returns which conditions a route matches on, without their values, instead of only counting them.
- **`talam-eval`** scores the LLM's explanations and fixes on the scenario lab, without a cluster. See [Measure the LLM's accuracy](contribute.md#measure-the-llms-accuracy).

### Added: vulnerability watch

- **Security page: which clusters run an Istio version with a published vulnerability** ([ADR-0013](decisions/0013-vulnerability-watch.md)). Agents report the versions of the control plane, sidecars, gateways and ztunnel. talam-server reads Istio's security bulletins and CISA's known exploited vulnerabilities every 6 hours and compares them. The console shows the bulletins, the first release none of them lists, and the workloads that still run the old version. Also at `GET /v1/security` and in `/metrics`. It reports only: it opens no incident and changes nothing.
- **Upgrade notes.** talam-server now makes outbound HTTPS calls to `api.github.com` and `raw.githubusercontent.com`; nothing about your clusters is sent. Turn it off with `-advisories=false`, or use a mirror. Server and agents can be upgraded in either order; a cluster shows "not reported" until its agent is upgraded.

### Added: analyzers

- **Seven analyzers for common production failures** ([catalog](api/analyzer-catalog.md)):
  - `istio.virtualservice.missing-subset`: a route names a subset the DestinationRule in effect doesn't define (503 `NC`). It picks that rule the way istiod does, including `exportTo`, `workloadSelector`, wildcard hosts and merging. For a VirtualService bound to gateways, it evaluates the gateway pods.
  - `istio.virtualservice.host-conflict`: a second VirtualService for the same host in the same namespace, which Istio silently ignores.
  - `istio.peerauth.mtls-mismatch`: a DestinationRule disables or replaces Istio mTLS toward STRICT workloads (connection resets).
  - `istio.authz.deny-all-shadow`: a DENY policy with an empty rule overrides ALLOW policies (403).
  - `istio.authz.http-rule-on-tcp`: an AuthorizationPolicy rule with HTTP attributes applies to a port Istio proxies as TCP. A DENY rule then refuses more connections than intended, and an ALLOW rule never matches.
  - `istio.sidecar.injection-skew`: pods in an injection-enabled namespace running without a proxy.
  - `istio.service.no-ready-endpoints`: a Service or routed subset whose pods exist but none has been ready for 10 minutes, including pods stuck Pending (503 `UH`, "no healthy upstream").
- **Fewer false incidents from the v0.1.0 analyzers.** `orphaned-subset` and `unbound-selector` count pods that are starting as live, so a rollout no longer opens and then resolves an incident. `dangling-host` no longer reports VirtualServices that Istio ignores.
- **Scenario lab** (`deploy/scenarios`, `make scenarios`): each misconfiguration on a live kind cluster next to a healthy namespace, showing what a client actually gets.

### Fixed

- **A failed LLM call is tried again.** Before, an incident whose explanation failed kept the error until it resolved and came back, even after you added a working key. talam now retries up to 4 times over about 80 minutes, and at once when the ModelBinding or its key changes. See [retries](cost-and-schedules.md#when-an-llm-call-fails).
- **A reply from the LLM that was cut off is no longer used.** It could be stored as if it were a whole explanation. Replies may now be up to 8,192 tokens, because current models spend part of that on thinking.
- **`mtls-mismatch` sees a `tls` setting without a mode.** Istio reads that as DISABLE; talam read it as not set.
- **`missing-subset` finds the DestinationRules of external hosts.** Istio also looks for them in the namespace of the host's ServiceEntry, so talam reported subsets as missing that weren't.
- **The LLM sees only the latest scan's findings.** It used to get an incident's older findings too, and when an incident came back, only those. The proposed patch was also pinned to the resource's oldest known version, so the API server refused it.

### Known limitations

- `TalamAgent.spec.scanInterval` has no effect, as in v0.1.0: every agent scans every 30 seconds.
- An incident that comes back gets no new proposal if it already has one that wasn't rejected and didn't fail. The old patch is then refused if the resource has changed.

## [v0.1.0] — 2026-12-28

**First tagged release, a preview.** It's the first version with published images, an install bundle and a license. The entry further down titled "Untagged development build" describes earlier work that was never tagged or published. The "Breaking" items below are relative to that build and matter only if you ran it from source.

**Use it on a trusted network only.** The REST API and console have no authentication yet (planned in [ADR-0010](decisions/0010-telltale-agent-server-protocol.md)), and the investigation trace stores LLM prompts and MCP tool results.

### Release

- **License:** Apache-2.0.
- **Images:** `ghcr.io/nirvanagit/talam-{agent,server,operator,mesh-mcp}:v0.1.0`, for linux/amd64 and linux/arm64.
- **Install bundle:** `talam-crds.yaml`, then `talam-install.yaml` (namespace, operator, server, mesh-mcp, with images pinned by digest), and `baseline-policies.yaml` on the GitHub release, plus `talamctl` for Linux and macOS, with SHA256 checksums. Images carry build provenance and an SBOM. See [install.md](install.md).
- **Versioned binaries:** every component logs its version at startup, and `talamctl version` prints it. A release operator deploys the agent image from the same release when `MeshDiagnostics` leaves `agentImage` unset.
- **CI:** pull requests and `main` run gofmt, vet, race-enabled tests, both architecture builds, the bundle render and image builds. Pushing a `v*` tag publishes the release.

### Changed — Breaking

- **talam-agent no longer applies remediation.** Per [ADR-0007](decisions/0007-agent-never-applies-remediation.md), `Applier` is removed and the agent's `ClusterRole` is now read-only against every mesh resource — no write verb on any Istio CRD, in any cluster. `MeshResolution` is now the artifact an **external system** (a GitOps controller, an existing config pipeline, or a human via `kubectl`) subscribes to and acts on; talam only relays whatever outcome that system reports back onto the object.
  - `MeshResolutionSpec.triggered` renamed to `spec.approved` — same population (mirrors a human's dashboard decision), now purely advisory: talam-agent never reads it.
  - `MeshResolutionStatus.performed` removed; replaced by `status.outcome` (`"Applied"` | `"Failed"`, written externally) and `status.appliedBy`.
  - `MeshResolutionStatus.dryRunDiff` removed — talam's dry-run validation required the same RBAC write verb this change removes, so it no longer exists; a consuming system does its own pre-apply validation.
  - `MeshIncidentStatus.complete` now derives from `status.outcome` being non-empty across referenced resolutions, instead of `status.performed`.
- If no external system is subscribed to `MeshResolution` in a cluster, the escape hatch is a direct `kubectl patch` against the resolution's `status` subresource after applying the change by hand — see [Getting Started, step 4](getting-started.md#4-apply-it-yourself-then-report-back).

### Changed

- **Outcome relay.** `status.outcomeReported` (bool) is replaced by `status.reportedOutcome`, the value actually relayed, so a corrected outcome (Failed, then Applied) is relayed again. A permanent refusal from talam-server is recorded in `status.relayError` and not retried until the outcome changes; transient failures back off from 5 seconds to 5 minutes.
- **Unapproved applies are recorded, not refused.** An outcome reported on a Pending or Rejected proposal is stored with `unapprovedApply: true` instead of returning 409. A later outcome replaces an earlier one. An unknown proposal returns 404.
- **Patches enforce their `resourceVersion` pin.** Every proposed patch starts with a JSON Patch `test` op on `/metadata/resourceVersion`, so applying it verbatim fails on a changed target or a second application.
- **Partial scans no longer close incidents.** Reports carry `failedAnalyzers`, and the server doesn't auto-resolve incidents raised by an analyzer that errored that scan.
- **Upgrading from the previous agent.** For any `MeshResolution` with no `status.outcome`, the new agent copies a terminal outcome already recorded on talam-server, so incidents don't flip back to incomplete. Leftover `spec.triggered`, `status.performed` and `status.dryRunDiff` fields are ignored.

  One case needs a manual step: a fix the old agent applied but hadn't yet reported to talam-server. The server has no outcome to copy, and after the upgrade the object's `phase` is re-synced from the server, which hides whether it was Applied or Failed. **Before upgrading**, list them with their phase:

  ```bash
  kubectl get meshresolutions -n talam-system -o json | jq -r \
    '.items[] | select(.status.performed == true and .status.outcomeReported != true) | "\(.metadata.name) \(.status.phase)"'
  ```

  After upgrading, report each one's outcome (`Applied` or `Failed`, as listed) with the status patch in [Getting Started, step 4](getting-started.md#4-apply-it-yourself-then-report-back).
- **`spec.approved` now reflects the human decision, not the proposal's state.** A proposal applied without approval reaches Applied or Failed but keeps `spec.approved: false`, and `spec.unapprovedApply: true` mirrors the server's audit flag into the cluster. A rejection's reason is kept in its own `rejectReason` field, so a later unapproved apply doesn't overwrite it.
- **The agent Deployment uses the `Recreate` strategy.** A rolling update briefly ran two agents for one cluster, each reporting the full state.

### Added

- **Mesh policies and compliance reports** ([ADR-0011](decisions/0011-mesh-policies-and-compliance.md)). Admins declare required controls as `TalamPolicy` objects on the server's cluster (CRD in `deploy/crds/talampolicy.yaml`, baseline set in `deploy/policies/baseline.yaml`, applied by `make deploy`). Each agent fetches the policies that select its cluster, evaluates them against its scan snapshot, and sends a compliance report. Three built-in checks: `istio.mtls.strict`, `istio.workload.in-mesh`, `istio.authz.default-deny` ([catalog](api/policy-catalog.md)). Exemptions require a reason, an approver and an expiry. With `raiseIncident`, violations become incidents. New endpoints: `GET /v1/policies`, `GET /v1/policysets/{cluster}`, `POST /v1/compliance`, `GET /v1/compliance`.
- **Investigation trace** ([ADR-0012](decisions/0012-fleet-console-and-investigation-trace.md)). Every incident records what the agent reported, each MCP call with its arguments and result, each LLM prompt and response (including responses talam rejected), and every decision and outcome. `GET /v1/incidents/{id}/trace`.
- **Console.** The dashboard is now a three-view console: incidents with their trace, proposals, and per-cluster compliance. Fixes applied without approval are flagged instead of shown as a plain "Applied".
- **Agent RBAC:** `get`/`list`/`watch` on `namespaces`, for policy namespace scoping. The collector now also reads PeerAuthentication and AuthorizationPolicy (already permitted) and pod container names (never images, env or args).
- **Server RBAC:** read access to `talampolicies`, and to `mcpservers`, which the server already polled but the manifest didn't grant.
- **Persistent server store.** talam-server keeps its state on a 1 GiB PersistentVolumeClaim (`talam-server-data`) instead of an `emptyDir`, so incidents, decisions and traces survive pod restarts. It uses the default StorageClass, and the Deployment now uses the `Recreate` strategy.
- **Upgrading:** apply `deploy/operator/rbac.yaml` and `deploy/server/rbac.yaml` before rolling out the new images. The operator can only grant the agent `namespaces` access once it holds that access itself. If the RBAC lags, nothing breaks: the analyzers keep scanning, policy checks report `Error` ("could not list namespaces") until the agent can read namespaces, and the server serves no policy set (503) until it can read `TalamPolicy` objects.

### Security

- **The dashboard could run markup from cluster or LLM content.** It inserted resource names, explanations and patches into the page as HTML. The console now never parses displayed data as HTML, a test forbids HTML-parsing APIs in its code, and it's served with a strict Content-Security-Policy (no inline script or style, no third-party loads, no framing).

### Fixed

- The agent's outcome-relay retry state no longer keeps entries for deleted `MeshResolution` objects.
- **Agent RBAC outlived its agent.** The ClusterRole and ClusterRoleBinding the operator creates for each `MeshDiagnostics` were never deleted, so a cluster-wide read grant survived uninstall. Every object the operator creates is now owned by its `MeshDiagnostics`, and Kubernetes garbage-collects them when it's deleted. Objects created by older operators gain an owner only where the operator updates them (the Deployment and Role, ClusterRole); [install.md](install.md#uninstall) shows how to remove the rest.
- `make deploy`, `make demo` and `make verify` now always target the kind cluster's context. Before, they applied to whatever cluster the current kubectl context pointed at.
- The server component doc described the store as Postgres. In v0.1 it's a JSON file.

### Proposed, not implemented

- [ADR-0010](decisions/0010-telltale-agent-server-protocol.md) (**Telltale**): the agent and server would talk over one agent-initiated gRPC connection with TLS and per-cluster tokens. `MeshIncident` and `MeshResolution` are removed (incident state lives only on the server), `MeshDiagnostics` is renamed `TalamAgent`, and `talam-mesh-mcp`'s tools move into the agent, which the server calls over the stream. Replaces ADR-0008, which is withdrawn.

## Untagged development build — 2026-09-17

Never tagged or published. Kept for history; entries above supersede it where they differ.

### Added

**Components:**
- **talam-operator** — Kubernetes controller for lifecycle management
- **talam-server** — REST API, LLM coordination, MCP registry, evidence enrichment
- **talam-agent** — Cluster-local CRD reconciler, proposal applier
- **talam-mesh-mcp** — Istio-introspection MCP server (DestinationRule, ServiceEntry, mTLS status)

**CRDs:**
- `MeshDiagnostics` — Cluster-scoped config (server endpoint, scan intervals, enabled analyzers)
- `MeshIncident` — Agent-owned, synced from server (findings + proposals)
- `MeshResolution` — Agent-owned, synced from server (remediation state + outcomes)
- `MCPServer` — Register MCP endpoints for deterministic evidence enrichment
- `ModelBinding` — Configure LLM provider/model per namespace (Kubernetes-native env var alternative)

**Analyzers (Istio):**
- `istio.destinationrule.orphaned-subset` — DestinationRule subset selector matches no pods with live endpoints
- `istio.virtualservice.dangling-host` — VirtualService routes to a host with no backing Service/ServiceEntry
- `istio.gateway.unbound-selector` — Gateway selector matches no ingress workload

The other five analyzers in the [catalog](api/analyzer-catalog.md) are designed but not implemented.

**Workflow:**
- Deterministic analyzer-first detection (no LLM guessing)
- LLM explains findings and proposes fixes (two API calls per incident)
- Human-in-the-loop approval before any apply
- Atomic, resourceVersion-gated patches (no clobber races)
- MCP-backed evidence enrichment (deterministic, server-side, pre-fetch)
- Full audit trail (incidents, resolutions, outcomes in CRDs)

**Documentation:**
- Architecture & design docs (markdown + ADRs)
- Object model design (all CRDs, relationships, interaction flows)
- Component READMEs (operator, agent, server, mesh-mcp)
- Analyzer interface specification
- Security model & trust boundaries
- Getting Started guide, Design System, Contributing guidelines

### Known Limitations

- Analyzers cover Istio only (mesh-agnostic interface defined, other meshes TBD)
- Manual approval required (no auto-apply policies yet)
- MCP evidence enrichment is Istio-specific
- No cluster federation (single cluster per agent)
- Agent↔server transport is plain HTTP with no authentication (fixed by [ADR-0010](decisions/0010-telltale-agent-server-protocol.md), not yet implemented)

### Breaking Changes

None (initial release).

### Security

- Agent never holds server credentials (one-way sync via bearer token)
- Server reads mesh state via read-only MCP
- All findings & resolutions stored in cluster CRDs (audit trail)
- Bearer token never logged (wrapped in HTTP roundtripper)
- RBAC scoped to minimal permissions per component

### Contributors

- nirvanagit (architecture, implementation)
- Anthropic Claude (design, documentation, code review)

---

## Roadmap (v0.2+)

- [ ] Analyzer support for Linkerd, Amazon Mesh
- [ ] Auto-*approval* policies (`spec.approved` set automatically for allowlisted low-risk classes — still never applied by talam itself, see [ADR-0007](decisions/0007-agent-never-applies-remediation.md)); GitOps-native mode (proposals rendered as PRs)
- [ ] Cluster federation (multi-cluster incident correlation)
- [x] Authenticated agent↔server transport and console, in v0.2.0 ([ADR-0010](decisions/0010-telltale-agent-server-protocol.md))
- [ ] More policy checks, admin-written CEL checks, compliance history
- [x] Slack, PagerDuty, email and webhook notifications ([ADR-0016](decisions/0016-alerts.md))
- [ ] Prometheus metrics (scan latency, proposal quality, apply success rate)

See [GitHub Issues](https://github.com/nirvanagit/talam/issues) for detailed tracking.

---

## How to Report Security Issues

Do **not** open a public issue for security vulnerabilities. See [SECURITY.md](../SECURITY.md).

---

## Feedback

Have thoughts on this release? [Open an issue](https://github.com/nirvanagit/talam/issues).
