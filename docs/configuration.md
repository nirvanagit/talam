# Configuration

_Read this page on the [talam website](https://nirvanagit.github.io/talam/docs/configuration/)._

**Related:** reads [`api/crds.md`](api/crds.md), [`api/policy-catalog.md`](api/policy-catalog.md), [`api/analyzer-catalog.md`](api/analyzer-catalog.md), [`alerts.md`](alerts.md), [`cost-and-schedules.md`](cost-and-schedules.md), [`threatfox.md`](threatfox.md); read by [`user-guide.md`](user-guide.md), [`walkthroughs.md`](walkthroughs.md)

Every setting talam has, on one page: what it does, its default, and where to change it. New to talam? Read the [user guide](user-guide.md) first.

- [Where settings live](#where-settings-live)
- [What is supported](#what-is-supported)
- [An agent, one per cluster: `TalamAgent`](#an-agent-one-per-cluster-talamagent)
- [The LLM: `ModelBinding`](#the-llm-modelbinding)
- [Policies: `TalamPolicy`](#policies-talampolicy)
- [Problems talam finds without a policy](#problems-talam-finds-without-a-policy)
- [Who may do what: API tokens](#who-may-do-what-api-tokens)
- [Alerts](#alerts)
- [Alerts to diagnose](#alerts-to-diagnose)
- [More tools for the LLM: `MCPServer`](#more-tools-for-the-llm-mcpserver)
- [Secrets](#secrets)
- [talam-server flags](#talam-server-flags)
- [Agent and operator flags](#agent-and-operator-flags)
- [talamctl](#talamctl)
- [Network ports and addresses](#network-ports-and-addresses)

## Where settings live

There are three places. Which one to use depends on who decides.

```
You want to change ...                 Edit ...                     Takes effect
─────────────────────────────────────────────────────────────────────────────────────────
what one cluster scans and shares  ->  TalamAgent                   the operator restarts the
                                       (in that cluster)            agent, within 15 seconds
the LLM, and every policy          ->  ModelBinding, TalamPolicy    within 30 seconds,
                                       (server's cluster)           no restart
tokens, alerts, keys               ->  Secrets in talam-system      within about 2 minutes,
                                       (server's cluster)           no restart
downloads, addresses, learning     ->  talam-server's flags         the server restarts
```

Everything has a default except the connection between agent and server, and the tokens.

## What is supported

| | Supported today | Not yet |
|---|---|---|
| Mesh | Istio with sidecars and gateways | Linkerd and others |
| Istio ambient mode | Partly: `istio.workload.in-mesh` recognizes it, and the blast radius shows what it can't work out as "unknown" | The mTLS analyzer and the traffic watch |
| Clusters | Many, each with one agent, reporting to one server | |
| LLM | [Anthropic, Amazon Bedrock, Google Vertex AI, Microsoft Foundry](llm-providers.md), or any endpoint with OpenAI's chat completions API, such as a model you host | Entra ID for Azure |
| Alerts | Slack, PagerDuty, email, signed webhook | |
| Applying fixes | By your own tools, through `talamctl` or the REST API | talam never applies a fix ([why](decisions/0007-agent-never-applies-remediation.md)) |

## An agent, one per cluster: `TalamAgent`

A `TalamAgent` tells the operator to run an agent in this cluster. It has no namespace.

```yaml
apiVersion: talam.dev/v1alpha1
kind: TalamAgent
metadata:
  name: prod-eu
spec:
  clusterName: prod-eu
  telltale:
    address: talam-server.example.com:9443
    credentialsSecret: talam-agent-credentials
  telemetry:
    enabled: true
```

| `spec` field | Default | What it does |
|---|---|---|
| `telltale.address` | required | talam-server's host and port 9443 |
| `telltale.credentialsSecret` | required | Secret with `token` and `ca.crt` ([create it](install.md#2-create-the-credentials)) |
| `telltale.serverName` | the address's host | The name to check on the server's certificate, if it differs |
| `clusterName` | the object's name | Use the same name as in `talam-agent-tokens`. The server goes by the token |
| `scan.schedule` | every 30 seconds | When to scan: an interval of 10 seconds or more (`10m`), or a cron expression (`0 6 * * *`) ([more](cost-and-schedules.md#scan-less-often)) |
| `scan.timeZone` | UTC | Time zone of the cron expression |
| `telemetry.enabled` | `false` | Report who calls whom, for [unusual traffic](decisions/0015-traffic-watch.md) and [known bad addresses](threatfox.md) |
| `tools.enabled` | `true` | Let talam-server look up details with read-only [tools](components/agent/tools.md) |
| `tools.namespaces` | any with a finding | The only namespaces those tools may look in |
| `tools.llmFollowUps` | `false` | Let the LLM choose up to 3 more lookups per incident. Each is an extra LLM call |
| `tools.callsPerMinute` | `60` | Most lookups in a minute, 1 to 1000 |
| `agentImage` | the operator's release | Another agent image. The default is the operator's `-agent-image` flag, which `talam-install.yaml` sets to the release's exact build |

**Remove these fields if your file has them:** `analyzers`, `upgradePolicy`, `meshBackend` and `scanInterval`. They never had an effect and are only accepted so that older files still apply. Every analyzer always runs, the agent follows the operator's version, and the mesh is always Istio. For the scan time use `scan.schedule`. `status.message` names the ones you set to something else than the old default.

`kubectl get talamagents` shows whether the agent is connected. The [conditions](api/crds.md#talamagent) in its status say why not.

## The LLM: `ModelBinding`

One object named `default`, in talam-system on the server's cluster. The LLM writes explanations and drafts fixes. It never decides whether something is a problem, so everything else works without it.

```yaml
apiVersion: talam.dev/v1alpha1
kind: ModelBinding
metadata:
  name: default
  namespace: talam-system
spec:
  provider: anthropic
  model: claude-sonnet-5
  callsPerDay: 100
  apiKeySecretRef: { name: talam-llm-credentials, key: apiKey }
```

| `spec` field | Default | What it does |
|---|---|---|
| `provider` | required | `anthropic`, `amazon-bedrock`, `google-vertex`, `openai-compatible`, or `claude-cli` (only when you run talam-server on your own machine). [Which one fits](llm-providers.md) |
| `model` | `claude-sonnet-5` for `anthropic` | The model's name, as the provider spells it. Required for `amazon-bedrock` and `google-vertex` |
| `region` | `global` for `google-vertex`; `AWS_REGION`, if the server has it, for `amazon-bedrock` | The cloud region of those two |
| `project` | | Google Cloud project ID, required for `google-vertex` |
| `baseURL` | the provider's public address | Another address for the provider. Required for `openai-compatible`, where talam adds `/chat/completions`. For `anthropic` it adds `/v1/messages`, so leave `/v1` out, and `apiKeySecretRef` is then required |
| `apiKeySecretRef` | | Secret and key that hold the credential. Leave it out to use the [cloud identity](llm-providers.md#amazon-bedrock) of talam-server's service account with `amazon-bedrock` or `google-vertex`. For a Secret with another name than `talam-llm-credentials`, also [change the server's Role](api/crds.md#modelbinding) |
| `callsPerDay` | `100` | Most LLM calls a day for all clusters together; `0` makes none ([more](cost-and-schedules.md)) |
| `schedule` | as soon as an incident opens | Cron expression for when to ask about new incidents |
| `timeZone` | UTC | Time zone of `schedule`, and of the day that `callsPerDay` counts |

**A model you host.** Nothing then leaves your network for the LLM:

```yaml
spec:
  provider: openai-compatible
  baseURL: http://llm.internal.example.com:8000/v1
  model: your-model
```

## Policies: `TalamPolicy`

A policy is a rule you require, such as "mutual TLS everywhere". talam reports where a cluster doesn't follow it. It never enforces one. Policies live in talam-system on the server's cluster and apply to every cluster you select.

```
TalamPolicy ──► which clusters? ──► which namespaces? ──► check ──► Compliant
                 clusters.names      namespaces             │         NonCompliant ──► incident, if raiseIncident
                                                            │         Exempt
                                                            └──────── Error: talam couldn't look
```

### The checks

`spec.check.id` is one of these seven. The [catalog](api/policy-catalog.md) describes exactly how each decides.

| Check | You require that ... | Baseline policy |
|---|---|---|
| `istio.mtls.strict` | every workload accepts only encrypted, authenticated (mutual TLS) calls | `mtls-strict`, Critical, opens incidents |
| `istio.workload.in-mesh` | every running pod is in the mesh | `workloads-in-mesh`, Warning |
| `istio.authz.default-deny` | each namespace refuses calls that no rule allows | `authz-default-deny`, Warning |
| `istio.authz.no-allow-all` | no rule lets everyone in | `authz-no-allow-all`, Warning |
| `istio.proxy.no-bypass` | no annotation routes traffic around the sidecar | `proxy-no-bypass`, Warning |
| `network.egress.restricted` | workloads can't connect to any internet address they like | `egress-restricted`, Warning |
| `network.metadata.blocked` | workloads can't reach the cloud's metadata address, which often hands out the node's credentials | `metadata-blocked`, Warning |

To start with all seven, apply the baseline: `deploy/policies/baseline.yaml`, or `baseline-policies.yaml` from a [release](install.md#5-optional-the-baseline-policies).

### The fields

| `spec` field | Default | What it does |
|---|---|---|
| `check.id` | required | One of the checks above |
| `check.params.rootNamespace` | `istio-system` | Istio's root namespace. Only for `istio.mtls.strict` and `istio.authz.default-deny`; the others take no parameters |
| `title`, `description` | | Shown in the console |
| `severity` | `Warning` | `Critical`, `Warning` or `Info` |
| `clusters.names` | every cluster | Only these clusters |
| `namespaces.matchLabels` | every namespace | Only namespaces with these labels |
| `namespaces.exclude` | `kube-system`, `kube-public`, `kube-node-lease` | Never these. `[]` leaves out none |
| `exemptions` | none | Accepted exceptions, see below |
| `raiseIncident` | `false` | Also open an incident for each violation. The LLM then explains it, which [costs calls](cost-and-schedules.md) |

### Start small, then widen

A new rule usually fails in many places at once. Begin with one team's namespaces and no incidents:

```yaml
apiVersion: talam.dev/v1alpha1
kind: TalamPolicy
metadata:
  name: payments-egress
  namespace: talam-system
spec:
  title: Payments can't send data to the internet
  severity: Critical
  check:
    id: network.egress.restricted
  clusters:
    names: [prod-eu, prod-us]
  namespaces:
    matchLabels: { team: payments }
```

When its results are clean, set `raiseIncident: true`, so that a later violation is noticed.

### Accept an exception

```yaml
  exemptions:
    - namespace: payments-legacy
      kind: Deployment            # optional, with name: only this resource
      name: bank-gateway
      reason: The bank has no fixed address range
      approvedBy: security-team
      expires: "2027-04-01T00:00:00Z"
```

`reason`, `approvedBy` and `expires` are required. After `expires` the result is `NonCompliant` again, so a forgotten exception can't stay forever.

A policy with a mistake is listed with the reason on the console's **Compliance** page. The other policies still apply.

## Problems talam finds without a policy

Ten **analyzers** look for configuration that is broken, whatever your policies say. They always run and have no settings. Each problem opens an incident. The [catalog](api/analyzer-catalog.md) has the details and the known limits.

| Analyzer | What is wrong | Severity |
|---|---|---|
| `istio.virtualservice.dangling-host` | A route goes to a host that doesn't exist | Critical |
| `istio.virtualservice.missing-subset` | A route names a subset that no DestinationRule in effect defines | Critical |
| `istio.virtualservice.host-conflict` | Two VirtualServices claim one host, and Istio silently ignores one | Warning |
| `istio.destinationrule.orphaned-subset` | A subset matches no pod | Critical |
| `istio.service.no-ready-endpoints` | All pods behind a Service or subset have been unready for 10 minutes | Critical |
| `istio.peerauth.mtls-mismatch` | Clients are told not to use Istio's mutual TLS, but the server requires it | Critical |
| `istio.gateway.unbound-selector` | A Gateway selects no gateway pod | Warning |
| `istio.authz.deny-all-shadow` | A DENY rule without conditions overrides the ALLOW rules | Critical |
| `istio.authz.http-rule-on-tcp` | A rule about HTTP applies to a TCP port, where it means something else | Critical or Warning |
| `istio.sidecar.injection-skew` | Pods run without a sidecar in a namespace that asks for one | Warning |

## Who may do what: API tokens

Each key of the `talam-api-tokens` Secret is a person or a system. `talamctl auth token` makes the entry:

```bash
talamctl auth token -roles viewer -clusters prod-eu,prod-us -out alex.token > alex.entry
```

| Role | May |
|---|---|
| `viewer` | Read everything about its clusters |
| `approver` | Also approve and reject fixes |
| `applier` | Also claim approved fixes and report the outcome. For the system that applies them |
| `alerter` | Only send alerts to be [diagnosed](incoming-alerts.md), and read nothing. For your monitoring system |

`-clusters '*'` means every cluster. [Install](install.md#people-and-automation) shows how to add, rotate and revoke a token.

## Alerts

Each key of the `talam-alerts` Secret is a destination. Without the Secret nothing is sent.

```yaml
type: slack
url: https://hooks.slack.com/services/T000/B000/XXXX
incidents: warning
clusters: [prod-eu, prod-us]
```

| Setting | Default | What it does |
|---|---|---|
| `type` | required | `slack`, `pagerduty`, `email` or `webhook` |
| `incidents` | `critical` | The least urgent incidents to send: `critical`, `warning`, `info` or `none` |
| `exploited` | `true` | A cluster runs a version with a vulnerability that attackers are known to use |
| `threats` | `true` | A workload called an attacker's address. Needs a [ThreatFox key](threatfox.md) |
| `traffic` | `false` | Other unusual traffic |
| `clusters` | all | Only these clusters |
| `when` | `immediately`; email: `daily 08:00` | `immediately`, or one summary a day at `daily HH:MM`, in UTC. PagerDuty is always immediate |
| `hideNames` | `false` | Leave out names of clusters, namespaces, resources and policies, and called addresses |
| `ca` | the system's | PEM certificates to trust, for a receiver with a private one |

| For | Also set |
|---|---|
| `slack` | `url` |
| `pagerduty` | `routingKey`; `url` only for the EU region |
| `email` | `server` (`host:port`), `from`, `to`; `username` and `password` if the server needs them |
| `webhook` | `url`; `secret` to sign each request |

[Alerts](alerts.md) has the steps, an example for each type and what a webhook receives. Test a destination with:

```bash
kubectl -n talam-system exec deploy/talam-server -- /talam -test-alert=NAME
```

## Alerts to diagnose

Your monitoring can also call talam, which then looks for the cause of an alert. There is no setting on talam's side except a token with the role `alerter`. See [Diagnose alerts](incoming-alerts.md).

## More tools for the LLM: `MCPServer`

Optional. Lets the LLM also ask an [MCP](https://modelcontextprotocol.io) server that you run, such as one for metrics. It goes in talam-system on the **agent's** cluster and needs `tools.llmFollowUps: true` there.

| `spec` field | Default | What it does |
|---|---|---|
| `endpoint` | required | The MCP server's address (streamable HTTP) |
| `tools` | none | The tools the LLM may use. List only tools that read |
| `allowUnscopedCalls` | `false` | Accept calls without a `namespace` argument. Refused anyway if the `TalamAgent` sets `tools.namespaces` |
| `authSecretRef.name`, `.key` | none, `token` | Secret with a bearer token. Its name must start with `talam-mcp-` |

See [the example](api/crds.md#mcpserver) and its limits.

## Secrets

All in `talam-system`. Create them with `kubectl create`, not `apply`, which copies the contents into an annotation.

| Secret | Cluster | Keys | Needed |
|---|---|---|---|
| `talam-server-tls` | server | `tls.crt`, `tls.key` | Yes |
| `talam-agent-tokens` | server | One per cluster: its token's hash | Yes |
| `talam-api-tokens` | server | One per person or system: roles, clusters and token hash | Yes |
| `talam-agent-credentials` | each agent | `token`, `ca.crt` | Yes. The name is up to you, in `telltale.credentialsSecret` |
| `talam-llm-credentials` | server | `apiKey`, or [one per provider](llm-providers.md#keep-several-keys-and-switch-between-them) | For explanations, unless a cloud role is used |
| `talam-alerts` | server | One per destination | For alerts |
| `talam-threatfox` | server | `key` | For [known bad addresses](threatfox.md) |
| `talam-mcp-*` | agent | `token` | For an `MCPServer` with a token |

## talam-server flags

Set them in `args` of the `talam-server` Deployment. For example, to have links in alerts:

```bash
kubectl -n talam-system patch deploy talam-server --type=json \
  -p '[{"op":"add","path":"/spec/template/spec/containers/0/args/-","value":"-console-url=https://talam.example.com"}]'
```

Applying a newer `talam-install.yaml` resets `args`, so keep your changes in a file, such as a Kustomize patch.

**You may want to change:**

| Flag | Default | What it does |
|---|---|---|
| `-console-url` | none | The `https://` address people open the console at, for links in alerts |
| `-traffic-learning` | `168h` (7 days) | How long talam learns a cluster's normal calls before it reports new ones |
| `-advisories` | `true` | Compare your versions with published vulnerabilities. `false` downloads nothing |
| `-advisories-schedule` | every 6 hours | When to download them: an interval of 1 minute or more, or a cron expression |
| `-threatfox-schedule` | every 6 hours | When to download ThreatFox's list, 5 minutes apart or more |
| `-schedule-time-zone` | UTC | Time zone of those two cron expressions |
| `-llm-calls-per-day` | `100` | Daily limit if the `ModelBinding` sets none |
| `-leader-elect` | `false`; `true` in the Deployment | Needed for a [standby server](install.md#7-optional-a-standby-server) |

**For a mirror**, if the server can't reach the internet:

| Flag | Reads |
|---|---|
| `-advisories-istio-index-url`, `-advisories-istio-files-url` | Istio's security bulletins |
| `-advisories-kev-url` | CISA's list of exploited vulnerabilities |
| `-advisories-kubernetes-url` | Kubernetes' CVE feed. Empty turns it off |
| `-advisories-epss-url` | EPSS scores. Empty turns them off |
| `-threatfox-url` | [ThreatFox's list](threatfox.md#a-mirror) |

<details>
<summary>The rest, which the Deployment already sets or rarely needs</summary>

| Flag | Default | What it does |
|---|---|---|
| `-addr` | `:8443` | Console and REST API |
| `-telltale-addr` | `:9443` | Agents' connections. Empty turns them off |
| `-health-addr` | `:8081` | `/healthz`, `/readyz` and `/metrics`, over plain HTTP |
| `-tls-dir` | the value of `-telltale-tls-dir` | Another certificate for the console and REST API |
| `-telltale-tls-dir` | `/etc/talam/telltale-tls` | `tls.crt` and `tls.key` |
| `-agent-tokens-dir` | `/etc/talam/agent-tokens` | From `talam-agent-tokens` |
| `-api-tokens-dir` | `/etc/talam/api-tokens` | From `talam-api-tokens` |
| `-alerts-dir` | `/etc/talam/alerts` | From `talam-alerts` |
| `-threatfox-key-file` | `/etc/talam/threatfox/key` | From `talam-threatfox` |
| `-telltale-max-stream-age` | `30m` | Agents sign in again after this long |
| `-advisories-interval`, `-threatfox-interval` | `6h` | Older form of the two schedules, which win over them |
| `-store` | `talam-server-store.json` | The history file. Empty keeps nothing |
| `-model-binding-namespace`, `-model-binding-name` | `talam-system`, `default` | Which `ModelBinding` to use. Policies are read from the same namespace |
| `-leader-elect-namespace` | `talam-system` | Where the Lease is |
| `-kubeconfig` | in-cluster | For a server outside Kubernetes |
| `-test-alert` | | Send a test alert to this destination and exit |

</details>

Without a `ModelBinding`, the server uses the environment variables `ANTHROPIC_API_KEY` and `TALAM_LLM_MODEL`.

## Agent and operator flags

You don't set the agent's flags: the operator does, from the `TalamAgent`, and overwrites other changes. The operator has three of its own: `-namespace` (default `talam-system`), where it creates agents, `-reconcile-interval` (default `15s`), how often it looks for changes, and `-kubeconfig`, for running it outside a cluster.

## talamctl

| Flag | Environment variable | Default |
|---|---|---|
| `-server` | `TALAM_SERVER` | `https://localhost:8443` |
| `-token-file` | `TALAM_TOKEN_FILE` | none |
| `-ca-file` | `TALAM_CA_FILE` | the system's certificates |
| `-tls-server-name` | `TALAM_TLS_SERVER_NAME` | the address's host |
| `-claim-id` | | none. Tells apart workers that share a token |

`talamctl -h` lists the commands. The [REST API](api/rest-api.md) does the same and more.

## Network ports and addresses

| From | To | Why |
|---|---|---|
| Agent | talam-server `9443` | Reports, over TLS 1.3 |
| Agent | Kubernetes API | Reads configuration |
| Agent | Every mesh pod `15090` | Request counts, only with `telemetry.enabled` |
| People, `talamctl`, your tools | talam-server `8443` | Console and REST API, over HTTPS |
| Alertmanager, Grafana | talam-server `8443` | [Alerts to diagnose](incoming-alerts.md), if you set that up |
| Prometheus, kubelet | talam-server `8081` | [Metrics](api/rest-api.md#metrics) and health. Counts only |
| talam-server | Kubernetes API | Reads policies and the `ModelBinding` |
| talam-server | Your LLM provider | Explanations |
| talam-server | `api.github.com`, `raw.githubusercontent.com`, `kubernetes.io`, `epss.empiricalsecurity.com` | Published vulnerabilities |
| talam-server | `threatfox-api.abuse.ch` | ThreatFox's list, only with a key |
| talam-server | Your alert destinations | Alerts |

talam-server never connects to a cluster it watches. Agents connect to it. Keep port 8443 off the public internet: there is no single sign-on or rate limiting yet.
