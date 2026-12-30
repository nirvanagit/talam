# Roadmap

_Read this page on the [talam website](https://nirvanagit.github.io/talam/docs/roadmap/)._

talam is in active development. Here's what's planned.

## v0.1 (v0.1.0, released 2026-12-28)

**Core functionality for Istio mesh diagnostics.**

- ✅ Server + agent + operator architecture
- ✅ CRD-native incident and remediation tracking
- ✅ Deterministic analyzers (Istio-specific)
- ✅ LLM-powered explanations and proposals
- ✅ Human-in-the-loop approval workflow
- ✅ talam-agent never applies remediation — proposals are exposed via `MeshResolution` for an external system (GitOps controller, config pipeline, `kubectl`) to subscribe to and act on ([ADR-0007](decisions/0007-agent-never-applies-remediation.md))
- ✅ MCP-backed evidence enrichment
- ✅ Audit trail: the investigation trace, decisions and outcomes in talam-server's store (a JSON file on a PersistentVolumeClaim in v0.1); `MeshIncident`/`MeshResolution` mirror state into each cluster
- ✅ Kubernetes-native configuration (MeshDiagnostics, MCPServer, ModelBinding)
- ✅ Policies and compliance reports, and the console with the investigation trace (planned for v0.2, shipped early in v0.1.0)
- ✅ Published multi-arch images, an install bundle, CI, and an Apache-2.0 license

**Known limitations:**
- Istio only (other meshes are planned)
- Manual approval required, and closing the loop needs an external system subscribed to `MeshResolution` in-cluster — no such system, no automatic apply, only the `kubectl` escape hatch
- Single cluster per agent (federation is planned)
- Agent↔server transport and the console are plain HTTP with no authentication (fixed in v0.2 by [ADR-0010](decisions/0010-telltale-agent-server-protocol.md)). Run v0.1.0 on a trusted network.
- talam-server is a single replica with a JSON file store on one PersistentVolumeClaim; no backup or retention until the Postgres store

---

## v0.2 (v0.2.0, released 2026-12-29)

**Secure connections and access control ([ADR-0010](decisions/0010-telltale-agent-server-protocol.md)), and seven more analyzers.**

- ✅ One encrypted, authenticated gRPC stream per agent, with a token per cluster
- ✅ HTTPS and API tokens for the console, `talamctl` and external systems, with roles and cluster scope
- ✅ Standby server replica with leader election
- ✅ Claim and lease for approved proposals, so two systems never apply the same fix
- ✅ Incident state on the server only: `MeshIncident` and `MeshResolution` removed, `MeshDiagnostics` renamed to `TalamAgent`
- ✅ Mesh tools served by the agent over the same connection, and capped LLM follow-up questions
- ✅ Seven analyzers for common production failures, and the scenario lab that checks each against a live cluster ([catalog](api/analyzer-catalog.md))
- ✅ Metrics endpoint for incidents, proposals and connected clusters
- ✅ Vulnerability watch: which clusters run an Istio version listed in Istio's security bulletins ([ADR-0013](decisions/0013-vulnerability-watch.md))

**Known limitations:**
- Istio only
- One active server at a time, with a JSON file store on one volume; no backup or retention until the Postgres store
- No single sign-on, rate limiting or token expiry
- `TalamAgent.spec.scanInterval` has no effect; agents scan every 30 seconds. v0.3.0 adds `spec.scan.schedule` instead ([guide](cost-and-schedules.md))

---

## v0.3 (v0.3.0, released 2026-12-30)

**Know about an attack sooner, and see how far it could get.**

- ✅ Blast radius: what each workload could reach if it were taken over ([ADR-0014](decisions/0014-blast-radius.md))
- ✅ Unusual traffic from Envoy's own counters, recorded and never blocked ([ADR-0015](decisions/0015-traffic-watch.md))
- ✅ Alerts in Slack, PagerDuty and email, or through a webhook ([ADR-0016](decisions/0016-alerts.md))
- ✅ Kubernetes and ingress-nginx vulnerabilities, and how likely each is to be attacked ([ADR-0017](decisions/0017-more-vulnerability-sources.md))
- ✅ Calls to addresses on ThreatFox's list, with the user's own key ([ADR-0018](decisions/0018-known-bad-addresses.md))
- ✅ A daily limit on LLM calls, and schedules for them, for scans and for downloads ([ADR-0019](decisions/0019-llm-limits-and-schedules.md))
- ✅ Four policy checks for containment ([catalog](api/policy-catalog.md))

**Known limitations:** those of v0.2, except that scans can now have a schedule. The traffic watch doesn't cover ambient mode.

---

## v0.4 (v0.4.0, released 2026-12-30)

**From an alert to its cause, and from an incident to a report you can pass on.**

- ✅ Look for the cause of an alert from Alertmanager or Grafana ([ADR-0020](decisions/0020-diagnose-incoming-alerts.md))
- ✅ An RCA report per incident, to download and share ([ADR-0021](decisions/0021-incident-report.md))
- ✅ LLMs through Amazon Bedrock, Google Vertex AI and Azure ([ADR-0022](decisions/0022-managed-llm-services.md))
- ✅ Agents run an exact build, by digest

**Known limitations:** those of v0.3. The cloud LLM services, Slack, PagerDuty and Grafana were tested with stand-ins only.

---

## Next

**Multi-mesh support and richer external-system integration.** Planned for v0.2 at first; not in v0.4.0 yet.

### Multi-Mesh
- [ ] Analyzer backend for Linkerd
- [ ] Analyzer backend for AWS App Mesh / Amazon Mesh
- [ ] Mesh-agnostic remediation proposals
- [ ] Test suite across all three meshes

### External-System Integration
talam still never applies remediation itself ([ADR-0007](decisions/0007-agent-never-applies-remediation.md)) — this phase is about making the hand-off to whatever system does apply it richer, not about talam taking that job back.
- [ ] `RemediationPolicy` CRD: define which proposals are approved automatically; an external system still applies them
- [ ] GitOps-native mode: render an approved proposal as a PR against the repo an external GitOps controller already reconciles from, instead of (or alongside) a raw patch
- [ ] Reference consumer of the claim API (opt-in, not part of talam-agent) for clusters with no existing config-management system
- [ ] Show in the console when an approved proposal has waited longer than expected for a claim or an outcome

### Alerts from other systems ([ADR-0020](decisions/0020-diagnose-incoming-alerts.md))
- [x] Look for the cause of an alert from Alertmanager or Grafana
- [ ] Send the result to Slack, PagerDuty, email or a webhook

### Fleet Management
- [ ] Multi-cluster federation: correlate incidents across clusters
- [ ] Proposal consistency: same incident type gets same fix everywhere
- [ ] Cross-cluster dependency detection (e.g., "service A calls service B")

### Security watch ([ADR-0013](decisions/0013-vulnerability-watch.md))
- [x] Which clusters run an Istio version with a published vulnerability, from Istio's bulletins and CISA's exploited list
- [x] Blast radius: what each workload could reach if it were taken over ([ADR-0014](decisions/0014-blast-radius.md))
- [ ] Blast radius for AuthorizationPolicies in ambient mode, Gateway API routes, and the mesh's own trust domain and root namespace
- [x] Unusual traffic from Envoy's own counters, recorded and never blocked ([ADR-0015](decisions/0015-traffic-watch.md))
- [ ] Traffic counts in ambient mode (ztunnel and waypoints)
- [ ] Mark an event as expected
- [x] Kubernetes and ingress-nginx versions, and how likely each vulnerability is to be attacked ([ADR-0017](decisions/0017-more-vulnerability-sources.md))
- [x] Calls to addresses on ThreatFox's list, with the user's own key ([ADR-0018](decisions/0018-known-bad-addresses.md))
- [ ] Other images (OSV.dev)

### Policies and Compliance ([ADR-0011](decisions/0011-mesh-policies-and-compliance.md))
- [x] `TalamPolicy` CRD, declared once on the server for the whole fleet
- [x] Built-in checks: `istio.mtls.strict`, `istio.workload.in-mesh`, `istio.authz.default-deny`
- [x] Per-cluster compliance reports, attributed and time-boxed exemptions, optional incidents for violations
- [x] Checks for containment: outbound traffic, the metadata address, annotations that skip the proxy, allow-all rules
- [ ] More checks: egress `REGISTRY_ONLY`, minimum proxy version, gateway TLS
- [ ] Compliance history and export
- [ ] Label-based cluster selection (needs the server-side cluster registry from [ADR-0010](decisions/0010-telltale-agent-server-protocol.md))
- [ ] Admin-written CEL checks (own ADR)

### Developer Experience
- [x] Console for incident triage, approval and compliance, with the per-incident investigation trace ([ADR-0012](decisions/0012-fleet-console-and-investigation-trace.md))
- [x] An RCA report per incident, to download and share ([ADR-0021](decisions/0021-incident-report.md))
- [ ] Store what a team adds to an RCA report
- [ ] Search and filter across all incidents
- [ ] Export incidents to CSV/JSON

---

## Later: observability (Q1 2027)

- [ ] Prometheus metrics
  - Scan latency (time to run all analyzers)
  - Proposal quality (user approval rate)
  - Reported outcome success rate (how many external-system-reported outcomes were `Applied` vs `Failed`)
  - Incident MTTD (mean time to detection)

- [ ] Observability
  - OpenTelemetry tracing for analyzer execution
  - Logs: structured JSON from all components
  - Live tail: watch analyzer output as it runs

---

## Backlog

### Analysis Enhancements
- [ ] Behavioral anomaly detection (machine learning)
- [ ] Custom analyzer framework (user-defined rules in CRD)
- [ ] Remediation templates (parameterized fixes)

### Governance
- [ ] Single sign-on (roles and cluster scope shipped in v0.2.0)
- [ ] Audit log archival (export to S3/GCS)
- [ ] Compliance mappings: tag policies with the CIS / NIST controls they evidence, and export reports per framework

### Ecosystem
- [ ] Terraform provider (define talam config as IaC)
- [ ] Helm chart for easier deployment
- [ ] kubectl plugin (talam as a native kubectl command)
- [ ] IDE extension (show incident status in VS Code)

---

## How to Contribute

Want to help build one of these features?

1. **Pick a feature** from the roadmap above
2. **Open a [discussion](https://github.com/nirvanagit/talam/discussions)** to discuss the approach
3. **Create an ADR** if it affects architecture
4. **Submit a PR** and we'll review together

See [Contribute](contribute.md) for the full workflow.

---

## Priorities

We prioritize based on:
1. **User requests** — if multiple people ask for it, it moves up
2. **Architecture alignment** — does it fit the v0.1 vision?
3. **Unblocking other work** — does it enable the next phase?

Have a request? [Open an issue](https://github.com/nirvanagit/talam/issues) or [start a discussion](https://github.com/nirvanagit/talam/discussions).
