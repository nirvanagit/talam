// Package api defines the JSON types of talam-server's REST API, used by
// talamctl, the console and external systems. Agents don't use it: they
// talk to the server over Telltale (ADR-0010, api/telltale/v1).
package api

import (
	"time"

	"github.com/nirvanagit/talam/pkg/mesh"
	"github.com/nirvanagit/talam/pkg/policy"
)

// IncidentState tracks an incident through its lifecycle.
type IncidentState string

const (
	IncidentOpen     IncidentState = "Open"
	IncidentResolved IncidentState = "Resolved"
)

// Incident is the server-side correlation of one or more Findings that
// describe the same underlying problem. Agents never produce Incidents.
type Incident struct {
	ID          string         `json:"id"`
	Fingerprint string         `json:"fingerprint"`
	State       IncidentState  `json:"state"`
	Findings    []mesh.Finding `json:"findings"`
	FirstSeen   time.Time      `json:"firstSeen"`
	LastSeen    time.Time      `json:"lastSeen"`

	// Explanation is the LLM gateway's plain-language root cause ("" until
	// the explain call completes).
	Explanation string `json:"explanation,omitempty"`
	// ExplanationPending is true while the LLM hasn't looked at what the
	// incident (re)opened with, because of the schedule or the daily limit
	// (ADR-0019). Explanation, if there is one, is then about an earlier scan.
	ExplanationPending bool `json:"explanationPending,omitempty"`
	// ExplainError records a failed or rejected LLM interaction; per the
	// architecture doc such incidents surface as "explanation only" or raw.
	ExplainError string `json:"explainError,omitempty"`

	// Complete is computed (never stored) from this incident's proposals: true
	// once every RemediationProposal for it has an outcome — reached Applied
	// or Failed, as reported by whatever external system acted on it (see
	// ADR-0007). A Rejected proposal does not count, and an incident with
	// zero proposals is never complete. See ADR-0005.
	Complete bool `json:"complete"`
}

// RiskTier classifies how dangerous a proposed patch is to apply.
type RiskTier string

const (
	RiskLow    RiskTier = "Low"
	RiskMedium RiskTier = "Medium"
	RiskHigh   RiskTier = "High"
)

// ProposalState tracks a RemediationProposal through the human-approval flow
// (docs/concepts/remediation-flow.md). Every transition is recorded, never
// silently discarded.
type ProposalState string

const (
	ProposalPending  ProposalState = "Pending"
	ProposalApproved ProposalState = "Approved"
	// ProposalInProgress: an external system claimed it and is applying it.
	ProposalInProgress ProposalState = "InProgress"
	ProposalRejected   ProposalState = "Rejected"
	ProposalApplied    ProposalState = "Applied"
	ProposalFailed     ProposalState = "Failed"
)

// JSONPatchOp is one RFC 6902 operation. The LLM proposes these; the server
// schema-validates them before storage, and the agent server-side dry-runs
// before applying.
type JSONPatchOp struct {
	Op    string `json:"op"`
	Path  string `json:"path"`
	Value any    `json:"value,omitempty"`
}

// RemediationProposal is a structured fix proposed by the LLM gateway against
// an Incident. talam never applies it (ADR-0007): an external system (GitOps
// controller, config pipeline, a person) lists approved proposals over the
// REST API, claims one, applies it and reports the outcome (ADR-0010).
type RemediationProposal struct {
	ID         string           `json:"id"`
	IncidentID string           `json:"incidentId"`
	Cluster    string           `json:"cluster"`
	Target     mesh.ResourceRef `json:"target"`
	// TargetResourceVersion is the target's resourceVersion at the time the
	// evidence it was proposed from was collected. Index-based patches (e.g.
	// "/spec/subsets/1") are only safe against the exact object shape they
	// were computed from, so Patch begins with a JSON Patch "test" op on
	// /metadata/resourceVersion: applied verbatim, it fails atomically if
	// the target has changed, or if the patch was already applied once. This
	// field stays separate for consumers that translate the patch instead.
	TargetResourceVersion string `json:"targetResourceVersion,omitempty"`

	Summary     string        `json:"summary"`
	Explanation string        `json:"explanation"`
	RiskTier    RiskTier      `json:"riskTier"`
	Patch       []JSONPatchOp `json:"patch"`

	State     ProposalState `json:"state"`
	CreatedAt time.Time     `json:"createdAt"`
	DecidedAt *time.Time    `json:"decidedAt,omitempty"`
	DecidedBy string        `json:"decidedBy,omitempty"`
	// ClaimedBy holds the claim until ClaimExpires. If no outcome arrives by
	// then the proposal returns to Approved, for another system to claim.
	ClaimedBy    string     `json:"claimedBy,omitempty"`
	ClaimID      string     `json:"claimId,omitempty"`
	ClaimExpires *time.Time `json:"claimExpires,omitempty"`
	// AppliedBy identifies the external system or person that reported an
	// outcome for this proposal — distinct from DecidedBy, which is whoever
	// approved it. Empty until that system reports (ADR-0007).
	AppliedBy string `json:"appliedBy,omitempty"`
	// Outcome records what the external system that applied this proposal
	// reported back, regardless of result. Empty until that system reports.
	Outcome string `json:"outcome,omitempty"`
	// RejectReason is the reason given when the proposal was rejected. Kept
	// apart from Outcome so a later unapproved apply doesn't erase it.
	RejectReason string `json:"rejectReason,omitempty"`
	// UnapprovedApply is set when an outcome arrives for a proposal that was
	// still Pending or had been Rejected. Approval is advisory to external
	// systems (ADR-0007), so talam can't prevent this; it records it.
	UnapprovedApply bool `json:"unapprovedApply,omitempty"`
}

// DecisionRequest approves or rejects a proposal. Who decided is the
// authenticated caller, never part of the request.
type DecisionRequest struct {
	Approve bool   `json:"approve"`
	Reason  string `json:"reason,omitempty"`
}

// ClaimRequest claims an approved proposal before applying it.
type ClaimRequest struct {
	// LeaseSeconds is how long the claim holds (default 900, at most 3600).
	// Claim again before it ends to extend it.
	LeaseSeconds int `json:"leaseSeconds,omitempty"`
	// ClaimID tells apart workers that share a token. Choose one per worker
	// or run and send it again to extend the claim or retry a request whose
	// answer was lost. Left out, the server makes one up.
	ClaimID string `json:"claimId,omitempty"`
}

// OutcomeRequest reports what happened when the caller applied, or tried to
// apply, a proposal. Who applied it is the authenticated caller.
type OutcomeRequest struct {
	Success bool   `json:"success"`
	Detail  string `json:"detail,omitempty"`
	// ClaimID, if set, must be the current claim's, or for a correction the
	// one the outcome was reported with.
	ClaimID string `json:"claimId,omitempty"`
}

// TraceEventKind names one step in an incident's investigation trace
// (ADR-0012).
type TraceEventKind string

const (
	TraceIncidentOpened   TraceEventKind = "incident.opened"
	TraceIncidentReopened TraceEventKind = "incident.reopened"
	TraceIncidentResolved TraceEventKind = "incident.resolved"
	TraceMCPCall          TraceEventKind = "mcp.call"
	TraceMCPRequest       TraceEventKind = "mcp.request" // the LLM asked for a call; recorded before it is sent
	TraceLLMPlan          TraceEventKind = "llm.plan"
	TraceLLMExplain       TraceEventKind = "llm.explain"
	TraceLLMPropose       TraceEventKind = "llm.propose"
	TraceProposalCreated  TraceEventKind = "proposal.created"
	TraceProposalDecided  TraceEventKind = "proposal.decided"
	TraceProposalClaimed  TraceEventKind = "proposal.claimed"
	TraceClaimExpired     TraceEventKind = "proposal.claim_expired"
	TraceProposalOutcome  TraceEventKind = "proposal.outcome"
	TraceAlertMatched     TraceEventKind = "alert.matched" // an incoming alert this incident may explain (ADR-0020)
	TraceLLMDiagnose      TraceEventKind = "llm.diagnose"
)

// TraceEvent is one recorded step of how talam reached what it shows for an
// incident: what an agent reported, which MCP tools were called with which
// arguments and what they returned, what the LLM was sent and what it
// answered, and what people decided. Everything in Detail is data that came
// from a cluster, a tool or a model: display it as text, never as markup.
type TraceEvent struct {
	At   time.Time      `json:"at"`
	Kind TraceEventKind `json:"kind"`
	// Actor is who or what acted: "agent:<cluster>", "mcp:<cluster>",
	// "llm:<provider>", or a person's name for decisions.
	Actor      string         `json:"actor"`
	Summary    string         `json:"summary"`
	Detail     map[string]any `json:"detail,omitempty"`
	DurationMS int64          `json:"durationMs,omitempty"`
	Error      string         `json:"error,omitempty"`
}

// DiagnosisState is how far talam got with an alert it was sent.
type DiagnosisState string

const (
	// DiagnosisChecking: the cluster's next scan isn't in yet.
	DiagnosisChecking DiagnosisState = "Checking"
	// DiagnosisLikely: a problem was found in something the alert names.
	DiagnosisLikely DiagnosisState = "Likely"
	// DiagnosisPossible: there are problems nearby, none in what it names.
	DiagnosisPossible DiagnosisState = "Possible"
	// DiagnosisNothing: talam looked and found no problem that fits.
	DiagnosisNothing DiagnosisState = "NothingFound"
	// DiagnosisUnknown: talam couldn't look.
	DiagnosisUnknown DiagnosisState = "Unknown"
)

// Diagnosis is what talam found out about one alert that another monitoring
// system sent it (ADR-0020). The alert's text, like everything from outside,
// is data: display it as text, never as markup.
type Diagnosis struct {
	ID          string            `json:"id"`
	Cluster     string            `json:"cluster"`
	Alert       string            `json:"alert"` // its name
	Labels      map[string]string `json:"labels"`
	Annotations map[string]string `json:"annotations,omitempty"`
	// From is the principal that sent it.
	From     string    `json:"from"`
	StartsAt time.Time `json:"startsAt"`
	// ReceivedAt is when talam first heard of it, or heard that it was back.
	ReceivedAt time.Time  `json:"receivedAt"`
	LastHeard  time.Time  `json:"lastHeard"`
	ResolvedAt *time.Time `json:"resolvedAt,omitempty"`

	State DiagnosisState `json:"state"`
	// Reason says in a sentence or two why State is what it is.
	Reason  string           `json:"reason"`
	Matches []DiagnosisMatch `json:"matches"`
	// Answer is the LLM's view on whether the matches explain the alert.
	Answer string `json:"answer,omitempty"`
	// AnswerNote says why there is no Answer, or none about the newest matches.
	AnswerNote string `json:"answerNote,omitempty"`
}

// DiagnosisMatch is an incident that may explain an alert.
type DiagnosisMatch struct {
	IncidentID string `json:"incidentId"`
	// How is "named", "namespace" or "mesh-wide".
	How string `json:"how"`
	// The rest is the incident as it is now, filled in for each request.
	State       IncidentState    `json:"state,omitempty"`
	Severity    mesh.Severity    `json:"severity,omitempty"`
	AnalyzerID  string           `json:"analyzerId,omitempty"`
	Resource    mesh.ResourceRef `json:"resource,omitzero"`
	FirstSeen   time.Time        `json:"firstSeen,omitzero"`
	Explanation string           `json:"explanation,omitempty"`
}

// DiagnosisReceipt answers the sender of alerts.
type DiagnosisReceipt struct {
	Accepted []string       `json:"accepted"` // diagnosis IDs
	Skipped  []SkippedAlert `json:"skipped,omitempty"`
}

// SkippedAlert is an alert talam can't diagnose, and why.
type SkippedAlert struct {
	Alert  string `json:"alert"`
	Reason string `json:"reason"`
}

// ComplianceStatus is the server's view of one cluster's latest compliance
// report.
type ComplianceStatus struct {
	Cluster string `json:"cluster"`
	// CurrentPolicySetVersion is the set the server would send this cluster
	// now. Stale is true when the report evaluated a different version.
	CurrentPolicySetVersion string                  `json:"currentPolicySetVersion"`
	Stale                   bool                    `json:"stale"`
	ReceivedAt              time.Time               `json:"receivedAt"`
	Report                  policy.ComplianceReport `json:"report"`
}

// LLMStatus is how much talam-server uses the LLM and what holds it back
// (ADR-0019), part of GET /v1/stats.
type LLMStatus struct {
	CallsToday  int `json:"callsToday"`
	CallsPerDay int `json:"callsPerDay"`
	// Schedule is when the LLM is asked; empty means at once.
	Schedule string `json:"schedule,omitempty"`
	// Waiting is how many open incidents wait for the schedule or the limit.
	Waiting int `json:"waiting"`
	// NextRun is when those are looked at; unset if nothing holds them back,
	// or if the limit is 0.
	NextRun *time.Time `json:"nextRun,omitempty"`
	// Held is true while the limits couldn't be read since the start.
	Held bool `json:"held,omitempty"`
}

// ClusterStatus is the server's view of one cluster's agent and its Telltale
// stream (ADR-0010), served by GET /v1/clusters.
type ClusterStatus struct {
	// Cluster is the identity the agent's token authenticated.
	Cluster string `json:"cluster"`
	// Registered is true while the server holds a token for the cluster.
	Registered bool `json:"registered"`
	// Connected is true while the agent has a Report stream open.
	Connected      bool       `json:"connected"`
	ConnectedSince *time.Time `json:"connectedSince,omitempty"`
	// StaleSince is set while no stream is open: the last time the server
	// heard from the cluster. Its incidents are neither refreshed nor
	// resolved until the agent reconnects.
	StaleSince   *time.Time `json:"staleSince,omitempty"`
	LastSeen     time.Time  `json:"lastSeen"`
	AgentVersion string     `json:"agentVersion,omitempty"`
	MeshBackend  string     `json:"meshBackend,omitempty"`
	Checks       []string   `json:"checks,omitempty"`
	// Tools are the read-only tools the connected agent serves now, and
	// LLMFollowUps is whether the LLM may choose calls to them.
	Tools             []string   `json:"tools,omitempty"`
	LLMFollowUps      bool       `json:"llmFollowUps,omitempty"`
	FindingsVersion   string     `json:"findingsVersion,omitempty"`
	FindingsAppliedAt *time.Time `json:"findingsAppliedAt,omitempty"`
	// FindingsScannedAt is when the agent looked at the cluster for its last
	// report. It confirms every 5 minutes that nothing changed.
	FindingsScannedAt *time.Time `json:"findingsScannedAt,omitempty"`
	// FailedAnalyzers ended in an error in that scan.
	FailedAnalyzers []string `json:"failedAnalyzers,omitempty"`
	// NextScanAt is when the agent scans next, if its cluster set a schedule
	// (ADR-0019). Without one it scans every 30 seconds.
	NextScanAt     *time.Time `json:"nextScanAt,omitempty"`
	PolicySetSent  string     `json:"policySetSent,omitempty"`
	PolicySetAcked string     `json:"policySetAcked,omitempty"`
	// LastNack is the latest report or policy set refused by either side.
	LastNack *Nack `json:"lastNack,omitempty"`
}

// Nack records a rejected Telltale message: Kind is "findings",
// "compliance" (refused by the server) or "policyset" (refused by the agent).
type Nack struct {
	Kind    string    `json:"kind"`
	Version string    `json:"version"`
	Reason  string    `json:"reason"`
	At      time.Time `json:"at"`
}

// SecurityStatus is which clusters run mesh versions with published
// vulnerabilities (ADR-0013), served by GET /v1/security.
type SecurityStatus struct {
	// Watching is false when the server doesn't read the sources
	// (-advisories=false); what it shows is then what it read before.
	Watching  bool               `json:"watching"`
	Sources   []SecuritySource   `json:"sources"`
	Clusters  []ClusterSecurity  `json:"clusters"`
	Bulletins []SecurityBulletin `json:"bulletins"`
	// KubernetesCVEs are from the Kubernetes project's feed (ADR-0017).
	KubernetesCVEs []KubernetesCVE `json:"kubernetesCves"`
	// ThreatFox is the list of known bad addresses (ADR-0018).
	ThreatFox ThreatList `json:"threatFox"`
}

// ThreatList is a list of addresses that attackers use.
type ThreatList struct {
	On        bool       `json:"on"` // off until someone adds a key
	Listed    int        `json:"listed,omitempty"`
	CheckedAt *time.Time `json:"checkedAt,omitempty"`
	ReadAt    *time.Time `json:"readAt,omitempty"`
	Error     string     `json:"error,omitempty"`
}

// SecuritySource is one published list and when it was last read.
type SecuritySource struct {
	ID        string     `json:"id"` // "istio", "kubernetes", "cisa-kev" or "first-epss"
	CheckedAt *time.Time `json:"checkedAt,omitempty"`
	// ReadAt is the last time all of it was read.
	ReadAt *time.Time `json:"readAt,omitempty"`
	Error  string     `json:"error,omitempty"`
	// DataDate is the day the source made its data, if it says.
	DataDate string `json:"dataDate,omitempty"`
}

// ClusterSecurity is the mesh versions one cluster runs.
type ClusterSecurity struct {
	Cluster   string `json:"cluster"`
	Connected bool   `json:"connected"`
	// OutOfDateSince is set when Versions may no longer be what runs: the
	// agent isn't connected, or its scans or reports are failing. It is the
	// time of the last scan the server has.
	OutOfDateSince *time.Time `json:"outOfDateSince,omitempty"`
	// NextScanAt is when the agent scans next, if it has a schedule.
	NextScanAt *time.Time `json:"nextScanAt,omitempty"`
	// Reported is false when the agent hasn't said which versions run: it
	// is older than this feature, or hasn't scanned yet.
	Reported bool          `json:"reported"`
	Versions []MeshVersion `json:"versions"`
	// Kubernetes is the versions of the API server, the nodes and
	// ingress-nginx. A component that is missing wasn't reported: the agent
	// is older than this feature, may not list nodes, or there is none.
	Kubernetes []KubernetesVersion `json:"kubernetes"`
}

// AttackLikelihood is the highest EPSS score among some CVEs: how likely
// FIRST thinks it is that someone, somewhere, uses it in the next 30 days.
type AttackLikelihood struct {
	CVE   string  `json:"cve"`
	Score float64 `json:"score"` // 0 to 1
	// Percentile is the share of all CVEs that score the same or lower.
	Percentile float64 `json:"percentile"`
}

// KubernetesVersion is one version of one piece of Kubernetes software, and
// what is published about it.
type KubernetesVersion struct {
	// Component is "kubernetes" (the API server's version), "kubelet" or
	// "ingress-nginx".
	Component string `json:"component"`
	Tag       string `json:"tag"` // as reported
	// Verdict is "Affected", "NotListed" or "Unknown". A provider's build of
	// an affected release is Unknown, with CVEs set: it may have the fixes.
	Verdict string `json:"verdict"`
	Reason  string `json:"reason,omitempty"`
	// CVEs are those that list this version.
	CVEs           []string          `json:"cves"`
	WorstCVSS      *float64          `json:"worstCvss,omitempty"`
	KnownExploited []string          `json:"knownExploited,omitempty"`
	Likeliest      *AttackLikelihood `json:"likeliest,omitempty"`
	// UpgradeTo is the first later release no CVE lists.
	UpgradeTo string `json:"upgradeTo,omitempty"`
	// Count is nodes for the kubelet, pods for ingress-nginx.
	Count int `json:"count"`
}

// KubernetesCVE is one entry of the Kubernetes project's CVE feed.
type KubernetesCVE struct {
	ID        string   `json:"id"`
	URL       string   `json:"url"`
	Published string   `json:"published"`
	Summary   string   `json:"summary"`
	CVSS      *float64 `json:"cvss,omitempty"`
	// Affected are the entries that list affected releases.
	Affected       []string          `json:"affected,omitempty"`
	KnownExploited bool              `json:"knownExploited,omitempty"`
	Likelihood     *AttackLikelihood `json:"likelihood,omitempty"`
	// CheckYourself is set if a person has to decide whether it applies.
	CheckYourself bool `json:"checkYourself,omitempty"`
	// OtherSoftware is set if talam left it out: its text names software that
	// talam doesn't look for.
	OtherSoftware    bool     `json:"otherSoftware,omitempty"`
	AffectedClusters []string `json:"affectedClusters,omitempty"`
}

// MeshVersion is one version of one component, and what is published about it.
type MeshVersion struct {
	Component string `json:"component"`
	ImageTag  string `json:"imageTag"`
	// Version is the Istio release the tag names, "" if it names none.
	Version string `json:"version,omitempty"`
	// Verdict is "Affected", "NotListed" or "Unknown".
	Verdict string `json:"verdict"`
	Reason  string `json:"reason,omitempty"`
	// Bulletins are the IDs of those that list this version.
	Bulletins      []string `json:"bulletins"`
	WorstCVSS      *float64 `json:"worstCvss,omitempty"`
	KnownExploited []string `json:"knownExploited,omitempty"`
	// Likeliest is the one of the bulletins' CVEs most likely to be attacked.
	Likeliest *AttackLikelihood `json:"likeliest,omitempty"`
	// UpgradeTo is the first later release no bulletin lists.
	UpgradeTo string `json:"upgradeTo,omitempty"`
	Pods      int    `json:"pods"`
	// Workloads is empty when the report was too large to name them.
	Workloads []MeshWorkload `json:"workloads,omitempty"`
}

// MeshWorkload is one workload running a version.
type MeshWorkload struct {
	Namespace string `json:"namespace"`
	Name      string `json:"name"`
	Pods      int    `json:"pods"`
}

// SecurityBulletin is one published Istio security bulletin.
type SecurityBulletin struct {
	ID             string   `json:"id"`
	URL            string   `json:"url"`
	Published      string   `json:"published"`
	Description    string   `json:"description"`
	CVEs           []string `json:"cves,omitempty"`
	CVSS           *float64 `json:"cvss,omitempty"`
	Releases       []string `json:"releases"`
	KnownExploited []string `json:"knownExploited,omitempty"`
	// Likeliest is the one of its CVEs most likely to be attacked.
	Likeliest *AttackLikelihood `json:"likeliest,omitempty"`
	// Unclear are the affected releases talam can't read as versions, so a
	// person has to decide whether the bulletin applies.
	Unclear          []string `json:"unclear,omitempty"`
	AffectedClusters []string `json:"affectedClusters,omitempty"`
}

// ClusterReach is what one cluster's workloads could reach if they were taken
// over (ADR-0014), served by GET /v1/blast-radius.
type ClusterReach struct {
	Cluster   string `json:"cluster"`
	Connected bool   `json:"connected"`
	// OutOfDateSince is set when Workloads may no longer be right: the time
	// of the last scan the server has.
	OutOfDateSince *time.Time `json:"outOfDateSince,omitempty"`
	// NextScanAt is when the agent scans next, if it has a schedule.
	NextScanAt *time.Time `json:"nextScanAt,omitempty"`
	// Reported is false when the agent hasn't reported it: it is older than
	// this feature, or hasn't scanned yet.
	Reported bool `json:"reported"`
	// Total is how many workloads the cluster has. Workloads lists fewer if
	// the report was too large.
	Total     int                  `json:"total"`
	Workloads []mesh.WorkloadReach `json:"workloads"`
}

// TrafficStatus is what is known about one cluster's traffic (ADR-0015),
// served by GET /v1/security/events. Events are recorded, never acted on.
type TrafficStatus struct {
	Cluster string `json:"cluster"`
	// Reported is false when the agent sends no traffic counts: telemetry
	// is off in its TalamAgent, or the agent is older than this feature.
	// Events recorded before that are still listed.
	Reported bool `json:"reported"`
	// LearningUntil is set while the cluster's normal calls are being
	// learned. Until then new calls aren't events. Learning starts with the
	// first call seen, so with KnownCalls 0 it hasn't started.
	LearningUntil *time.Time `json:"learningUntil,omitempty"`
	// OutOfDateSince is set when the newest reading is old.
	OutOfDateSince *time.Time `json:"outOfDateSince,omitempty"`
	KnownCalls     int        `json:"knownCalls"`
	Proxies        int        `json:"proxies"`
	// Unreachable proxies couldn't be read; what they saw is missing.
	Unreachable int `json:"unreachable"`
	// Truncated is true if there were more calls than the agent keeps.
	Truncated bool           `json:"truncated,omitempty"`
	Events    []TrafficEvent `json:"events"`
}

// TrafficEvent is something unusual one caller did.
type TrafficEvent struct {
	ID string `json:"id"`
	// Kind is "new-caller", "new-outside", "plaintext", "denied",
	// "not-found" or "known-bad".
	Kind            string    `json:"kind"`
	FirstSeen       time.Time `json:"firstSeen"`
	LastSeen        time.Time `json:"lastSeen"`
	SourceNamespace string    `json:"sourceNamespace,omitempty"`
	SourceWorkload  string    `json:"sourceWorkload,omitempty"`
	// SourcePrincipal is the certificate the caller showed, as the called
	// workload's proxy reports it. Without it the caller's name is only what
	// it claimed.
	SourcePrincipal string   `json:"sourcePrincipal,omitempty"`
	Targets         []string `json:"targets"`
	Count           uint64   `json:"count,omitempty"`
	// Wide is true when one caller reached 5 or more new destinations.
	Wide bool `json:"wide,omitempty"`
	// Threats is set for "known-bad": what ThreatFox says about the
	// addresses (ADR-0018). Urgent is true if one of them is, with some
	// certainty, an attacker's own.
	Threats []TrafficThreat `json:"threats,omitempty"`
	Urgent  bool            `json:"urgent,omitempty"`
}

// TrafficThreat is one address on ThreatFox's list that a workload called.
type TrafficThreat struct {
	Target  string `json:"target"`
	Use     string `json:"use,omitempty"` // such as "botnet_cc"
	Malware string `json:"malware,omitempty"`
	// Confidence is 0 to 100, as the person who reported it judged.
	Confidence int `json:"confidence"`
	// Compromised is true for someone's real address that attackers took
	// over, which can also get ordinary calls.
	Compromised bool   `json:"compromised,omitempty"`
	Listed      string `json:"listed,omitempty"` // the day it was first seen
	URL         string `json:"url"`
}

// AlertDestination is one place alerts go (ADR-0016). It never holds the
// address or a key.
type AlertDestination struct {
	Name string `json:"name"`
	// Refused is set when its settings are wrong; Error says why. The other
	// settings are then unknown.
	Refused bool   `json:"refused,omitempty"`
	Type    string `json:"type,omitempty"` // "webhook", "slack", "pagerduty" or "email"
	// When is "immediately" or "daily HH:MM" (UTC).
	When string `json:"when,omitempty"`
	// Sends names in words what it asked for.
	Sends     []string `json:"sends"`
	Clusters  []string `json:"clusters"` // "*" for all
	HideNames bool     `json:"hideNames,omitempty"`
	// Waiting alerts are not delivered yet: due, or to be tried again.
	Waiting    int        `json:"waiting"`
	LastSentAt *time.Time `json:"lastSentAt,omitempty"`
	Error      string     `json:"error,omitempty"`
	ErrorAt    *time.Time `json:"errorAt,omitempty"`
}

// IncidentReport is what a person needs to understand one incident, on one
// page to pass on (ADR-0021), served by GET /v1/incidents/{id}/report. It is
// put together in code from what talam already recorded; no LLM is asked.
// Like a trace, it holds text from clusters, monitoring and an LLM: display
// it as text, never as markup.
type IncidentReport struct {
	GeneratedAt time.Time          `json:"generatedAt"`
	IncidentID  string             `json:"incidentId"`
	Cluster     string             `json:"cluster"`
	State       IncidentState      `json:"state"`
	Severity    mesh.Severity      `json:"severity"`
	AnalyzerID  string             `json:"analyzerId"`
	Resource    mesh.ResourceRef   `json:"resource"`
	RelatedRefs []mesh.ResourceRef `json:"relatedRefs,omitempty"`

	// Title and Effect say what is wrong and what clients notice, in talam's
	// own words for this kind of problem. For a policy, Effect is the
	// policy check's message.
	Title  string `json:"title"`
	Effect string `json:"effect,omitempty"`

	FirstSeen time.Time `json:"firstSeen"`
	// Periods are the times during which scans found the problem, oldest
	// first. PeriodsIncomplete is set when some may be missing.
	Periods           []ReportPeriod `json:"periods"`
	PeriodsIncomplete bool           `json:"periodsIncomplete,omitempty"`
	// SecondsOpen is the sum of Periods, unset if some may be missing.
	SecondsOpen *int64 `json:"secondsOpen,omitempty"`
	// OutOfDateSince is set when the server knows of no newer scan than this,
	// though one is due.
	OutOfDateSince *time.Time `json:"outOfDateSince,omitempty"`
	// CheckFailing is set when the check that found the problem ended in an
	// error in the last scan, so that State may be out of date.
	CheckFailing bool `json:"checkFailing,omitempty"`

	// Evidence is what a scan measured when it last found something new
	// about the problem, one entry per finding. EvidenceIncomplete is set
	// when there may be more.
	Evidence           []map[string]any `json:"evidence"`
	EvidenceIncomplete bool             `json:"evidenceIncomplete,omitempty"`
	// Explanation is the LLM's, ExplainedBy which LLM. ExplanationNote says
	// why there is none, or why it may not fit the newest scan.
	Explanation     string `json:"explanation,omitempty"`
	ExplainedBy     string `json:"explainedBy,omitempty"`
	ExplanationNote string `json:"explanationNote,omitempty"`

	// Alerts are those from other monitoring that name what is broken.
	Alerts []ReportAlert `json:"alerts"`

	// Suggestion is how to fix it, from the check that found it.
	Suggestion string      `json:"suggestion,omitempty"`
	Fixes      []ReportFix `json:"fixes"`
	// FixNotes say what is known when no proposed fix was applied.
	FixNotes []string `json:"fixNotes,omitempty"`

	Prevention []string      `json:"prevention"`
	Timeline   []ReportEvent `json:"timeline"`
	// TimelineIncomplete is set when talam has dropped some steps.
	TimelineIncomplete bool `json:"timelineIncomplete,omitempty"`
	// ToFillIn are the questions talam can't answer.
	ToFillIn []string `json:"toFillIn"`
}

// ReportPeriod is a time during which scans found the problem. To is unset
// while they still do.
type ReportPeriod struct {
	From time.Time  `json:"from"`
	To   *time.Time `json:"to,omitempty"`
}

// ReportAlert is an alert from other monitoring.
type ReportAlert struct {
	Name       string     `json:"name"`
	Summary    string     `json:"summary,omitempty"`
	From       string     `json:"from"`
	StartsAt   time.Time  `json:"startsAt"`
	ResolvedAt *time.Time `json:"resolvedAt,omitempty"`
}

// ReportFix is a proposed fix and what became of it.
type ReportFix struct {
	ProposalID string           `json:"proposalId"`
	Summary    string           `json:"summary"`
	Target     mesh.ResourceRef `json:"target"`
	RiskTier   RiskTier         `json:"riskTier"`
	Patch      []JSONPatchOp    `json:"patch"`
	State      ProposalState    `json:"state"`
	// Status says in a sentence or two who decided and applied what.
	Status string `json:"status"`
	// GoneAt is when a scan no longer found the problem, for a fix that was
	// applied. That the fix is the reason is likely, not certain.
	GoneAt *time.Time `json:"goneAt,omitempty"`
}

// ReportEvent is one step in a report's timeline.
type ReportEvent struct {
	At   time.Time `json:"at"`
	Who  string    `json:"who"`
	What string    `json:"what"`
}
