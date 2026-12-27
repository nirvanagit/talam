// Package policy defines talam's mesh policy and compliance types (ADR-0011):
// the Policy an admin declares on talam-server, the PolicySet the server
// sends each agent, the Check interface the agent evaluates them with, and
// the ComplianceReport the agent sends back.
//
// talam audits policies; it never enforces them. A Check reads the same
// point-in-time MeshSnapshot the analyzers read and reports whether the
// cluster's configuration already enforces what the policy asks for. It
// never blocks, admits or changes anything.
package policy

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"sort"
	"time"

	"github.com/nirvanagit/talam/pkg/mesh"
)

// Policy is one control a mesh or cluster admin expects to be enforced,
// declared as a TalamPolicy object on the server's cluster.
type Policy struct {
	// Name is the policy's unique, stable name (the TalamPolicy's name).
	Name        string        `json:"name"`
	Title       string        `json:"title,omitempty"`
	Description string        `json:"description,omitempty"`
	Severity    mesh.Severity `json:"severity"`

	// Check names the built-in check that evaluates this policy, plus its
	// parameters. See docs/api/policy-catalog.md.
	Check CheckRef `json:"check"`

	// Clusters selects which clusters the policy applies to. Evaluated on
	// the server; agents only ever receive policies that apply to them.
	Clusters ClusterSelector `json:"clusters,omitempty"`
	// Namespaces selects which namespaces in a selected cluster are in scope.
	// Evaluated on the agent, against the namespaces it can see.
	Namespaces NamespaceSelector `json:"namespaces,omitempty"`

	// Exemptions are accepted, time-boxed exceptions. A matching result is
	// reported as Exempt rather than NonCompliant.
	Exemptions []Exemption `json:"exemptions,omitempty"`

	// RaiseIncident, when true, also turns each NonCompliant result into a
	// Finding, so the server opens an incident and the LLM explains it and
	// may propose a fix, through the same approval flow as any incident.
	RaiseIncident bool `json:"raiseIncident,omitempty"`
}

// CheckRef names a check and its parameters.
type CheckRef struct {
	ID     string         `json:"id"`
	Params map[string]any `json:"params,omitempty"`
}

// ClusterSelector picks clusters by name. Empty selects every cluster.
// Label-based selection waits for the server-side cluster registry that
// ADR-0010's per-cluster tokens introduce: labels an agent reports about
// itself can't decide which policies it is held to.
type ClusterSelector struct {
	Names []string `json:"names,omitempty"`
}

// Matches reports whether the selector selects the named cluster.
func (s ClusterSelector) Matches(cluster string) bool {
	if len(s.Names) == 0 {
		return true
	}
	for _, n := range s.Names {
		if n == cluster {
			return true
		}
	}
	return false
}

// DefaultExcludedNamespaces are left out of scope when Namespaces.Exclude is
// unset (nil). Set Exclude to an empty list to include them.
var DefaultExcludedNamespaces = []string{"kube-system", "kube-public", "kube-node-lease"}

// NamespaceSelector picks namespaces by label and by name.
type NamespaceSelector struct {
	// MatchLabels selects namespaces carrying all of these labels. Empty
	// selects every namespace.
	MatchLabels map[string]string `json:"matchLabels,omitempty"`
	// Exclude lists namespace names never in scope. nil means
	// DefaultExcludedNamespaces; an empty, non-nil list excludes nothing.
	// No omitempty: that would turn [] into nil on the wire and bring the
	// default exclusions back.
	Exclude []string `json:"exclude"`
}

// Matches reports whether ns is in scope.
func (s NamespaceSelector) Matches(ns mesh.Namespace) bool {
	exclude := s.Exclude
	if exclude == nil {
		exclude = DefaultExcludedNamespaces
	}
	for _, e := range exclude {
		if e == ns.Name {
			return false
		}
	}
	for k, v := range s.MatchLabels {
		if ns.Labels[k] != v {
			return false
		}
	}
	return true
}

// Exemption accepts non-compliance for one namespace, or one resource in it,
// until it expires. Reason and ApprovedBy are required so every exception is
// attributable.
type Exemption struct {
	Namespace string `json:"namespace"`
	// Kind and Name narrow the exemption to one resource. Both empty exempts
	// every result in the namespace.
	Kind       string    `json:"kind,omitempty"`
	Name       string    `json:"name,omitempty"`
	Reason     string    `json:"reason"`
	ApprovedBy string    `json:"approvedBy"`
	Expires    time.Time `json:"expires"`
}

// Covers reports whether the exemption applies to target at time now.
func (e Exemption) Covers(target mesh.ResourceRef, now time.Time) bool {
	if !now.Before(e.Expires) {
		return false
	}
	if e.Namespace != target.Namespace && !(target.Kind == "Namespace" && e.Namespace == target.Name) {
		return false
	}
	if e.Kind != "" && e.Kind != target.Kind {
		return false
	}
	if e.Name != "" && e.Name != target.Name {
		return false
	}
	return true
}

// PolicySet is every policy that applies to one cluster, as sent by the
// server. Version is a content hash, so an unchanged set has an unchanged
// version across server restarts.
type PolicySet struct {
	Version  string   `json:"version"`
	Policies []Policy `json:"policies"`
}

// NewPolicySet builds a set with a deterministic order and content-hash
// version.
func NewPolicySet(policies []Policy) PolicySet {
	sorted := append([]Policy(nil), policies...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Name < sorted[j].Name })
	if sorted == nil {
		sorted = []Policy{}
	}
	return PolicySet{Version: hashOf(sorted), Policies: sorted}
}

// Status is the outcome of evaluating a policy against one target.
type Status string

const (
	// Compliant: the configuration enforces what the policy asks for.
	StatusCompliant Status = "Compliant"
	// NonCompliant: it doesn't.
	StatusNonCompliant Status = "NonCompliant"
	// Exempt: it doesn't, but an unexpired exemption accepts that.
	StatusExempt Status = "Exempt"
	// NotApplicable: nothing in scope for this policy (e.g. no namespaces
	// matched). Not a pass, not a failure.
	StatusNotApplicable Status = "NotApplicable"
	// Error: the policy could not be evaluated (unknown check, bad params,
	// wrong mesh backend, or the check failed). Never counted as compliant.
	StatusError Status = "Error"
)

// Result is one policy evaluated against one target resource.
type Result struct {
	Policy   string           `json:"policy"`
	Status   Status           `json:"status"`
	Severity mesh.Severity    `json:"severity"`
	Target   mesh.ResourceRef `json:"target"`
	// Message is one line of plain fact, e.g. "namespace-wide
	// PeerAuthentication sets PERMISSIVE". Never LLM text.
	Message  string         `json:"message"`
	Evidence map[string]any `json:"evidence,omitempty"`
	// Exemption is set when Status is Exempt.
	Exemption *Exemption `json:"exemption,omitempty"`
}

// PolicySummary rolls a policy's results up into one status: Error if any
// result errored, else NonCompliant if any is, else Compliant if any target
// was checked, else NotApplicable.
type PolicySummary struct {
	Policy       string        `json:"policy"`
	Status       Status        `json:"status"`
	Severity     mesh.Severity `json:"severity"`
	Compliant    int           `json:"compliant"`
	NonCompliant int           `json:"nonCompliant"`
	Exempt       int           `json:"exempt"`
	Errors       int           `json:"errors"`
}

// ComplianceReport is one agent's evaluation of its whole PolicySet against
// one snapshot. Like a findings report it is state of the world: it replaces
// the cluster's previous report rather than adding to it.
type ComplianceReport struct {
	Cluster string `json:"cluster"`
	// PolicySetVersion is the set this report evaluated. The server shows a
	// report for an older version as stale.
	PolicySetVersion string          `json:"policySetVersion"`
	EvaluatedAt      time.Time       `json:"evaluatedAt"`
	Summaries        []PolicySummary `json:"summaries"`
	Results          []Result        `json:"results"`
	// Version is a hash of everything above except EvaluatedAt, so an
	// unchanged posture has an unchanged version.
	Version string `json:"version"`
}

// Seal sorts the results and summaries and sets Version.
func (r *ComplianceReport) Seal() {
	sort.SliceStable(r.Results, func(i, j int) bool {
		a, b := r.Results[i], r.Results[j]
		if a.Policy != b.Policy {
			return a.Policy < b.Policy
		}
		return a.Target.String() < b.Target.String()
	})
	sort.Slice(r.Summaries, func(i, j int) bool { return r.Summaries[i].Policy < r.Summaries[j].Policy })
	r.Version = hashOf(struct {
		Cluster, PolicySetVersion string
		Summaries                 []PolicySummary
		Results                   []Result
	}{r.Cluster, r.PolicySetVersion, r.Summaries, r.Results})
}

// Scope is what a Check may look at: the namespaces in scope for the policy
// being evaluated.
type Scope struct {
	Namespaces []mesh.Namespace
}

// Contains reports whether the named namespace is in scope.
func (s Scope) Contains(namespace string) bool {
	for _, ns := range s.Namespaces {
		if ns.Name == namespace {
			return true
		}
	}
	return false
}

// Check evaluates one kind of policy. Like mesh.Analyzer it is pure: it reads
// the snapshot and returns facts, with no network or LLM calls, so it can be
// unit-tested against fixture snapshots (ADR-0002).
type Check interface {
	// ID is a unique, stable id, e.g. "istio.mtls.strict".
	ID() string
	// Backend declares which mesh backend this check needs.
	Backend() mesh.MeshBackend
	// ValidateParams rejects parameters the check doesn't understand.
	ValidateParams(params map[string]any) error
	// Requires lists the resources (plural names, as in
	// MeshSnapshot.Unavailable) the check reads. If the collector couldn't
	// list one, the engine reports Error instead of running the check.
	// Namespaces are always required, for scoping.
	Requires() []string
	// Evaluate returns one Result per target in scope. Results need only
	// Status, Target, Message and Evidence; the engine fills in Policy and
	// Severity and applies exemptions.
	Evaluate(ctx context.Context, snap *mesh.MeshSnapshot, scope Scope, params map[string]any) ([]Result, error)
}

func hashOf(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		return ""
	}
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:12])
}
