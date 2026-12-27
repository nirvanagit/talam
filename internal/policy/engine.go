// Package policy is the agent-side policy engine (ADR-0011): it evaluates a
// PolicySet received from talam-server against a mesh snapshot and produces a
// ComplianceReport. It never enforces anything.
package policy

import (
	"context"
	"fmt"
	"time"

	"github.com/nirvanagit/talam/pkg/mesh"
	"github.com/nirvanagit/talam/pkg/policy"
)

// Engine evaluates policies with a fixed set of built-in checks.
type Engine struct {
	checks map[string]policy.Check
}

// NewEngine registers checks by ID. A duplicate ID panics: it is a
// programming error, not a runtime condition.
func NewEngine(checks ...policy.Check) *Engine {
	e := &Engine{checks: map[string]policy.Check{}}
	for _, c := range checks {
		if _, dup := e.checks[c.ID()]; dup {
			panic("duplicate policy check id " + c.ID())
		}
		e.checks[c.ID()] = c
	}
	return e
}

// CheckIDs lists the registered checks, for the agent to advertise.
func (e *Engine) CheckIDs() []string {
	ids := make([]string, 0, len(e.checks))
	for id := range e.checks {
		ids = append(ids, id)
	}
	return ids
}

// Evaluate runs every policy in set against snap. A policy that can't be
// evaluated yields one Error result and never stops the others, so an agent
// older than the server's policy set still reports on what it understands.
func (e *Engine) Evaluate(ctx context.Context, set policy.PolicySet, snap *mesh.MeshSnapshot, now time.Time) policy.ComplianceReport {
	report := policy.ComplianceReport{
		Cluster:          snap.Cluster,
		PolicySetVersion: set.Version,
		EvaluatedAt:      now.UTC(),
		Summaries:        []policy.PolicySummary{},
		Results:          []policy.Result{},
	}
	for _, p := range set.Policies {
		results := e.evaluateOne(ctx, p, snap, now)
		report.Results = append(report.Results, results...)
		report.Summaries = append(report.Summaries, summarize(p, results))
	}
	report.Seal()
	return report
}

func (e *Engine) evaluateOne(ctx context.Context, p policy.Policy, snap *mesh.MeshSnapshot, now time.Time) []policy.Result {
	clusterRef := mesh.ResourceRef{Kind: "Cluster", Name: snap.Cluster}
	fail := func(format string, args ...any) []policy.Result {
		return []policy.Result{{
			Policy: p.Name, Status: policy.StatusError, Severity: p.Severity,
			Target: clusterRef, Message: fmt.Sprintf(format, args...),
		}}
	}

	check, ok := e.checks[p.Check.ID]
	if !ok {
		return fail("this agent has no check %q; upgrade the agent or fix the policy", p.Check.ID)
	}
	if check.Backend() != snap.Backend {
		return fail("check %q needs mesh backend %q, cluster runs %q", check.ID(), check.Backend(), snap.Backend)
	}
	if err := check.ValidateParams(p.Check.Params); err != nil {
		return fail("invalid params for %q: %v", check.ID(), err)
	}
	for _, res := range append([]string{"namespaces"}, check.Requires()...) {
		if why, missing := snap.Unavailable[res]; missing {
			return fail("could not list %s, so %q could not look: %s", res, check.ID(), why)
		}
	}

	scope := policy.Scope{}
	for _, ns := range snap.Core.Namespaces {
		if p.Namespaces.Matches(ns) {
			scope.Namespaces = append(scope.Namespaces, ns)
		}
	}
	if len(scope.Namespaces) == 0 {
		return []policy.Result{{
			Policy: p.Name, Status: policy.StatusNotApplicable, Severity: p.Severity,
			Target: clusterRef, Message: "no namespace in this cluster matches the policy's namespace selector",
		}}
	}

	results, err := check.Evaluate(ctx, snap, scope, p.Check.Params)
	if err != nil {
		return fail("check %q failed: %v", check.ID(), err)
	}
	for i := range results {
		r := &results[i]
		r.Policy = p.Name
		r.Severity = p.Severity
		if r.Status != policy.StatusNonCompliant {
			continue
		}
		for _, ex := range p.Exemptions {
			if ex.Covers(r.Target, now) {
				ex := ex
				r.Status = policy.StatusExempt
				r.Exemption = &ex
				break
			}
		}
	}
	if len(results) == 0 {
		return []policy.Result{{
			Policy: p.Name, Status: policy.StatusNotApplicable, Severity: p.Severity,
			Target: clusterRef, Message: "nothing in scope for this check",
		}}
	}
	return results
}

func summarize(p policy.Policy, results []policy.Result) policy.PolicySummary {
	s := policy.PolicySummary{Policy: p.Name, Severity: p.Severity}
	for _, r := range results {
		switch r.Status {
		case policy.StatusCompliant:
			s.Compliant++
		case policy.StatusNonCompliant:
			s.NonCompliant++
		case policy.StatusExempt:
			s.Exempt++
		case policy.StatusError:
			s.Errors++
		}
	}
	switch {
	case s.Errors > 0:
		s.Status = policy.StatusError
	case s.NonCompliant > 0:
		s.Status = policy.StatusNonCompliant
	case s.Compliant > 0 || s.Exempt > 0:
		s.Status = policy.StatusCompliant
	default:
		s.Status = policy.StatusNotApplicable
	}
	return s
}

// Findings turns the NonCompliant results of policies with RaiseIncident set
// into Findings, so they flow into the server's incident pipeline. The
// analyzer ID is "policy/<policy name>", which keeps each policy's incidents
// separate from analyzer incidents and from each other.
func Findings(set policy.PolicySet, report policy.ComplianceReport) []mesh.Finding {
	raise := map[string]bool{}
	for _, p := range set.Policies {
		if p.RaiseIncident {
			raise[p.Name] = true
		}
	}
	var out []mesh.Finding
	for _, r := range report.Results {
		if r.Status != policy.StatusNonCompliant || !raise[r.Policy] {
			continue
		}
		evidence := map[string]any{"policy": r.Policy, "message": r.Message}
		for k, v := range r.Evidence {
			evidence[k] = v
		}
		out = append(out, mesh.Finding{
			AnalyzerID:  FindingAnalyzerID(r.Policy),
			Severity:    r.Severity,
			Resource:    r.Target,
			RawEvidence: evidence,
			DetectedAt:  report.EvaluatedAt,
			Cluster:     report.Cluster,
		})
	}
	return out
}

// FindingAnalyzerID is the AnalyzerID of findings raised by a policy.
func FindingAnalyzerID(policyName string) string { return "policy/" + policyName }
