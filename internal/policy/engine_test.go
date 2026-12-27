package policy

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/nirvanagit/talam/pkg/mesh"
	"github.com/nirvanagit/talam/pkg/policy"
)

// fakeCheck reports every in-scope namespace as NonCompliant unless it is in
// compliant.
type fakeCheck struct {
	id        string
	backend   mesh.MeshBackend
	compliant map[string]bool
	err       error
	requires  []string
}

func (f fakeCheck) ID() string                { return f.id }
func (f fakeCheck) Backend() mesh.MeshBackend { return f.backend }
func (f fakeCheck) Requires() []string        { return f.requires }
func (f fakeCheck) ValidateParams(p map[string]any) error {
	if _, bad := p["bad"]; bad {
		return errors.New("bad param")
	}
	return nil
}
func (f fakeCheck) Evaluate(_ context.Context, _ *mesh.MeshSnapshot, scope policy.Scope, _ map[string]any) ([]policy.Result, error) {
	if f.err != nil {
		return nil, f.err
	}
	var out []policy.Result
	for _, ns := range scope.Namespaces {
		r := policy.Result{Target: mesh.ResourceRef{Kind: "Namespace", Namespace: ns.Name, Name: ns.Name}, Status: policy.StatusNonCompliant}
		if f.compliant[ns.Name] {
			r.Status = policy.StatusCompliant
		}
		out = append(out, r)
	}
	return out, nil
}

var now = time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)

func snap() *mesh.MeshSnapshot {
	return &mesh.MeshSnapshot{
		Backend: mesh.BackendIstio, Cluster: "c1",
		Core: mesh.CoreState{Namespaces: []mesh.Namespace{
			{Name: "kube-system"},
			{Name: "shop", Labels: map[string]string{"team": "shop"}},
			{Name: "pay", Labels: map[string]string{"team": "pay"}},
		}},
	}
}

func summaryOf(t *testing.T, r policy.ComplianceReport, name string) policy.PolicySummary {
	t.Helper()
	for _, s := range r.Summaries {
		if s.Policy == name {
			return s
		}
	}
	t.Fatalf("no summary for %s", name)
	return policy.PolicySummary{}
}

func TestEngineScopesExemptsAndSummarizes(t *testing.T) {
	e := NewEngine(fakeCheck{id: "fake", backend: mesh.BackendIstio, compliant: map[string]bool{"shop": true}})
	set := policy.NewPolicySet([]policy.Policy{
		{Name: "all", Severity: mesh.SeverityCritical, Check: policy.CheckRef{ID: "fake"}},
		{Name: "pay-only", Check: policy.CheckRef{ID: "fake"}, Namespaces: policy.NamespaceSelector{MatchLabels: map[string]string{"team": "pay"}}},
		{Name: "exempted", Check: policy.CheckRef{ID: "fake"}, Exemptions: []policy.Exemption{
			{Namespace: "pay", Reason: "migration", ApprovedBy: "alice", Expires: now.Add(time.Hour)},
		}},
		{Name: "expired-exemption", Check: policy.CheckRef{ID: "fake"}, Exemptions: []policy.Exemption{
			{Namespace: "pay", Reason: "old", ApprovedBy: "alice", Expires: now.Add(-time.Hour)},
		}},
		{Name: "include-system", Check: policy.CheckRef{ID: "fake"}, Namespaces: policy.NamespaceSelector{Exclude: []string{}}},
		{Name: "nothing-matches", Check: policy.CheckRef{ID: "fake"}, Namespaces: policy.NamespaceSelector{MatchLabels: map[string]string{"team": "none"}}},
	})
	r := e.Evaluate(context.Background(), set, snap(), now)

	if s := summaryOf(t, r, "all"); s.Status != policy.StatusNonCompliant || s.Compliant != 1 || s.NonCompliant != 1 || s.Severity != mesh.SeverityCritical {
		t.Errorf("all: %+v (kube-system must be excluded by default)", s)
	}
	if s := summaryOf(t, r, "pay-only"); s.NonCompliant != 1 || s.Compliant != 0 {
		t.Errorf("pay-only: %+v", s)
	}
	if s := summaryOf(t, r, "exempted"); s.Status != policy.StatusCompliant || s.Exempt != 1 {
		t.Errorf("exempted: %+v", s)
	}
	if s := summaryOf(t, r, "expired-exemption"); s.Status != policy.StatusNonCompliant || s.Exempt != 0 {
		t.Errorf("expired exemption still applied: %+v", s)
	}
	if s := summaryOf(t, r, "include-system"); s.NonCompliant != 2 {
		t.Errorf("include-system: %+v (empty Exclude must include kube-system)", s)
	}
	if s := summaryOf(t, r, "nothing-matches"); s.Status != policy.StatusNotApplicable {
		t.Errorf("nothing-matches: %+v", s)
	}
	for _, res := range r.Results {
		if res.Policy == "exempted" && res.Status == policy.StatusExempt && (res.Exemption == nil || res.Exemption.Reason != "migration") {
			t.Errorf("exempt result missing its exemption: %+v", res)
		}
	}
	if r.PolicySetVersion != set.Version || r.Version == "" {
		t.Errorf("versions: set %q report %q", r.PolicySetVersion, r.Version)
	}
}

func TestEngineErrorsNeverCountAsCompliant(t *testing.T) {
	e := NewEngine(
		fakeCheck{id: "fake", backend: mesh.BackendIstio},
		fakeCheck{id: "linkerd-only", backend: "linkerd"},
		fakeCheck{id: "broken", backend: mesh.BackendIstio, err: errors.New("boom")},
	)
	set := policy.NewPolicySet([]policy.Policy{
		{Name: "unknown", Check: policy.CheckRef{ID: "does-not-exist"}},
		{Name: "bad-params", Check: policy.CheckRef{ID: "fake", Params: map[string]any{"bad": true}}},
		{Name: "wrong-backend", Check: policy.CheckRef{ID: "linkerd-only"}},
		{Name: "check-fails", Check: policy.CheckRef{ID: "broken"}},
		{Name: "fine", Check: policy.CheckRef{ID: "fake"}},
	})
	r := e.Evaluate(context.Background(), set, snap(), now)
	for _, name := range []string{"unknown", "bad-params", "wrong-backend", "check-fails"} {
		if s := summaryOf(t, r, name); s.Status != policy.StatusError || s.Errors != 1 {
			t.Errorf("%s: %+v", name, s)
		}
	}
	if s := summaryOf(t, r, "fine"); s.Status != policy.StatusNonCompliant {
		t.Errorf("one broken policy affected another: %+v", s)
	}
}

func TestReportVersionIgnoresEvaluationTime(t *testing.T) {
	e := NewEngine(fakeCheck{id: "fake", backend: mesh.BackendIstio})
	set := policy.NewPolicySet([]policy.Policy{{Name: "p", Check: policy.CheckRef{ID: "fake"}}})
	a := e.Evaluate(context.Background(), set, snap(), now)
	b := e.Evaluate(context.Background(), set, snap(), now.Add(time.Hour))
	if a.Version != b.Version {
		t.Errorf("unchanged posture got a new version: %s vs %s", a.Version, b.Version)
	}
}

func TestPolicySetVersionIsOrderIndependent(t *testing.T) {
	p1 := policy.Policy{Name: "a", Check: policy.CheckRef{ID: "x"}}
	p2 := policy.Policy{Name: "b", Check: policy.CheckRef{ID: "y"}}
	if policy.NewPolicySet([]policy.Policy{p1, p2}).Version != policy.NewPolicySet([]policy.Policy{p2, p1}).Version {
		t.Error("set version depends on input order")
	}
}

func TestFindingsOnlyForRaiseIncident(t *testing.T) {
	e := NewEngine(fakeCheck{id: "fake", backend: mesh.BackendIstio})
	set := policy.NewPolicySet([]policy.Policy{
		{Name: "loud", Severity: mesh.SeverityWarning, Check: policy.CheckRef{ID: "fake"}, RaiseIncident: true},
		{Name: "quiet", Check: policy.CheckRef{ID: "fake"}},
	})
	r := e.Evaluate(context.Background(), set, snap(), now)
	fs := Findings(set, r)
	if len(fs) != 2 {
		t.Fatalf("got %d findings, want 2 (shop and pay for 'loud')", len(fs))
	}
	for _, f := range fs {
		if f.AnalyzerID != "policy/loud" || f.Cluster != "c1" || f.Severity != mesh.SeverityWarning {
			t.Errorf("finding %+v", f)
		}
	}
}

func TestEmptyExcludeSurvivesJSON(t *testing.T) {
	in := policy.NewPolicySet([]policy.Policy{{Name: "p", Check: policy.CheckRef{ID: "fake"}, Namespaces: policy.NamespaceSelector{Exclude: []string{}}}})
	b, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	var out policy.PolicySet
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	if out.Policies[0].Namespaces.Exclude == nil {
		t.Error("exclude: [] became nil on the wire, which re-applies the default exclusions")
	}
	if !out.Policies[0].Namespaces.Matches(mesh.Namespace{Name: "kube-system"}) {
		t.Error("kube-system excluded despite exclude: []")
	}
}

func TestEngineReportsErrorWhenRequiredResourceUnavailable(t *testing.T) {
	e := NewEngine(
		fakeCheck{id: "needs-pa", backend: mesh.BackendIstio, requires: []string{"peerauthentications"}},
		fakeCheck{id: "needs-pods", backend: mesh.BackendIstio, requires: []string{"pods"}},
	)
	set := policy.NewPolicySet([]policy.Policy{
		{Name: "pa", Check: policy.CheckRef{ID: "needs-pa"}},
		{Name: "pods", Check: policy.CheckRef{ID: "needs-pods"}},
	})
	s := snap()
	s.Unavailable = map[string]string{"peerauthentications": "forbidden"}
	r := e.Evaluate(context.Background(), set, s, now)
	if sum := summaryOf(t, r, "pa"); sum.Status != policy.StatusError {
		t.Errorf("check whose input couldn't be listed: %+v", sum)
	}
	if sum := summaryOf(t, r, "pods"); sum.Status == policy.StatusError {
		t.Errorf("unrelated check affected: %+v", sum)
	}

	// Without namespaces nothing can be scoped, so every policy errors
	// rather than reporting NotApplicable.
	s.Unavailable = map[string]string{"namespaces": "forbidden"}
	s.Core.Namespaces = nil
	r = e.Evaluate(context.Background(), set, s, now)
	if sum := summaryOf(t, r, "pods"); sum.Status != policy.StatusError {
		t.Errorf("missing namespaces must be an error, got %+v", sum)
	}
}
