package server

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/nirvanagit/talam/pkg/api"
	"github.com/nirvanagit/talam/pkg/mesh"
	"github.com/nirvanagit/talam/pkg/policy"
)

func complianceReport(cluster, setVersion string, results ...policy.Result) policy.ComplianceReport {
	r := policy.ComplianceReport{Cluster: cluster, PolicySetVersion: setVersion, EvaluatedAt: time.Now().UTC()}
	byPolicy := map[string]*policy.PolicySummary{}
	for _, res := range results {
		s := byPolicy[res.Policy]
		if s == nil {
			sev := res.Severity
			if sev == "" {
				sev = mesh.SeverityWarning
			}
			s = &policy.PolicySummary{Policy: res.Policy, Status: policy.StatusCompliant, Severity: sev}
			byPolicy[res.Policy] = s
		}
		switch res.Status {
		case policy.StatusNonCompliant:
			s.NonCompliant++
			if s.Status != policy.StatusError {
				s.Status = policy.StatusNonCompliant
			}
		case policy.StatusError:
			s.Errors++
			s.Status = policy.StatusError
		}
	}
	for _, s := range byPolicy {
		r.Summaries = append(r.Summaries, *s)
	}
	r.Results = results
	r.Seal()
	return r
}

func policyFinding(cluster, pol, ns string) mesh.Finding {
	return mesh.Finding{
		AnalyzerID: "policy/" + pol, Severity: mesh.SeverityWarning, Cluster: cluster,
		Resource: mesh.ResourceRef{Kind: "Namespace", Namespace: ns, Name: ns}, DetectedAt: time.Now(),
	}
}

func TestPolicyIncidentsResolveOnlyFromComplianceReports(t *testing.T) {
	s, _ := NewStore("")
	set := policy.NewPolicySet(nil)

	news := s.IngestCompliance(complianceReport("c1", set.Version), true, []mesh.Finding{policyFinding("c1", "mtls", "shop")})
	if len(news) != 1 {
		t.Fatalf("want 1 policy incident, got %d", len(news))
	}
	id := news[0].ID

	// An empty findings report must not resolve a policy incident…
	ingest(s, "c1", nil)
	if inc, _ := s.GetIncident(id); inc.State != api.IncidentOpen {
		t.Fatal("findings report resolved a policy incident")
	}
	// …nor can an agent create one through the findings path.
	if news := ingest(s, "c1", []mesh.Finding{policyFinding("c1", "spoofed", "x")}); len(news) != 0 {
		t.Fatal("findings report created a policy incident")
	}

	// A compliance report where the policy errored doesn't resolve it.
	errored := complianceReport("c1", set.Version, policy.Result{Policy: "mtls", Status: policy.StatusError})
	s.IngestCompliance(errored, true, nil)
	if inc, _ := s.GetIncident(id); inc.State != api.IncidentOpen {
		t.Fatal("errored policy evaluation resolved its incident")
	}

	// A clean compliance report does.
	s.IngestCompliance(complianceReport("c1", set.Version, policy.Result{Policy: "mtls", Status: policy.StatusCompliant}), true, nil)
	if inc, _ := s.GetIncident(id); inc.State != api.IncidentResolved {
		t.Fatal("clean compliance report left the policy incident open")
	}
}

func TestAnalyzerIncidentsIgnoreComplianceReports(t *testing.T) {
	s, _ := NewStore("")
	news := ingest(s, "c1", []mesh.Finding{finding("c1", "a", "x", time.Now())})
	set := policy.NewPolicySet(nil)
	s.IngestCompliance(complianceReport("c1", set.Version), true, nil)
	if inc, _ := s.GetIncident(news[0].ID); inc.State != api.IncidentOpen {
		t.Fatal("compliance report resolved an analyzer incident")
	}
}

func TestComplianceStatusMarksStaleReports(t *testing.T) {
	s, _ := NewStore("")
	s.IngestCompliance(complianceReport("c1", "old"), true, nil)
	s.IngestCompliance(complianceReport("c2", "new"), true, nil)
	got := s.ComplianceStatuses(func(string) string { return "new" })
	if len(got) != 2 || !got[0].Stale || got[1].Stale {
		t.Fatalf("stale flags wrong: %+v", got)
	}
}

func TestTraceRecordsLifecycleAndIsBounded(t *testing.T) {
	s, _ := NewStore("")
	news := ingest(s, "c1", []mesh.Finding{finding("c1", "a", "x", time.Now())})
	id := news[0].ID
	s.Record(id, api.TraceEvent{Kind: api.TraceLLMExplain, Detail: map[string]any{"response": strings.Repeat("x", maxTraceStringBytes+10)}})
	s.Record("inc-unknown", api.TraceEvent{Kind: api.TraceLLMExplain})

	events, ok := s.Trace(id)
	if !ok || len(events) != 2 || events[0].Kind != api.TraceIncidentOpened {
		t.Fatalf("trace = %+v", events)
	}
	if resp := events[1].Detail["response"].(string); !strings.Contains(resp, "[truncated by talam: 10 more bytes]") {
		t.Errorf("long detail not truncated: %d bytes", len(resp))
	}
	if _, ok := s.Trace("inc-unknown"); ok {
		t.Error("trace for unknown incident")
	}

	for i := 0; i < maxTraceEventsPerIncident+5; i++ {
		s.Record(id, api.TraceEvent{Kind: api.TraceMCPCall})
	}
	if events, _ := s.Trace(id); len(events) != maxTraceEventsPerIncident {
		t.Errorf("trace not bounded: %d events", len(events))
	}
}

func TestParsePolicyValidation(t *testing.T) {
	future := time.Now().Add(24 * time.Hour).UTC().Format(time.RFC3339)
	tests := []struct {
		name    string
		spec    string
		wantErr string
	}{
		{"minimal", `{"check":{"id":"istio.mtls.strict"}}`, ""},
		{"missing check", `{"severity":"Critical"}`, "check.id"},
		{"bad severity", `{"check":{"id":"x"},"severity":"Urgent"}`, "severity"},
		{"exemption without reason", `{"check":{"id":"x"},"exemptions":[{"namespace":"a","approvedBy":"b","expires":"` + future + `"}]}`, "reason"},
		{"exemption without expiry", `{"check":{"id":"x"},"exemptions":[{"namespace":"a","reason":"r","approvedBy":"b"}]}`, "expires"},
		{"exemption name without kind", `{"check":{"id":"x"},"exemptions":[{"namespace":"a","name":"n","reason":"r","approvedBy":"b","expires":"` + future + `"}]}`, "kind"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var spec map[string]any
			if err := json.Unmarshal([]byte(tt.spec), &spec); err != nil {
				t.Fatal(err)
			}
			p, err := ParsePolicy("p", spec)
			if tt.wantErr == "" {
				if err != nil {
					t.Fatalf("unexpected error %v", err)
				}
				if p.Name != "p" || p.Severity != mesh.SeverityWarning {
					t.Errorf("defaults not applied: %+v", p)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("error %v, want it to mention %q", err, tt.wantErr)
			}
		})
	}
}

// offlineProvider fails every LLM call, so incidents opened by these tests
// go through the orchestrator without network access.
type offlineProvider struct{}

func (offlineProvider) Name() string { return "offline" }
func (offlineProvider) Complete(context.Context, string, string) (string, error) {
	return "", errors.New("offline")
}

func TestTraceEvictionKeepsAuditEvents(t *testing.T) {
	s, _ := NewStore("")
	news := ingest(s, "c1", []mesh.Finding{finding("c1", "a", "x", time.Now())})
	id := news[0].ID
	s.Record(id, api.TraceEvent{Kind: api.TraceProposalDecided, Summary: "alice approved"})
	for i := 0; i < 3*maxTraceEventsPerIncident; i++ {
		s.Record(id, api.TraceEvent{Kind: api.TraceLLMExplain})
	}
	events, _ := s.Trace(id)
	if len(events) != maxTraceEventsPerIncident {
		t.Fatalf("trace has %d events", len(events))
	}
	if events[0].Kind != api.TraceIncidentOpened || events[1].Kind != api.TraceProposalDecided {
		t.Errorf("audit events evicted: first two are %s, %s", events[0].Kind, events[1].Kind)
	}
}

func TestRecordDefersPersistenceUntilFlush(t *testing.T) {
	path := t.TempDir() + "/store.json"
	s, _ := NewStore(path)
	news := ingest(s, "c1", []mesh.Finding{finding("c1", "a", "x", time.Now())})
	s.Record(news[0].ID, api.TraceEvent{Kind: api.TraceMCPCall, Summary: "deferred"})

	reloaded, _ := NewStore(path)
	if ev, _ := reloaded.Trace(news[0].ID); len(ev) != 1 {
		t.Fatalf("Record wrote the store file itself (%d events on disk)", len(ev))
	}
	s.Flush()
	reloaded, _ = NewStore(path)
	if ev, _ := reloaded.Trace(news[0].ID); len(ev) != 2 || ev[1].Summary != "deferred" {
		t.Fatalf("Flush didn't persist the trace: %+v", ev)
	}
}
