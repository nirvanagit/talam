package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/nirvanagit/talam/internal/server/llm"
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
			s = &policy.PolicySummary{Policy: res.Policy, Status: policy.StatusCompliant}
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
	s.Ingest(api.ReportRequest{Cluster: "c1"})
	if inc, _ := s.GetIncident(id); inc.State != api.IncidentOpen {
		t.Fatal("findings report resolved a policy incident")
	}
	// …nor can an agent create one through the findings path.
	if news := s.Ingest(api.ReportRequest{Cluster: "c1", Findings: []mesh.Finding{policyFinding("c1", "spoofed", "x")}}); len(news) != 0 {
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
	news := s.Ingest(api.ReportRequest{Cluster: "c1", Findings: []mesh.Finding{finding("c1", "a", "x", time.Now())}})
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
	news := s.Ingest(api.ReportRequest{Cluster: "c1", Findings: []mesh.Finding{finding("c1", "a", "x", time.Now())}})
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

func TestComplianceHTTPRoundTrip(t *testing.T) {
	store, _ := NewStore("")
	reg := NewPolicyRegistry(nil, "", slog.New(slog.NewTextHandler(io.Discard, nil)))
	reg.Set([]policy.Policy{
		{Name: "everywhere", Check: policy.CheckRef{ID: "istio.mtls.strict"}},
		{Name: "only-c2", Check: policy.CheckRef{ID: "istio.mtls.strict"}, Clusters: policy.ClusterSelector{Names: []string{"c2"}}},
	})
	srv := &Server{Store: store, Policies: reg, Orchestrator: &Orchestrator{Store: store}}
	ts := httptest.NewServer(srv.Routes())
	defer ts.Close()

	resp, err := http.Get(ts.URL + "/v1/policysets/c1")
	if err != nil {
		t.Fatal(err)
	}
	var set policy.PolicySet
	_ = json.NewDecoder(resp.Body).Decode(&set)
	resp.Body.Close()
	if len(set.Policies) != 1 || set.Policies[0].Name != "everywhere" {
		t.Fatalf("c1 got policies %+v", set.Policies)
	}

	body, _ := json.Marshal(complianceReport("c1", set.Version, policy.Result{Policy: "everywhere", Status: policy.StatusCompliant}))
	resp, err = http.Post(ts.URL+"/v1/compliance", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("POST /v1/compliance: %s", resp.Status)
	}

	resp, _ = http.Get(ts.URL + "/v1/compliance")
	var statuses []api.ComplianceStatus
	_ = json.NewDecoder(resp.Body).Decode(&statuses)
	resp.Body.Close()
	if len(statuses) != 1 || statuses[0].Stale || statuses[0].Report.Cluster != "c1" {
		t.Fatalf("statuses = %+v", statuses)
	}

	resp, _ = http.Post(ts.URL+"/v1/compliance", "application/json", strings.NewReader(`{"results":[]}`))
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("report without cluster: %s", resp.Status)
	}
}

func newTestServer(t *testing.T, reg *PolicyRegistry) (*Store, *httptest.Server) {
	t.Helper()
	store, _ := NewStore("")
	gw := &llm.Gateway{ProviderFunc: func() llm.Provider { return offlineProvider{} }}
	srv := &Server{Store: store, Policies: reg, Orchestrator: &Orchestrator{
		Store: store, Gateway: gw, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
	}}
	ts := httptest.NewServer(srv.Routes())
	t.Cleanup(ts.Close)
	return store, ts
}

// offlineProvider fails every LLM call, so incidents opened by these tests
// go through the orchestrator without network access.
type offlineProvider struct{}

func (offlineProvider) Name() string { return "offline" }
func (offlineProvider) Complete(context.Context, string, string) (string, error) {
	return "", errors.New("offline")
}

// postReport posts a report and checks the status: 200 when the server acts
// on it, 202 when it only stores it.
func postReport(t *testing.T, ts *httptest.Server, r policy.ComplianceReport, wantStatus int) {
	t.Helper()
	body, _ := json.Marshal(r)
	resp, err := http.Post(ts.URL+"/v1/compliance", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != wantStatus {
		t.Fatalf("POST /v1/compliance: %s, want %d", resp.Status, wantStatus)
	}
}

// Before the registry has read TalamPolicy objects it doesn't know the
// policies, which is not the same as there being none.
func TestUnloadedRegistryServesNoSetAndResolvesNothing(t *testing.T) {
	reg := NewPolicyRegistry(nil, "", slog.New(slog.NewTextHandler(io.Discard, nil)))
	store, ts := newTestServer(t, reg)
	news := store.IngestCompliance(complianceReport("c1", "v1"), true, []mesh.Finding{policyFinding("c1", "mtls", "shop")})

	resp, err := http.Get(ts.URL + "/v1/policysets/c1")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("unloaded registry answered %s, want 503", resp.Status)
	}

	// An empty report posted meanwhile must not close the incident.
	postReport(t, ts, complianceReport("c1", policy.NewPolicySet(nil).Version), http.StatusAccepted)
	if inc, _ := store.GetIncident(news[0].ID); inc.State != api.IncidentOpen {
		t.Fatal("report ingested before policies were loaded resolved a policy incident")
	}

	resp, _ = http.Get(ts.URL + "/v1/compliance")
	var statuses []api.ComplianceStatus
	_ = json.NewDecoder(resp.Body).Decode(&statuses)
	resp.Body.Close()
	if len(statuses) != 1 || !statuses[0].Stale {
		t.Errorf("report should show as stale while policies are unknown: %+v", statuses)
	}

	resp, _ = http.Get(ts.URL + "/v1/policies")
	var list PolicyList
	_ = json.NewDecoder(resp.Body).Decode(&list)
	resp.Body.Close()
	if list.Loaded {
		t.Error("policy list claims loaded")
	}
}

func TestReportForOlderPolicySetResolvesNothing(t *testing.T) {
	reg := NewPolicyRegistry(nil, "", slog.New(slog.NewTextHandler(io.Discard, nil)))
	reg.Set([]policy.Policy{{Name: "mtls", Check: policy.CheckRef{ID: "istio.mtls.strict"}, RaiseIncident: true}})
	store, ts := newTestServer(t, reg)
	current := reg.SetFor("c1")

	nc := policy.Result{Policy: "mtls", Status: policy.StatusNonCompliant, Target: mesh.ResourceRef{Kind: "Namespace", Namespace: "shop", Name: "shop"}}
	postReport(t, ts, complianceReport("c1", current.Version, nc), http.StatusOK)
	open := store.ListIncidents("c1")
	if len(open) != 1 {
		t.Fatalf("want 1 policy incident from a current report, got %d", len(open))
	}

	// A clean report that evaluated a different set version doesn't count.
	postReport(t, ts, complianceReport("c1", "some-older-version", policy.Result{Policy: "mtls", Status: policy.StatusCompliant}), http.StatusAccepted)
	if inc, _ := store.GetIncident(open[0].ID); inc.State != api.IncidentOpen {
		t.Fatal("report for an older policy set resolved an incident")
	}
	postReport(t, ts, complianceReport("c1", current.Version, policy.Result{Policy: "mtls", Status: policy.StatusCompliant}), http.StatusOK)
	if inc, _ := store.GetIncident(open[0].ID); inc.State != api.IncidentResolved {
		t.Fatal("current clean report didn't resolve the incident")
	}
}

func TestTraceEvictionKeepsAuditEvents(t *testing.T) {
	s, _ := NewStore("")
	news := s.Ingest(api.ReportRequest{Cluster: "c1", Findings: []mesh.Finding{finding("c1", "a", "x", time.Now())}})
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
	news := s.Ingest(api.ReportRequest{Cluster: "c1", Findings: []mesh.Finding{finding("c1", "a", "x", time.Now())}})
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
