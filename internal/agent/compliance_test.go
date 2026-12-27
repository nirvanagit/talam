package agent

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/nirvanagit/talam/internal/istiostate"
	ipolicy "github.com/nirvanagit/talam/internal/policy"
	policyistio "github.com/nirvanagit/talam/internal/policy/istio"
	"github.com/nirvanagit/talam/pkg/mesh"
	"github.com/nirvanagit/talam/pkg/policy"
)

type fakePolicyServer struct {
	mu       sync.Mutex
	set      policy.PolicySet
	down     bool
	accepted bool // answer reports with 202 (stored, not applied)
	setPath  string
	reports  []policy.ComplianceReport
}

func (f *fakePolicyServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.down {
		http.Error(w, "down", http.StatusServiceUnavailable)
		return
	}
	switch {
	case r.Method == http.MethodGet:
		f.setPath = r.URL.Path
		_ = json.NewEncoder(w).Encode(f.set)
	case r.Method == http.MethodPost && r.URL.Path == "/v1/compliance":
		var rep policy.ComplianceReport
		_ = json.NewDecoder(r.Body).Decode(&rep)
		f.reports = append(f.reports, rep)
		if f.accepted {
			w.WriteHeader(http.StatusAccepted)
		}
	default:
		http.NotFound(w, r)
	}
}

func TestComplianceFetchesEvaluatesAndReportsOnChange(t *testing.T) {
	fake := &fakePolicyServer{set: policy.NewPolicySet([]policy.Policy{
		{Name: "mtls", Check: policy.CheckRef{ID: "istio.mtls.strict"}},
	})}
	ts := httptest.NewServer(fake)
	defer ts.Close()

	clock := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	c := &Compliance{
		ServerURL: ts.URL, Cluster: "prod east",
		Engine: ipolicy.NewEngine(policyistio.All()...),
		Client: ts.Client(), Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Now:    func() time.Time { return clock },
		Resend: 5 * time.Minute,
	}
	snap := &mesh.MeshSnapshot{
		Backend: mesh.BackendIstio, Cluster: "prod east",
		Core:         mesh.CoreState{Namespaces: []mesh.Namespace{{Name: "shop"}}},
		BackendState: &istiostate.State{},
	}

	c.Evaluate(context.Background(), snap)
	if fake.setPath != "/v1/policysets/prod%20east" && fake.setPath != "/v1/policysets/prod east" {
		t.Errorf("fetched %q", fake.setPath)
	}
	if len(fake.reports) != 1 || fake.reports[0].Summaries[0].Status != policy.StatusNonCompliant {
		t.Fatalf("reports = %+v", fake.reports)
	}

	// Unchanged posture inside the resend window: not resent.
	clock = clock.Add(time.Minute)
	c.Evaluate(context.Background(), snap)
	if len(fake.reports) != 1 {
		t.Fatalf("unchanged report resent: %d", len(fake.reports))
	}

	// Server down: the last known set is still evaluated, and the changed
	// posture is sent once the server is back.
	fake.down = true
	snap.BackendState = &istiostate.State{PeerAuthentications: []istiostate.PeerAuthentication{
		{Namespace: "istio-system", Name: "default", Mode: "STRICT"},
	}}
	c.Evaluate(context.Background(), snap)
	fake.down = false
	c.Evaluate(context.Background(), snap)
	if len(fake.reports) != 2 || fake.reports[1].Summaries[0].Status != policy.StatusCompliant {
		t.Fatalf("changed posture not reported: %+v", fake.reports)
	}

	// Unchanged, but past the resend window: sent again.
	clock = clock.Add(6 * time.Minute)
	c.Evaluate(context.Background(), snap)
	if len(fake.reports) != 3 {
		t.Fatalf("keepalive resend missing: %d reports", len(fake.reports))
	}
}

func TestComplianceWithoutAnySetReportsNothing(t *testing.T) {
	fake := &fakePolicyServer{down: true}
	ts := httptest.NewServer(fake)
	defer ts.Close()
	c := &Compliance{
		ServerURL: ts.URL, Cluster: "c1", Engine: ipolicy.NewEngine(),
		Client: ts.Client(), Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	c.Evaluate(context.Background(), &mesh.MeshSnapshot{Backend: mesh.BackendIstio, Cluster: "c1"})
	if len(fake.reports) != 0 {
		t.Fatal("reported compliance without ever receiving a policy set")
	}
}

// A 202 means the server stored the report without acting on it; the agent
// must resend on the next scan, not wait for the keepalive interval.
func TestComplianceResendsReportsTheServerDidNotApply(t *testing.T) {
	fake := &fakePolicyServer{accepted: true, set: policy.NewPolicySet([]policy.Policy{
		{Name: "mtls", Check: policy.CheckRef{ID: "istio.mtls.strict"}},
	})}
	ts := httptest.NewServer(fake)
	defer ts.Close()
	c := &Compliance{
		ServerURL: ts.URL, Cluster: "c1", Engine: ipolicy.NewEngine(policyistio.All()...),
		Client: ts.Client(), Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	snap := &mesh.MeshSnapshot{
		Backend: mesh.BackendIstio, Cluster: "c1",
		Core:         mesh.CoreState{Namespaces: []mesh.Namespace{{Name: "shop"}}},
		BackendState: &istiostate.State{},
	}
	c.Evaluate(context.Background(), snap)
	c.Evaluate(context.Background(), snap)
	if len(fake.reports) != 2 {
		t.Fatalf("unchanged report after a 202 sent %d times in two scans, want 2", len(fake.reports))
	}
	fake.accepted = false
	c.Evaluate(context.Background(), snap)
	c.Evaluate(context.Background(), snap)
	if len(fake.reports) != 3 {
		t.Fatalf("after a 200 the unchanged report must not be resent; got %d sends", len(fake.reports))
	}
}
