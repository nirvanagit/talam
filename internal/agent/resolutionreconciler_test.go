package agent

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/client-go/dynamic"
	k8stesting "k8s.io/client-go/testing"
)

func newFakeMeshResolution(namespace, name, incidentRef, serverProposalID string, approved bool) *unstructured.Unstructured {
	return &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "talam.dev/v1alpha1",
		"kind":       "MeshResolution",
		"metadata":   map[string]any{"name": name, "namespace": namespace},
		"spec": map[string]any{
			"incidentRef":           incidentRef,
			"serverProposalId":      serverProposalID,
			"target":                map[string]any{"kind": "DestinationRule", "namespace": "demo", "name": "httpbin"},
			"targetResourceVersion": "10",
			"riskTier":              "Low",
			"patch": []any{
				map[string]any{"op": "replace", "path": "/spec/subsets/1/labels/version", "value": "v2-fixed"},
			},
			"approved": approved,
		},
		"status": map[string]any{
			"phase": "Pending",
		},
	}}
}

// fakeOutcomeServer records outcome POSTs and answers with whatever status
// the test sets.
type fakeOutcomeServer struct {
	*httptest.Server
	mu       sync.Mutex
	status   int
	received []map[string]any
}

func newFakeOutcomeServer(t *testing.T, status int) *fakeOutcomeServer {
	t.Helper()
	f := &fakeOutcomeServer{status: status}
	f.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		f.mu.Lock()
		defer f.mu.Unlock()
		body["path"] = r.URL.Path
		f.received = append(f.received, body)
		w.WriteHeader(f.status)
	}))
	t.Cleanup(f.Close)
	return f
}

func (f *fakeOutcomeServer) setStatus(s int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.status = s
}

func (f *fakeOutcomeServer) calls() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.received)
}

func newTestReconciler(fake dynamic.Interface, srv *fakeOutcomeServer, now *time.Time) *ResolutionReconciler {
	return &ResolutionReconciler{
		Namespace:       "talam-system",
		Dynamic:         fake,
		OutcomeReporter: &OutcomeReporter{ServerURL: srv.URL, Client: srv.Client(), Log: testLogger()},
		Log:             testLogger(),
		Now:             func() time.Time { return *now },
	}
}

func withStatus(res *unstructured.Unstructured, status map[string]any) *unstructured.Unstructured {
	res.Object["status"] = status
	return res
}

func statusString(t *testing.T, obj *unstructured.Unstructured, field string) string {
	t.Helper()
	v, _, _ := unstructured.NestedString(obj.Object, "status", field)
	return v
}

func TestResolutionReconcilerSkipsResolutionWithNoOutcomeYet(t *testing.T) {
	// No external system has reported anything yet — the reconciler must not
	// invent an outcome or call talam-server.
	fake := newFakeDynamicClient(newFakeMeshResolution("talam-system", "prop-1", "inc-1", "prop-1", true))
	srv := newFakeOutcomeServer(t, http.StatusOK)
	now := time.Now()
	newTestReconciler(fake, srv, &now).reconcileOnce(context.Background())

	if srv.calls() != 0 {
		t.Fatal("a resolution with no status.outcome must never trigger an outcome report")
	}
}

func TestResolutionReconcilerRelaysOutcomeAndRecordsWhatWasSent(t *testing.T) {
	res := withStatus(newFakeMeshResolution("talam-system", "prop-1", "inc-1", "prop-1", true),
		map[string]any{"phase": "Approved", "outcome": "Applied", "appliedBy": "argocd", "detail": "synced"})
	fake := newFakeDynamicClient(res)
	srv := newFakeOutcomeServer(t, http.StatusOK)
	now := time.Now()
	newTestReconciler(fake, srv, &now).reconcileOnce(context.Background())

	if srv.calls() != 1 || srv.received[0]["path"] != "/v1/proposals/prop-1/outcome" || srv.received[0]["success"] != true {
		t.Fatalf("expected one successful-outcome report, got %v", srv.received)
	}
	live := getFakeResolution(t, fake, "prop-1")
	if got := statusString(t, live, "reportedOutcome"); got != "Applied" {
		t.Errorf("reportedOutcome must record the value sent, got %q", got)
	}
	if got := statusString(t, live, "phase"); got != "Applied" {
		t.Errorf("expected phase copied from outcome, got %q", got)
	}
}

func TestResolutionReconcilerSkipsAlreadyReportedOutcome(t *testing.T) {
	res := withStatus(newFakeMeshResolution("talam-system", "prop-1", "inc-1", "prop-1", true),
		map[string]any{"phase": "Applied", "outcome": "Applied", "reportedOutcome": "Applied"})
	fake := newFakeDynamicClient(res)
	srv := newFakeOutcomeServer(t, http.StatusOK)
	now := time.Now()
	newTestReconciler(fake, srv, &now).reconcileOnce(context.Background())

	if srv.calls() != 0 {
		t.Fatal("an outcome equal to reportedOutcome must not be re-reported")
	}
}

func TestResolutionReconcilerRelaysCorrectedOutcome(t *testing.T) {
	// Failed was relayed earlier; the external system then retried and
	// succeeded. The new outcome must reach the server.
	res := withStatus(newFakeMeshResolution("talam-system", "prop-1", "inc-1", "prop-1", true),
		map[string]any{"phase": "Failed", "outcome": "Applied", "reportedOutcome": "Failed"})
	fake := newFakeDynamicClient(res)
	srv := newFakeOutcomeServer(t, http.StatusOK)
	now := time.Now()
	newTestReconciler(fake, srv, &now).reconcileOnce(context.Background())

	if srv.calls() != 1 || srv.received[0]["success"] != true {
		t.Fatalf("a corrected outcome must be relayed, got %v", srv.received)
	}
	if got := statusString(t, getFakeResolution(t, fake, "prop-1"), "reportedOutcome"); got != "Applied" {
		t.Errorf("expected reportedOutcome updated to Applied, got %q", got)
	}
}

func TestResolutionReconcilerStopsRetryingPermanentRejection(t *testing.T) {
	res := withStatus(newFakeMeshResolution("talam-system", "prop-1", "inc-1", "prop-1", true),
		map[string]any{"phase": "Approved", "outcome": "Applied"})
	fake := newFakeDynamicClient(res)
	srv := newFakeOutcomeServer(t, http.StatusNotFound)
	now := time.Now()
	rr := newTestReconciler(fake, srv, &now)

	rr.reconcileOnce(context.Background())
	live := getFakeResolution(t, fake, "prop-1")
	if statusString(t, live, "relayError") == "" || statusString(t, live, "relayErrorOutcome") != "Applied" {
		t.Fatalf("a 404 must be recorded as a relay error for this outcome, got status %v", live.Object["status"])
	}
	if statusString(t, live, "reportedOutcome") != "" {
		t.Error("a rejected relay must not be recorded as reported")
	}

	// Much later, the same outcome must still not be retried.
	now = now.Add(time.Hour)
	rr.reconcileOnce(context.Background())
	if srv.calls() != 1 {
		t.Fatalf("a permanently rejected outcome must not be retried, got %d calls", srv.calls())
	}

	// A different outcome is a new report and is relayed.
	srv.setStatus(http.StatusOK)
	_ = unstructured.SetNestedField(live.Object, "Failed", "status", "outcome")
	if _, err := fake.Resource(gvrMeshResolution).Namespace("talam-system").UpdateStatus(context.Background(), live, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	rr.reconcileOnce(context.Background())
	live = getFakeResolution(t, fake, "prop-1")
	if srv.calls() != 2 || statusString(t, live, "reportedOutcome") != "Failed" || statusString(t, live, "relayError") != "" {
		t.Fatalf("a changed outcome must be relayed and clear the error, got calls=%d status=%v", srv.calls(), live.Object["status"])
	}
}

func TestResolutionReconcilerBacksOffOnTransientFailure(t *testing.T) {
	res := withStatus(newFakeMeshResolution("talam-system", "prop-1", "inc-1", "prop-1", true),
		map[string]any{"phase": "Approved", "outcome": "Applied"})
	fake := newFakeDynamicClient(res)
	srv := newFakeOutcomeServer(t, http.StatusServiceUnavailable)
	now := time.Now()
	rr := newTestReconciler(fake, srv, &now)

	rr.reconcileOnce(context.Background()) // fails; next try in 5s
	rr.reconcileOnce(context.Background()) // still inside the backoff window
	if srv.calls() != 1 {
		t.Fatalf("expected no retry inside the backoff window, got %d calls", srv.calls())
	}
	if statusString(t, getFakeResolution(t, fake, "prop-1"), "relayError") != "" {
		t.Error("a transient failure must not be recorded as a permanent relay error")
	}

	now = now.Add(5 * time.Second)
	rr.reconcileOnce(context.Background()) // fails again; next try in 10s
	now = now.Add(5 * time.Second)
	rr.reconcileOnce(context.Background()) // only 5s of 10s elapsed
	if srv.calls() != 2 {
		t.Fatalf("expected the second backoff to double, got %d calls", srv.calls())
	}

	srv.setStatus(http.StatusOK)
	now = now.Add(5 * time.Second)
	rr.reconcileOnce(context.Background())
	if srv.calls() != 3 || statusString(t, getFakeResolution(t, fake, "prop-1"), "reportedOutcome") != "Applied" {
		t.Fatalf("expected a successful retry once the backoff elapsed, got %d calls", srv.calls())
	}
}

func TestResolutionReconcilerStatusPatchIsConditional(t *testing.T) {
	// The status write must carry the object's resourceVersion, so an outcome
	// written between our read and our write conflicts instead of being
	// marked reported without ever being sent.
	res := withStatus(newFakeMeshResolution("talam-system", "prop-1", "inc-1", "prop-1", true),
		map[string]any{"phase": "Approved", "outcome": "Applied"})
	res.SetResourceVersion("42")
	fake := newFakeDynamicClient(res)
	srv := newFakeOutcomeServer(t, http.StatusOK)
	now := time.Now()
	newTestReconciler(fake, srv, &now).reconcileOnce(context.Background())

	var patched bool
	for _, a := range fake.Actions() {
		p, ok := a.(k8stesting.PatchAction)
		if !ok || p.GetSubresource() != "status" {
			continue
		}
		var body struct {
			Metadata struct {
				ResourceVersion string `json:"resourceVersion"`
			} `json:"metadata"`
		}
		if err := json.Unmarshal(p.GetPatch(), &body); err != nil {
			t.Fatal(err)
		}
		if body.Metadata.ResourceVersion != "42" {
			t.Fatalf("status patch must be conditional on resourceVersion 42, got %q", body.Metadata.ResourceVersion)
		}
		patched = true
	}
	if !patched {
		t.Fatal("expected a status patch")
	}
}

func getFakeResolution(t *testing.T, fake dynamic.Interface, name string) *unstructured.Unstructured {
	t.Helper()
	obj, err := fake.Resource(gvrMeshResolution).Namespace("talam-system").Get(context.Background(), name, metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	return obj
}

func TestResolutionReconcilerForgetsBackoffOfDeletedResolutions(t *testing.T) {
	res := withStatus(newFakeMeshResolution("talam-system", "prop-1", "inc-1", "prop-1", true),
		map[string]any{"phase": "Approved", "outcome": "Applied"})
	fake := newFakeDynamicClient(res)
	srv := newFakeOutcomeServer(t, http.StatusServiceUnavailable)
	now := time.Now()
	rr := newTestReconciler(fake, srv, &now)

	rr.reconcileOnce(context.Background())
	if len(rr.backoff) != 1 {
		t.Fatalf("expected a backoff entry after a transient failure, got %d", len(rr.backoff))
	}
	if err := fake.Resource(gvrMeshResolution).Namespace("talam-system").Delete(context.Background(), "prop-1", metav1.DeleteOptions{}); err != nil {
		t.Fatal(err)
	}
	rr.reconcileOnce(context.Background())
	if len(rr.backoff) != 0 {
		t.Fatalf("backoff kept %d entries for deleted resolutions", len(rr.backoff))
	}
}
