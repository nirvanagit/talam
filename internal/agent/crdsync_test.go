package agent

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/client-go/dynamic"
	k8stesting "k8s.io/client-go/testing"

	"github.com/nirvanagit/talam/pkg/api"
	"github.com/nirvanagit/talam/pkg/mesh"
)

func newTestServer(t *testing.T, incidents []api.Incident, proposals []api.RemediationProposal) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/incidents":
			_ = json.NewEncoder(w).Encode(incidents)
		case "/v1/proposals":
			_ = json.NewEncoder(w).Encode(proposals)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestCRDSyncCreatesIncidentAndResolution(t *testing.T) {
	inc := api.Incident{
		ID:          "inc-1",
		Fingerprint: "fp1",
		State:       api.IncidentOpen,
		Findings:    []mesh.Finding{{AnalyzerID: "a", Cluster: "kind-local", Resource: mesh.ResourceRef{Kind: "DestinationRule", Namespace: "demo", Name: "httpbin"}}},
		FirstSeen:   time.Now(),
		LastSeen:    time.Now(),
		Explanation: "root cause",
	}
	prop := api.RemediationProposal{
		ID:                    "prop-1",
		IncidentID:            "inc-1",
		Cluster:               "kind-local",
		Target:                mesh.ResourceRef{Kind: "DestinationRule", Namespace: "demo", Name: "httpbin"},
		TargetResourceVersion: "10",
		RiskTier:              api.RiskLow,
		Patch:                 []api.JSONPatchOp{{Op: "remove", Path: "/spec/subsets/1"}},
		State:                 api.ProposalApproved,
	}
	srv := newTestServer(t, []api.Incident{inc}, []api.RemediationProposal{prop})
	fake := newFakeDynamicClient()
	sync := &CRDSync{ServerURL: srv.URL, Cluster: "kind-local", Namespace: "talam-system", Dynamic: fake, Client: srv.Client(), Log: testLogger()}

	sync.syncOnce(context.Background())

	liveInc, err := fake.Resource(gvrMeshIncident).Namespace("talam-system").Get(context.Background(), "inc-1", metav1.GetOptions{})
	if err != nil {
		t.Fatalf("expected MeshIncident created: %v", err)
	}
	explanation, _, _ := unstructured.NestedString(liveInc.Object, "status", "explanation")
	if explanation != "root cause" {
		t.Errorf("expected synced explanation, got %q", explanation)
	}

	liveRes, err := fake.Resource(gvrMeshResolution).Namespace("talam-system").Get(context.Background(), "prop-1", metav1.GetOptions{})
	if err != nil {
		t.Fatalf("expected MeshResolution created: %v", err)
	}
	approved, _, _ := unstructured.NestedBool(liveRes.Object, "spec", "approved")
	if !approved {
		t.Error("an Approved proposal must sync to spec.approved = true")
	}
	incidentRef, _, _ := unstructured.NestedString(liveRes.Object, "spec", "incidentRef")
	if incidentRef != "inc-1" {
		t.Errorf("expected incidentRef=inc-1, got %q", incidentRef)
	}
}

func TestCRDSyncDoesNotApprovePendingOrRejected(t *testing.T) {
	for _, state := range []api.ProposalState{api.ProposalPending, api.ProposalRejected} {
		prop := api.RemediationProposal{
			ID: "prop-x", IncidentID: "inc-1", Cluster: "kind-local",
			Target: mesh.ResourceRef{Kind: "DestinationRule", Namespace: "demo", Name: "httpbin"},
			State:  state,
		}
		srv := newTestServer(t, nil, []api.RemediationProposal{prop})
		fake := newFakeDynamicClient()
		sync := &CRDSync{ServerURL: srv.URL, Cluster: "kind-local", Namespace: "talam-system", Dynamic: fake, Client: srv.Client(), Log: testLogger()}
		sync.syncOnce(context.Background())

		live, err := fake.Resource(gvrMeshResolution).Namespace("talam-system").Get(context.Background(), "prop-x", metav1.GetOptions{})
		if err != nil {
			t.Fatal(err)
		}
		approved, _, _ := unstructured.NestedBool(live.Object, "spec", "approved")
		if approved {
			t.Errorf("state %s must not sync to spec.approved = true", state)
		}
	}
}

func TestCRDSyncUpdatesPhaseUntilOutcomeReported(t *testing.T) {
	// A resolution created while Pending, whose proposal is later Rejected
	// server-side, must have its status.phase updated to Rejected — nothing
	// else ever touches phase for an object no external system has reported
	// an outcome for.
	res := newFakeMeshResolution("talam-system", "prop-1", "inc-1", "prop-1", false)
	res.Object["status"] = map[string]any{"phase": "Pending"}
	fake := newFakeDynamicClient(res)

	prop := api.RemediationProposal{ID: "prop-1", IncidentID: "inc-1", Cluster: "kind-local", Target: mesh.ResourceRef{Kind: "DestinationRule", Namespace: "demo", Name: "httpbin"}, State: api.ProposalRejected}
	srv := newTestServer(t, nil, []api.RemediationProposal{prop})
	sync := &CRDSync{ServerURL: srv.URL, Cluster: "kind-local", Namespace: "talam-system", Dynamic: fake, Client: srv.Client(), Log: testLogger()}
	sync.syncOnce(context.Background())

	live, err := fake.Resource(gvrMeshResolution).Namespace("talam-system").Get(context.Background(), "prop-1", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	phase, _, _ := unstructured.NestedString(live.Object, "status", "phase")
	if phase != "Rejected" {
		t.Fatalf("expected status.phase synced to Rejected, got %q", phase)
	}
}

func TestCRDSyncDoesNotClobberLocalResolutionStatus(t *testing.T) {
	// Simulates: an external system already reported an outcome for this
	// proposal and set status.outcome = Applied, but the relay to
	// talam-server hasn't landed yet, so the server still reports it as
	// Approved (not yet Applied). Sync must not overwrite the local outcome.
	res := newFakeMeshResolution("talam-system", "prop-1", "inc-1", "prop-1", true)
	res.Object["status"] = map[string]any{"phase": "Applied", "outcome": "Applied"}
	fake := newFakeDynamicClient(res)

	prop := api.RemediationProposal{ID: "prop-1", IncidentID: "inc-1", Cluster: "kind-local", Target: mesh.ResourceRef{Kind: "DestinationRule", Namespace: "demo", Name: "httpbin"}, State: api.ProposalApproved}
	srv := newTestServer(t, nil, []api.RemediationProposal{prop})
	sync := &CRDSync{ServerURL: srv.URL, Cluster: "kind-local", Namespace: "talam-system", Dynamic: fake, Client: srv.Client(), Log: testLogger()}
	sync.syncOnce(context.Background())

	live, err := fake.Resource(gvrMeshResolution).Namespace("talam-system").Get(context.Background(), "prop-1", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	outcome, _, _ := unstructured.NestedString(live.Object, "status", "outcome")
	if outcome != "Applied" {
		t.Fatal("sync must not overwrite status on an existing MeshResolution — status is owned by ResolutionReconciler after an outcome is reported")
	}
}

func syncOne(t *testing.T, fake dynamic.Interface, prop api.RemediationProposal) *unstructured.Unstructured {
	t.Helper()
	srv := newTestServer(t, nil, []api.RemediationProposal{prop})
	sync := &CRDSync{ServerURL: srv.URL, Cluster: "kind-local", Namespace: "talam-system", Dynamic: fake, Client: srv.Client(), Log: testLogger()}
	sync.syncOnce(context.Background())
	live, err := fake.Resource(gvrMeshResolution).Namespace("talam-system").Get(context.Background(), prop.ID, metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	return live
}

func TestCRDSyncRevertsLocallySetApproval(t *testing.T) {
	// Approval happens only on talam-server, where it's attributed to
	// decidedBy. A kubectl-set approved=true on a Pending proposal is
	// overwritten on the next sync rather than silently honored.
	res := newFakeMeshResolution("talam-system", "prop-1", "inc-1", "prop-1", true)
	fake := newFakeDynamicClient(res)
	prop := api.RemediationProposal{ID: "prop-1", IncidentID: "inc-1", Cluster: "kind-local",
		Target: mesh.ResourceRef{Kind: "DestinationRule", Namespace: "demo", Name: "httpbin"}, State: api.ProposalPending}

	live := syncOne(t, fake, prop)
	if approved, _, _ := unstructured.NestedBool(live.Object, "spec", "approved"); approved {
		t.Fatal("a locally set spec.approved must be reverted to the server's decision")
	}
}

func TestCRDSyncMirrorsServerOutcomeWhenNoneLocal(t *testing.T) {
	prop := api.RemediationProposal{ID: "prop-1", IncidentID: "inc-1", Cluster: "kind-local",
		Target: mesh.ResourceRef{Kind: "DestinationRule", Namespace: "demo", Name: "httpbin"}, State: api.ProposalApplied}

	// Recreated object (e.g. deleted by hand): created with the outcome.
	live := syncOne(t, newFakeDynamicClient(), prop)
	for _, f := range []string{"phase", "outcome", "reportedOutcome"} {
		if got, _, _ := unstructured.NestedString(live.Object, "status", f); got != "Applied" {
			t.Errorf("created object: expected status.%s=Applied, got %q", f, got)
		}
	}

	// Object written by the previous agent: performed=true, no outcome. It
	// gets the server's outcome so its incident doesn't flip to incomplete.
	old := newFakeMeshResolution("talam-system", "prop-1", "inc-1", "prop-1", true)
	old.Object["status"] = map[string]any{"phase": "Applied", "performed": true, "outcomeReported": true}
	live = syncOne(t, newFakeDynamicClient(old), prop)
	for _, f := range []string{"outcome", "reportedOutcome"} {
		if got, _, _ := unstructured.NestedString(live.Object, "status", f); got != "Applied" {
			t.Errorf("old object: expected status.%s=Applied, got %q", f, got)
		}
	}
}

func TestCRDSyncUnapprovedApplyIsNotShownAsApproved(t *testing.T) {
	// An external system applied a proposal nobody approved. The server
	// records it as Applied with unapprovedApply; the cluster must show
	// approved=false and carry the flag, not claim it was approved.
	prop := api.RemediationProposal{ID: "prop-1", IncidentID: "inc-1", Cluster: "kind-local",
		Target: mesh.ResourceRef{Kind: "DestinationRule", Namespace: "demo", Name: "httpbin"},
		State:  api.ProposalApplied, UnapprovedApply: true}
	live := syncOne(t, newFakeDynamicClient(), prop)
	if approved, _, _ := unstructured.NestedBool(live.Object, "spec", "approved"); approved {
		t.Error("an unapproved apply must not show spec.approved=true")
	}
	if flag, _, _ := unstructured.NestedBool(live.Object, "spec", "unapprovedApply"); !flag {
		t.Error("spec.unapprovedApply must mirror the server's audit flag")
	}

	prop.UnapprovedApply = false
	live = syncOne(t, newFakeDynamicClient(), prop)
	if approved, _, _ := unstructured.NestedBool(live.Object, "spec", "approved"); !approved {
		t.Error("an approved-then-applied proposal must show spec.approved=true")
	}
}

func TestCRDSyncStatusPatchIsConditional(t *testing.T) {
	res := newFakeMeshResolution("talam-system", "prop-1", "inc-1", "prop-1", false)
	res.SetResourceVersion("7")
	fake := newFakeDynamicClient(res)
	prop := api.RemediationProposal{ID: "prop-1", IncidentID: "inc-1", Cluster: "kind-local",
		Target: mesh.ResourceRef{Kind: "DestinationRule", Namespace: "demo", Name: "httpbin"}, State: api.ProposalRejected}
	syncOne(t, fake, prop)

	var checked bool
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
		if body.Metadata.ResourceVersion == "" {
			t.Fatal("CRDSync's status patch must carry a resourceVersion precondition")
		}
		checked = true
	}
	if !checked {
		t.Fatal("expected a status patch")
	}
}
