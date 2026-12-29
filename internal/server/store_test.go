package server

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/nirvanagit/talam/pkg/api"
	"github.com/nirvanagit/talam/pkg/mesh"
)

func finding(cluster, id, resource string, t time.Time) mesh.Finding {
	return mesh.Finding{
		AnalyzerID: id,
		Severity:   mesh.SeverityCritical,
		Resource:   mesh.ResourceRef{Kind: "DestinationRule", Namespace: "demo", Name: resource},
		DetectedAt: t,
		Cluster:    cluster,
	}
}

// ingest applies a findings report in which every analyzer ran, except
// those listed in failed.
func ingest(s *Store, cluster string, findings []mesh.Finding, failed ...string) []api.Incident {
	news, _ := s.IngestFindings(cluster, "", findings, func(id string) bool { return !slices.Contains(failed, id) })
	return news
}

// Only an analyzer that ran can resolve its incidents (ADR-0010): one that
// was skipped, errored or isn't in the report didn't look.
func TestIngestResolvesOnlyForAnalyzersThatRan(t *testing.T) {
	s, _ := NewStore("")
	ingest(s, "c1", []mesh.Finding{finding("c1", "a", "x", time.Now()), finding("c1", "b", "y", time.Now())})
	ran := map[string]bool{"a": false, "b": true}
	s.IngestFindings("c1", "", nil, func(id string) bool { return ran[id] })
	for _, inc := range s.ListIncidents("c1") {
		want := api.IncidentOpen
		if inc.Findings[0].AnalyzerID == "b" {
			want = api.IncidentResolved
		}
		if inc.State != want {
			t.Errorf("incident from %s is %s, want %s", inc.Findings[0].AnalyzerID, inc.State, want)
		}
	}
}

// Versions are content hashes: a report identical to the last one applied
// for the cluster changes nothing and isn't applied again.
func TestIngestSkipsTheVersionAlreadyApplied(t *testing.T) {
	s, _ := NewStore("")
	all := func(string) bool { return true }
	f := []mesh.Finding{finding("c1", "a", "x", time.Now())}
	if news, applied := s.IngestFindings("c1", "v1", f, all); !applied || len(news) != 1 {
		t.Fatalf("first report: applied=%v new=%d", applied, len(news))
	}
	if _, applied := s.IngestFindings("c1", "v1", f, all); applied {
		t.Fatal("the same version was applied twice")
	}
	if got := s.ListIncidents("c1")[0].Findings; len(got) != 1 {
		t.Fatalf("finding history grew to %d on an unchanged report", len(got))
	}
	if _, applied := s.IngestFindings("c2", "v1", f, all); !applied {
		t.Fatal("versions are per cluster")
	}
}

func TestIngestCreatesOneIncidentPerFingerprint(t *testing.T) {
	s, err := NewStore("")
	if err != nil {
		t.Fatal(err)
	}
	t0 := time.Now()
	news := ingest(s, "c1", []mesh.Finding{
		finding("c1", "a", "x", t0),
	})
	if len(news) != 1 {
		t.Fatalf("expected 1 new incident, got %d", len(news))
	}

	// Same fingerprint reported again on the next tick: no new incident.
	news = ingest(s, "c1", []mesh.Finding{
		finding("c1", "a", "x", t0.Add(time.Minute)),
	})
	if len(news) != 0 {
		t.Fatalf("expected 0 new incidents on repeat, got %d", len(news))
	}
	if len(s.Incidents) != 1 {
		t.Fatalf("expected 1 incident total, got %d", len(s.Incidents))
	}
}

func TestIngestResolvesIncidentWhenFindingClears(t *testing.T) {
	s, err := NewStore("")
	if err != nil {
		t.Fatal(err)
	}
	t0 := time.Now()
	ingest(s, "c1", []mesh.Finding{finding("c1", "a", "x", t0)})

	// Next scan reports nothing for c1: the incident should resolve.
	ingest(s, "c1", nil)

	incidents := s.ListIncidents("")
	if len(incidents) != 1 || incidents[0].State != api.IncidentResolved {
		t.Fatalf("expected the incident to resolve, got %+v", incidents)
	}
}

func TestIngestReopensResolvedIncident(t *testing.T) {
	s, err := NewStore("")
	if err != nil {
		t.Fatal(err)
	}
	t0 := time.Now()
	ingest(s, "c1", []mesh.Finding{finding("c1", "a", "x", t0)})
	ingest(s, "c1", nil) // resolves

	news := ingest(s, "c1", []mesh.Finding{finding("c1", "a", "x", t0.Add(time.Hour))})
	if len(news) != 1 {
		t.Fatalf("reopening a resolved incident should be treated as new for LLM purposes, got %d", len(news))
	}
	if f := news[0].Findings; len(f) != 2 || !f[1].DetectedAt.Equal(t0.Add(time.Hour)) || !news[0].LastSeen.Equal(t0.Add(time.Hour)) {
		t.Errorf("the LLM must get the finding that reopened the incident, got %+v", f)
	}
	incidents := s.ListIncidents("")
	if incidents[0].State != api.IncidentOpen {
		t.Fatalf("expected incident reopened, got %+v", incidents[0])
	}
}

func TestIngestKeepsClustersIndependent(t *testing.T) {
	s, err := NewStore("")
	if err != nil {
		t.Fatal(err)
	}
	t0 := time.Now()
	ingest(s, "c1", []mesh.Finding{finding("c1", "a", "x", t0)})
	// c2 reporting empty must not resolve c1's incident.
	ingest(s, "c2", nil)

	incidents := s.ListIncidents("")
	if incidents[0].State != api.IncidentOpen {
		t.Fatalf("c2's empty report incorrectly resolved c1's incident: %+v", incidents[0])
	}
}

func TestDecideRejectsNonPending(t *testing.T) {
	s, err := NewStore("")
	if err != nil {
		t.Fatal(err)
	}
	s.AddProposal(&api.RemediationProposal{IncidentID: "inc-1"})
	var id string
	for k := range s.Proposals {
		id = k
	}
	if _, err := s.Decide(id, "sre", api.DecisionRequest{Approve: true}); err != nil {
		t.Fatalf("first decide should succeed: %v", err)
	}
	if _, err := s.Decide(id, "sre", api.DecisionRequest{Approve: true}); err == nil {
		t.Fatal("deciding an already-decided proposal should error")
	}
}

func onlyProposalID(t *testing.T, s *Store) string {
	t.Helper()
	if len(s.Proposals) != 1 {
		t.Fatalf("expected exactly one proposal, got %d", len(s.Proposals))
	}
	for k := range s.Proposals {
		return k
	}
	return ""
}

func TestRecordOutcomeOnUnapprovedProposalIsRecordedAndFlagged(t *testing.T) {
	for _, decide := range []string{"pending", "rejected"} {
		s, err := NewStore("")
		if err != nil {
			t.Fatal(err)
		}
		s.AddProposal(&api.RemediationProposal{IncidentID: "inc-1"})
		id := onlyProposalID(t, s)
		if decide == "rejected" {
			if _, err := s.Decide(id, "sre", api.DecisionRequest{Approve: false, Reason: "too risky"}); err != nil {
				t.Fatal(err)
			}
		}
		// Approval is advisory, so an external system can apply anyway. The
		// server must record that rather than refuse it and lose the event.
		if err := s.RecordOutcome(id, "argocd", api.OutcomeRequest{Success: true}); err != nil {
			t.Fatalf("%s: an outcome on an unapproved proposal must be recorded, got: %v", decide, err)
		}
		p := s.Proposals[id]
		if p.State != api.ProposalApplied || !p.UnapprovedApply || p.AppliedBy != "argocd" {
			t.Fatalf("%s: expected Applied + UnapprovedApply by argocd, got state=%s unapproved=%v by=%q", decide, p.State, p.UnapprovedApply, p.AppliedBy)
		}
		if decide == "rejected" && p.RejectReason != "too risky" {
			t.Fatalf("the rejection reason must survive a later unapproved apply, got %q", p.RejectReason)
		}
	}
}

func TestRecordOutcomeUnknownProposalIsNotFound(t *testing.T) {
	s, err := NewStore("")
	if err != nil {
		t.Fatal(err)
	}
	err = s.RecordOutcome("prop-missing", "argocd", api.OutcomeRequest{Success: true})
	if !errors.Is(err, ErrNoSuchProposal) {
		t.Fatalf("expected ErrNoSuchProposal, got %v", err)
	}
}

func TestIngestTruncatesFindingHistory(t *testing.T) {
	s, err := NewStore("")
	if err != nil {
		t.Fatal(err)
	}
	t0 := time.Now()
	for i := 0; i < maxFindingsPerIncident+5; i++ {
		ingest(s, "c1", []mesh.Finding{finding("c1", "a", "x", t0.Add(time.Duration(i)*time.Minute))})
	}
	incidents := s.ListIncidents("")
	if len(incidents) != 1 {
		t.Fatalf("expected 1 incident, got %d", len(incidents))
	}
	if got := len(incidents[0].Findings); got != maxFindingsPerIncident {
		t.Fatalf("expected findings truncated to %d, got %d", maxFindingsPerIncident, got)
	}
	// The truncation must keep the newest entries, not the oldest.
	last := incidents[0].Findings[len(incidents[0].Findings)-1]
	if !last.DetectedAt.Equal(t0.Add(time.Duration(maxFindingsPerIncident+4) * time.Minute)) {
		t.Errorf("expected the most recent finding retained, got detectedAt=%v", last.DetectedAt)
	}
}

func TestStoreReloadsFromDisk(t *testing.T) {
	dir := t.TempDir()
	path := dir + "/store.json"

	s1, err := NewStore(path)
	if err != nil {
		t.Fatal(err)
	}
	ingest(s1, "c1", []mesh.Finding{finding("c1", "a", "x", time.Now())})
	s1.AddProposal(&api.RemediationProposal{IncidentID: "inc-1"})

	s2, err := NewStore(path)
	if err != nil {
		t.Fatalf("reload failed: %v", err)
	}
	if len(s2.Incidents) != 1 || len(s2.Proposals) != 1 {
		t.Fatalf("expected reloaded store to have 1 incident and 1 proposal, got %d/%d", len(s2.Incidents), len(s2.Proposals))
	}
	// A freshly reloaded store must still be able to mint IDs and reserve
	// proposal slots — proposing map isn't persisted but must be usable.
	if !s2.ReserveProposalSlot("inc-2") {
		t.Fatal("reloaded store should allow reserving a slot for a fresh incident")
	}
}

func TestReserveProposalSlotIsExclusive(t *testing.T) {
	s, err := NewStore("")
	if err != nil {
		t.Fatal(err)
	}
	if !s.ReserveProposalSlot("inc-1") {
		t.Fatal("first reservation should succeed")
	}
	if s.ReserveProposalSlot("inc-1") {
		t.Fatal("a second concurrent reservation for the same incident must be refused")
	}
	s.ReleaseProposalSlot("inc-1")
	if !s.ReserveProposalSlot("inc-1") {
		t.Fatal("after release, a new reservation should succeed")
	}
}

func TestReserveProposalSlotRefusedIfProposalExists(t *testing.T) {
	s, err := NewStore("")
	if err != nil {
		t.Fatal(err)
	}
	s.AddProposal(&api.RemediationProposal{IncidentID: "inc-1"})
	if s.ReserveProposalSlot("inc-1") {
		t.Fatal("an incident that already has a live proposal must refuse a new reservation")
	}
}

func TestListIncidentsFiltersByCluster(t *testing.T) {
	s, err := NewStore("")
	if err != nil {
		t.Fatal(err)
	}
	ingest(s, "c1", []mesh.Finding{finding("c1", "a", "x", time.Now())})
	ingest(s, "c2", []mesh.Finding{finding("c2", "a", "y", time.Now())})

	c1 := s.ListIncidents("c1")
	if len(c1) != 1 || c1[0].Findings[0].Cluster != "c1" {
		t.Fatalf("expected only c1's incident, got %+v", c1)
	}
	all := s.ListIncidents("")
	if len(all) != 2 {
		t.Fatalf("expected both incidents with no filter, got %d", len(all))
	}
}

func TestRecordOutcomeIsIdempotent(t *testing.T) {
	s, err := NewStore("")
	if err != nil {
		t.Fatal(err)
	}
	s.AddProposal(&api.RemediationProposal{IncidentID: "inc-1"})
	var id string
	for k := range s.Proposals {
		id = k
	}
	if _, err := s.Decide(id, "sre", api.DecisionRequest{Approve: true}); err != nil {
		t.Fatal(err)
	}
	if err := s.RecordOutcome(id, "argocd", api.OutcomeRequest{Success: true, Detail: "applied"}); err != nil {
		t.Fatalf("first RecordOutcome should succeed: %v", err)
	}
	// A retry of the same outcome (e.g. the agent never saw the first ack)
	// must succeed, not error with "not Approved" — the state transition it
	// wanted already happened.
	if err := s.RecordOutcome(id, "argocd", api.OutcomeRequest{Success: true, Detail: "applied"}); err != nil {
		t.Fatalf("retrying an already-recorded matching outcome must be idempotent, got: %v", err)
	}
	if s.Proposals[id].State != api.ProposalApplied {
		t.Fatalf("expected state to remain Applied, got %s", s.Proposals[id].State)
	}
}

func TestRecordOutcomeLaterReportReplacesEarlier(t *testing.T) {
	s, err := NewStore("")
	if err != nil {
		t.Fatal(err)
	}
	s.AddProposal(&api.RemediationProposal{IncidentID: "inc-1"})
	id := onlyProposalID(t, s)
	if _, err := s.Decide(id, "sre", api.DecisionRequest{Approve: true}); err != nil {
		t.Fatal(err)
	}
	if err := s.RecordOutcome(id, "argocd", api.OutcomeRequest{Success: false, Detail: "webhook denied"}); err != nil {
		t.Fatal(err)
	}
	// The external system retried and succeeded: the server must reflect
	// that, not stay at Failed forever.
	if err := s.RecordOutcome(id, "argocd", api.OutcomeRequest{Success: true, Detail: "applied on retry"}); err != nil {
		t.Fatalf("a later outcome must replace an earlier one, got: %v", err)
	}
	p := s.Proposals[id]
	if p.State != api.ProposalApplied || p.Outcome != "applied on retry" || p.UnapprovedApply {
		t.Fatalf("expected Applied with the new detail and no unapproved flag, got %+v", p)
	}
}

func TestIngestDoesNotResolveIncidentsOfFailedAnalyzers(t *testing.T) {
	s, err := NewStore("")
	if err != nil {
		t.Fatal(err)
	}
	t0 := time.Now()
	ingest(s, "c1", []mesh.Finding{
		finding("c1", "a", "x", t0),
		finding("c1", "b", "y", t0),
	})
	// Analyzer "a" errored this scan, so its finding is absent; "b" ran and
	// its finding really cleared.
	ingest(s, "c1", nil, "a")
	states := map[string]api.IncidentState{}
	for _, inc := range s.ListIncidents("") {
		states[inc.Findings[0].AnalyzerID] = inc.State
	}
	if states["a"] != api.IncidentOpen {
		t.Errorf("incident from a failed analyzer must stay Open, got %s", states["a"])
	}
	if states["b"] != api.IncidentResolved {
		t.Errorf("incident from an analyzer that ran clean must resolve, got %s", states["b"])
	}
}

func TestIncidentCompleteRequiresAtLeastOneProposal(t *testing.T) {
	s, err := NewStore("")
	if err != nil {
		t.Fatal(err)
	}
	ingest(s, "c1", []mesh.Finding{finding("c1", "a", "x", time.Now())})
	incidents := s.ListIncidents("")
	if incidents[0].Complete {
		t.Fatal("an incident with zero proposals must never be Complete")
	}
}

func TestIncidentCompleteFalseWhilePending(t *testing.T) {
	s, err := NewStore("")
	if err != nil {
		t.Fatal(err)
	}
	news := ingest(s, "c1", []mesh.Finding{finding("c1", "a", "x", time.Now())})
	s.AddProposal(&api.RemediationProposal{IncidentID: news[0].ID})
	inc, _ := s.GetIncident(news[0].ID)
	if inc.Complete {
		t.Fatal("a still-Pending proposal must leave the incident incomplete")
	}
}

func TestIncidentCompleteFalseWhenRejected(t *testing.T) {
	s, err := NewStore("")
	if err != nil {
		t.Fatal(err)
	}
	news := ingest(s, "c1", []mesh.Finding{finding("c1", "a", "x", time.Now())})
	s.AddProposal(&api.RemediationProposal{IncidentID: news[0].ID})
	var propID string
	for id := range s.Proposals {
		propID = id
	}
	if _, err := s.Decide(propID, "sre", api.DecisionRequest{Approve: false}); err != nil {
		t.Fatal(err)
	}
	inc, _ := s.GetIncident(news[0].ID)
	if inc.Complete {
		t.Fatal("a Rejected proposal must not count as performed — the incident must stay incomplete (ADR-0005)")
	}
}

func TestIncidentCompleteTrueOnceAllPerformed(t *testing.T) {
	s, err := NewStore("")
	if err != nil {
		t.Fatal(err)
	}
	news := ingest(s, "c1", []mesh.Finding{finding("c1", "a", "x", time.Now())})
	s.AddProposal(&api.RemediationProposal{IncidentID: news[0].ID})
	var propID string
	for id := range s.Proposals {
		propID = id
	}
	if _, err := s.Decide(propID, "sre", api.DecisionRequest{Approve: true}); err != nil {
		t.Fatal(err)
	}
	if err := s.RecordOutcome(propID, "argocd", api.OutcomeRequest{Success: true}); err != nil {
		t.Fatal(err)
	}
	inc, _ := s.GetIncident(news[0].ID)
	if !inc.Complete {
		t.Fatal("an incident whose only proposal was Applied should be Complete")
	}
}

// Losing the lease while the file is being written must not replace the
// successor's state: the check comes after the slow part, not before.
func TestGuardIsCheckedAfterTheDataIsWritten(t *testing.T) {
	path := filepath.Join(t.TempDir(), "s.json")
	s, err := NewStore(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("successor"), 0o600); err != nil {
		t.Fatal(err)
	}
	s.SetGuard(func() error {
		if fi, err := os.Stat(s.tmp); err != nil || fi.Size() == 0 {
			t.Errorf("the guard ran before the write: %v", err)
		}
		return os.ErrPermission
	})
	s.ClusterConnected("a", "", "", nil)
	if got, _ := os.ReadFile(path); string(got) != "successor" {
		t.Errorf("the file was replaced by %q", got)
	}
}

func TestClosedStoreWritesNothingMore(t *testing.T) {
	path := filepath.Join(t.TempDir(), "s.json")
	s, _ := NewStore(path)
	s.ClusterConnected("a", "", "", nil)
	s.Close()
	before, _ := os.ReadFile(path)
	s.ClusterConnected("b", "", "", nil)
	if after, _ := os.ReadFile(path); string(after) != string(before) {
		t.Error("written after Close")
	}
	if s.Durable() == nil {
		t.Error("a change after Close was called durable")
	}
}

// Opening the store removes what a crashed or paused former leader left.
func TestOpeningTheStoreRemovesOldTemporaryFiles(t *testing.T) {
	path := filepath.Join(t.TempDir(), "s.json")
	old, _ := NewStore(path)
	for _, f := range []string{old.tmp, path + ".tmp"} {
		if err := os.WriteFile(f, []byte("{"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	next, err := NewStore(path)
	if err != nil {
		t.Fatal(err)
	}
	if left, _ := filepath.Glob(path + ".tmp*"); len(left) != 0 || next.tmp == old.tmp {
		t.Errorf("left %v", left)
	}
}
