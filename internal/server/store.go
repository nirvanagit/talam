// Package server implements talam-server: findings ingest, incident
// correlation, the LLM gateway wiring, the remediation broker, and the
// management UI/API.
package server

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/nirvanagit/talam/internal/server/advisories"
	"github.com/nirvanagit/talam/internal/server/alerts"
	"github.com/nirvanagit/talam/internal/server/threatfox"
	"github.com/nirvanagit/talam/internal/server/traffic"
	"github.com/nirvanagit/talam/pkg/api"
	"github.com/nirvanagit/talam/pkg/mesh"
	"github.com/nirvanagit/talam/pkg/policy"
)

// maxFindingsPerIncident bounds how much finding history one incident keeps.
const maxFindingsPerIncident = 20

// Trace bounds (ADR-0012): events kept per incident, and the longest string
// kept in an event's Detail. Older events and longer strings are dropped or
// cut with a marker, so one chatty incident can't grow the store unbounded.
const (
	maxTraceEventsPerIncident = 100
	maxTraceStringBytes       = 16 << 10
)

// policyAnalyzerPrefix marks findings raised from policy violations
// (internal/policy.FindingAnalyzerID). Only compliance reports create or
// resolve those incidents; a findings report never touches them.
const policyAnalyzerPrefix = "policy/"

// Store is the v0.1 history store: in-memory, protected by a mutex, and
// persisted as a JSON file on every mutation. Postgres is the roadmap
// (docs/components/server/README.md); the interface surface is kept small so
// swapping the backing store doesn't touch handlers.
type Store struct {
	mu   sync.Mutex
	path string
	// guard is checked before every write; an error means this process may no
	// longer be the leader, so another one may own the file. See SetGuard.
	guard     func() error
	Incidents map[string]*api.Incident            `json:"incidents"` // by incident ID
	Proposals map[string]*api.RemediationProposal `json:"proposals"` // by proposal ID
	// Compliance is each cluster's latest compliance report (ADR-0011).
	Compliance map[string]*ComplianceEntry `json:"compliance"`
	// Traces is each incident's investigation trace (ADR-0012).
	Traces map[string][]api.TraceEvent `json:"traces"`
	// TracesCut has the incidents whose trace has lost events to its limit.
	TracesCut map[string]bool `json:"tracesCut"`
	// Inventories is which mesh versions each cluster last reported, and
	// Advisory what the vulnerability sources last said (ADR-0013).
	Inventories map[string]*InventoryEntry `json:"inventories"`
	Advisory    advisories.State           `json:"advisories"`
	// Reaches is what each cluster's workloads could reach (ADR-0014).
	Reaches map[string]*ReachEntry `json:"reaches"`
	// Traffic is each cluster's known calls and unusual ones (ADR-0015).
	Traffic map[string]*traffic.State `json:"traffic"`
	// threats is ThreatFox's list, nil if there is none (ADR-0018). It isn't
	// saved: it is large, and not talam's to pass on.
	threats *threatfox.List
	// Alerts is what each alert destination has been told (ADR-0016).
	Alerts alerts.State `json:"alerts"`
	// trafficSaved is when each cluster's counts were last written.
	trafficSaved map[string]time.Time
	// Clusters is what the server knows about each cluster's agent and its
	// Telltale stream (ADR-0010), by authenticated cluster identity.
	Clusters map[string]*ClusterRecord `json:"clusters"`
	// LLMRetries holds the LLM steps that are running or failed, by incident ID.
	LLMRetries map[string]*LLMRetry `json:"llmRetries"`
	// LLMUsage counts today's calls, and LLMAnswers says what evidence each
	// incident's explanation is about, by incident ID (ADR-0019).
	LLMUsage   LLMUsage              `json:"llmUsage"`
	LLMAnswers map[string]*llmAnswer `json:"llmAnswers"`
	// Diagnoses is what was found out about incoming alerts, by ID (ADR-0020).
	Diagnoses map[string]*diagnosis `json:"diagnoses"`
	// llmProvider counts the changes of LLM provider since the start.
	llmProvider int
	seq         int
	// dirty is set by Record, which doesn't write the file itself: trace
	// events arrive several per LLM round, and rewriting the whole store for
	// each would block ingest. Flush (periodic, and at shutdown) or the next
	// mutation writes them.
	dirty bool
	// persistErr is the last write's error, nil once a write succeeds. A
	// Telltale ACK promises the report is persisted, so it checks this
	// (Durable) before acknowledging.
	persistErr error
	tmp        string // where this process writes before renaming
	closed     bool
	// proposing tracks incident IDs with a Propose call currently in flight —
	// not persisted, just an in-process lock closing the gap between checking
	// "does this incident have a proposal yet" and the LLM round-trip that
	// creates one. See ReserveProposalSlot.
	proposing map[string]bool
}

func NewStore(path string) (*Store, error) {
	s := &Store{
		path:      path,
		Incidents: map[string]*api.Incident{},
		Proposals: map[string]*api.RemediationProposal{},
		proposing: map[string]bool{},
	}
	s.initMaps()
	if path == "" {
		return s, nil
	}
	// Each process has its own temporary file. Removing the others cleans up
	// after a crash, and makes the rename fail in a former leader that was
	// paused in the middle of a write.
	id := make([]byte, 6)
	if _, err := rand.Read(id); err != nil {
		return nil, err
	}
	s.tmp = path + ".tmp-" + hex.EncodeToString(id)
	old, _ := filepath.Glob(path + ".tmp*")
	for _, f := range old {
		_ = os.Remove(f)
	}
	raw, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return s, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(raw, s); err != nil {
		return nil, fmt.Errorf("corrupt store file %s: %w", path, err)
	}
	s.initMaps() // a store file written before a map existed leaves it nil
	// Resume the ID sequence past whatever was already persisted, so reload
	// doesn't risk re-minting an ID collision.
	s.seq = len(s.Incidents) + len(s.Proposals)
	return s, nil
}

func (s *Store) initMaps() {
	if s.Incidents == nil {
		s.Incidents = map[string]*api.Incident{}
	}
	if s.Proposals == nil {
		s.Proposals = map[string]*api.RemediationProposal{}
	}
	if s.Compliance == nil {
		s.Compliance = map[string]*ComplianceEntry{}
	}
	if s.Traces == nil {
		s.Traces = map[string][]api.TraceEvent{}
	}
	if s.TracesCut == nil {
		s.TracesCut = map[string]bool{}
	}
	if s.Traffic == nil {
		s.Traffic = map[string]*traffic.State{}
	}
	if s.Alerts == nil {
		s.Alerts = alerts.State{}
	}
	if s.trafficSaved == nil {
		s.trafficSaved = map[string]time.Time{}
	}
	if s.Inventories == nil {
		s.Inventories = map[string]*InventoryEntry{}
	}
	if s.Reaches == nil {
		s.Reaches = map[string]*ReachEntry{}
	}
	if s.Clusters == nil {
		s.Clusters = map[string]*ClusterRecord{}
	}
	if s.LLMRetries == nil {
		s.LLMRetries = map[string]*LLMRetry{}
	}
	if s.Diagnoses == nil {
		s.Diagnoses = map[string]*diagnosis{}
	}
	if s.LLMAnswers == nil {
		s.LLMAnswers = map[string]*llmAnswer{}
	}
}

func (s *Store) persistLocked() {
	if s.path == "" {
		return
	}
	err := errClosed
	if !s.closed {
		var raw []byte
		if raw, err = json.MarshalIndent(s, "", "  "); err == nil {
			err = replaceFile(s.path, s.tmp, raw, s.guard)
		}
	}
	if err != nil {
		// Keep dirty so Flush and Durable retry.
		s.persistErr = fmt.Errorf("writing the store: %w", err)
		s.dirty = true
		return
	}
	s.persistErr = nil
	s.dirty = false
}

// replaceFile replaces path so that after a crash, of the process or of the
// node, it holds either the old content or the new, never a part of it.
// guard, if set, is asked as late as possible, just before the rename.
func replaceFile(path, tmp string, raw []byte, guard func() error) error {
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(raw)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	if guard != nil {
		if err := guard(); err != nil {
			return err
		}
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	// The rename itself is durable once the directory is synced.
	dir, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}

// SetGuard sets a check run before every write. With several replicas only
// the leader may write the shared file (ADR-0010); a leader that was paused
// past the end of its lease must not overwrite its successor's state.
func (s *Store) SetGuard(guard func() error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.guard = guard
}

var errClosed = errors.New("the server is shutting down")

// Close writes what is pending and refuses every later write, so another
// replica can take over the file.
func (s *Store) Close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.dirty {
		s.persistLocked()
	}
	s.closed = true
}

// Durable returns nil if everything in memory is on disk, retrying a write
// that failed before. Telltale calls it before an ACK, which promises the
// report is persisted.
func (s *Store) Durable() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.persistErr != nil {
		s.persistLocked()
	}
	return s.persistErr
}

// Flush writes the store if trace events are waiting to be persisted.
func (s *Store) Flush() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.dirty {
		s.persistLocked()
	}
}

// StartFlusher calls Flush every interval until ctx is done, then once more.
func (s *Store) StartFlusher(ctx context.Context, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			s.Flush()
			return
		case <-ticker.C:
			s.Flush()
		}
	}
}

func (s *Store) nextIDLocked(prefix string) string {
	s.seq++
	return fmt.Sprintf("%s-%d-%d", prefix, time.Now().Unix(), s.seq)
}

// IngestFindings applies one findings report from cluster, the identity
// the server authenticated (ADR-0010). The report is state of the world:
// every current finding of the analyzers that ran. It returns incidents this
// report opened or reopened (candidates for the LLM gateway), and whether it
// was applied at all.
//
// An open incident is resolved only when the analyzer that raised it ran
// (ran returns true) and its finding is absent. An analyzer that was
// skipped, errored or isn't listed didn't look, which is never "clean".
// Policy incidents belong to compliance reports: findings for them are
// ignored here and they are never resolved here.
//
// A report whose version equals the last one applied for the cluster is
// not applied again: versions are content hashes, so nothing would change.
func (s *Store) IngestFindings(cluster, version string, findings []mesh.Finding, ran func(analyzerID string) bool) (newIncidents []api.Incident, applied bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec := s.clusterLocked(cluster)
	rec.LastSeen = time.Now().UTC()
	if version != "" && version == rec.FindingsVersion {
		return nil, false
	}
	kept := make([]mesh.Finding, 0, len(findings))
	for _, f := range findings {
		if !strings.HasPrefix(f.AnalyzerID, policyAnalyzerPrefix) {
			f.Cluster = cluster
			kept = append(kept, f)
		}
	}
	newIncidents = s.ingestLocked(cluster, kept, func(analyzerID string) bool {
		return ran(analyzerID) && !strings.HasPrefix(analyzerID, policyAnalyzerPrefix)
	})
	rec.FindingsVersion = version
	rec.FindingsAppliedAt = rec.LastSeen
	s.persistLocked()
	return newIncidents, true
}

// ingestLocked merges findings for one cluster into incidents, then resolves
// that cluster's open incidents that are absent from findings and whose
// latest finding's analyzer the caller says this report is authoritative for
// (resolvable). Caller must hold s.mu.
func (s *Store) ingestLocked(cluster string, findings []mesh.Finding, resolvable func(analyzerID string) bool) (newIncidents []api.Incident) {
	seen := map[string]bool{}
	var opened []*api.Incident
	for _, f := range findings {
		if f.Cluster == "" {
			f.Cluster = cluster
		}
		fp := f.Fingerprint()
		seen[fp] = true
		inc := s.findByFingerprintLocked(fp)
		if inc == nil {
			inc = &api.Incident{
				ID:          s.nextIDLocked("inc"),
				Fingerprint: fp,
				State:       api.IncidentOpen,
				FirstSeen:   f.DetectedAt,
			}
			s.Incidents[inc.ID] = inc
			inc.Findings = append(inc.Findings, f)
			inc.LastSeen = f.DetectedAt
			opened = append(opened, inc)
			s.traceLocked(inc.ID, api.TraceEvent{
				Kind: api.TraceIncidentOpened, Actor: "agent:" + f.Cluster,
				Summary: fmt.Sprintf("%s reported %s on %s", f.Cluster, f.AnalyzerID, f.Resource),
				Detail:  map[string]any{"finding": f},
			})
			continue
		}
		if inc.State == api.IncidentResolved {
			inc.State = api.IncidentOpen
			opened = append(opened, inc)
			s.traceLocked(inc.ID, api.TraceEvent{
				Kind: api.TraceIncidentReopened, Actor: "agent:" + f.Cluster,
				Summary: fmt.Sprintf("%s reported %s on %s again", f.Cluster, f.AnalyzerID, f.Resource),
				Detail:  map[string]any{"finding": f},
			})
		}
		inc.Findings = append(inc.Findings, f)
		if len(inc.Findings) > maxFindingsPerIncident {
			inc.Findings = inc.Findings[len(inc.Findings)-maxFindingsPerIncident:]
		}
		inc.LastSeen = f.DetectedAt
	}
	// Copied only now, so that they hold all of this report's findings.
	for _, inc := range opened {
		newIncidents = append(newIncidents, *inc)
	}

	// Auto-resolve open incidents this report no longer contains, except
	// those the report isn't authoritative for: e.g. an analyzer that failed
	// this scan didn't look, so its findings are missing for that reason,
	// not because the problem went away.
	for _, inc := range s.Incidents {
		if inc.State != api.IncidentOpen || len(inc.Findings) == 0 {
			continue
		}
		latest := inc.Findings[len(inc.Findings)-1]
		if latest.Cluster == cluster && !seen[inc.Fingerprint] && resolvable(latest.AnalyzerID) {
			inc.State = api.IncidentResolved
			s.traceLocked(inc.ID, api.TraceEvent{
				Kind: api.TraceIncidentResolved, Actor: "agent:" + cluster,
				Summary: fmt.Sprintf("%s no longer reports %s on %s", cluster, latest.AnalyzerID, latest.Resource),
			})
		}
	}
	return newIncidents
}

func (s *Store) findByFingerprintLocked(fp string) *api.Incident {
	for _, inc := range s.Incidents {
		if inc.Fingerprint == fp {
			return inc
		}
	}
	return nil
}

// SetExplanation records the explain-call result (or its failure) on an incident.
func (s *Store) SetExplanation(incidentID, explanation, explainErr string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if inc, ok := s.Incidents[incidentID]; ok {
		inc.Explanation = explanation
		inc.ExplainError = explainErr
		inc.ExplanationPending = false
		s.persistLocked()
	}
}

// AddProposal stores a validated proposal in Pending state.
func (s *Store) AddProposal(p *api.RemediationProposal) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p.ID = s.nextIDLocked("prop")
	p.State = api.ProposalPending
	p.CreatedAt = time.Now().UTC()
	s.Proposals[p.ID] = p
	s.traceLocked(p.IncidentID, api.TraceEvent{
		Kind: api.TraceProposalCreated, Actor: "talam-server",
		Summary: fmt.Sprintf("proposal %s: %s (risk %s)", p.ID, p.Summary, p.RiskTier),
		Detail:  map[string]any{"proposalId": p.ID, "target": p.Target, "patch": p.Patch},
	})
	s.persistLocked()
}

// HasProposalForIncident reports whether a non-terminal proposal already
// exists for an incident. Exported for callers that just want a read (e.g.
// tests); the orchestrator uses ReserveProposalSlot instead, which combines
// this check with an in-flight lock so two concurrent propose attempts for
// the same incident can't both pass it.
func (s *Store) HasProposalForIncident(incidentID string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.hasProposalForIncidentLocked(incidentID)
}

func (s *Store) hasProposalForIncidentLocked(incidentID string) bool {
	for _, p := range s.Proposals {
		if p.IncidentID == incidentID && p.State != api.ProposalRejected && p.State != api.ProposalFailed {
			return true
		}
	}
	return false
}

// ReserveProposalSlot atomically checks "no proposal exists yet for this
// incident and no propose call is already in flight for it" and, if true,
// marks one in flight. Returns false if either condition fails — the caller
// must not call Propose. Always pair with a deferred ReleaseProposalSlot.
func (s *Store) ReserveProposalSlot(incidentID string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.proposing[incidentID] || s.hasProposalForIncidentLocked(incidentID) {
		return false
	}
	s.proposing[incidentID] = true
	return true
}

// ReleaseProposalSlot clears the in-flight marker set by ReserveProposalSlot.
// Safe to call unconditionally once a propose attempt finishes, whether it
// succeeded, failed, or declined.
func (s *Store) ReleaseProposalSlot(incidentID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.proposing, incidentID)
}

// Decide records by's approval or rejection of a pending proposal.
func (s *Store) Decide(id, by string, d api.DecisionRequest) (*api.RemediationProposal, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, ok := s.Proposals[id]
	if !ok {
		return nil, fmt.Errorf("%w %q", ErrNoSuchProposal, id)
	}
	if p.State != api.ProposalPending {
		return nil, fmt.Errorf("proposal %q is %s, not Pending", id, p.State)
	}
	now := time.Now().UTC()
	p.DecidedAt = &now
	p.DecidedBy = by
	if d.Approve {
		p.State = api.ProposalApproved
	} else {
		p.State = api.ProposalRejected
		p.RejectReason = d.Reason
	}
	s.traceLocked(p.IncidentID, api.TraceEvent{
		Kind: api.TraceProposalDecided, Actor: by,
		Summary: fmt.Sprintf("%s %s proposal %s", by, strings.ToLower(string(p.State)), p.ID),
		Detail:  map[string]any{"proposalId": p.ID, "reason": d.Reason},
	})
	s.persistLocked()
	out := *p
	return &out, nil
}

// ErrNoSuchProposal is returned for a proposal ID the server doesn't know.
// It's permanent: retrying won't help.
var ErrNoSuchProposal = errors.New("no such proposal")

// Claim leases (ADR-0010).
const (
	defaultClaimLease = 15 * time.Minute
	maxClaimLease     = time.Hour
	maxClaimID        = 128
)

// Claim gives by an exclusive lease on an approved proposal, so two
// consumers don't both apply it. Claiming again with the same claimID
// extends it. Without the ID it is refused even for the same principal:
// that is a second worker using the same token.
func (s *Store) Claim(id, by, claimID string, lease time.Duration) (*api.RemediationProposal, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.expireClaimsLocked()
	p, ok := s.Proposals[id]
	if !ok {
		return nil, fmt.Errorf("%w %q", ErrNoSuchProposal, id)
	}
	if lease == 0 {
		lease = defaultClaimLease
	}
	if lease < 0 || lease > maxClaimLease {
		return nil, fmt.Errorf("a claim's lease is at most %s", maxClaimLease)
	}
	extend := p.State == api.ProposalInProgress && p.ClaimedBy == by && p.ClaimID == claimID
	switch {
	case extend, p.State == api.ProposalApproved:
	case p.State == api.ProposalInProgress:
		return nil, fmt.Errorf("proposal %q is claimed by %s until %s", id, p.ClaimedBy, p.ClaimExpires.Format(time.RFC3339))
	default:
		return nil, fmt.Errorf("proposal %q is %s, not Approved", id, p.State)
	}
	until := time.Now().UTC().Add(lease)
	if claimID == "" {
		b := make([]byte, 8)
		if _, err := rand.Read(b); err != nil {
			return nil, err
		}
		claimID = hex.EncodeToString(b)
	}
	p.State, p.ClaimedBy, p.ClaimID, p.ClaimExpires = api.ProposalInProgress, by, claimID, &until
	if !extend {
		s.traceLocked(p.IncidentID, api.TraceEvent{
			Kind: api.TraceProposalClaimed, Actor: by,
			Summary: fmt.Sprintf("%s claimed proposal %s", by, p.ID),
			Detail:  map[string]any{"proposalId": p.ID, "until": until},
		})
	}
	s.persistLocked()
	out := *p
	return &out, nil
}

// expireClaimsLocked returns proposals whose claim ended without an outcome
// to Approved. Called before anything reads or changes proposal states, so
// no timer is needed and a restart loses nothing.
func (s *Store) expireClaimsLocked() {
	now := time.Now()
	changed := false
	for _, p := range s.Proposals {
		if p.State != api.ProposalInProgress || (p.ClaimExpires != nil && now.Before(*p.ClaimExpires)) {
			continue
		}
		s.traceLocked(p.IncidentID, api.TraceEvent{
			Kind: api.TraceClaimExpired, Actor: "talam-server",
			Summary: fmt.Sprintf("%s's claim on proposal %s ended with no outcome", p.ClaimedBy, p.ID),
			Detail:  map[string]any{"proposalId": p.ID, "claimedBy": p.ClaimedBy},
		})
		p.State, p.ClaimedBy, p.ClaimID, p.ClaimExpires = api.ProposalApproved, "", "", nil
		changed = true
	}
	if changed {
		s.persistLocked()
	}
}

// RecordOutcome records what by reported after acting on a proposal. The
// external system is the source of truth for what it did (ADR-0007), so a
// report is refused only when it contradicts another caller's:
//   - InProgress: only the claim's holder may report.
//   - Approved: accepted. The usual cause is an outcome that arrives after
//     its claim expired; dropping it would invite a second apply.
//   - Pending or Rejected: approval is advisory, so an apply can't be
//     prevented, only recorded. Kept as UnapprovedApply, the most
//     audit-relevant event there is.
//   - Applied or Failed: whoever reported it may replace it, e.g. a failed
//     apply that a retry then fixed. A claim ID, if sent, must match here
//     too: another worker with the same token isn't the one who reported.
//
// Repeating the outcome a proposal already has succeeds without change, so
// a caller can safely retry a report whose response it never saw.
func (s *Store) RecordOutcome(id, by string, o api.OutcomeRequest) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.expireClaimsLocked()
	p, ok := s.Proposals[id]
	if !ok {
		return fmt.Errorf("%w %q", ErrNoSuchProposal, id)
	}
	wantState := api.ProposalFailed
	if o.Success {
		wantState = api.ProposalApplied
	}
	switch p.State {
	case api.ProposalInProgress:
		if p.ClaimedBy != by || (o.ClaimID != "" && o.ClaimID != p.ClaimID) {
			err := fmt.Errorf("proposal %q is claimed by %s (claim %s)", id, p.ClaimedBy, p.ClaimID)
			s.refusedOutcomeLocked(p, by, wantState, o.Detail, err)
			return err
		}
	case api.ProposalApplied, api.ProposalFailed:
		if p.AppliedBy != by || (o.ClaimID != "" && o.ClaimID != p.ClaimID) {
			err := fmt.Errorf("%s already reported an outcome for proposal %q", firstNonEmpty(p.AppliedBy, "another caller"), id)
			s.refusedOutcomeLocked(p, by, wantState, o.Detail, err)
			return err
		}
		if p.State == wantState {
			return nil
		}
	case api.ProposalPending, api.ProposalRejected:
		p.UnapprovedApply = true
	}
	if p.State != api.ProposalInProgress && o.ClaimID != "" {
		p.ClaimID = o.ClaimID // reported after its claim expired
	}
	p.AppliedBy = by
	p.Outcome = o.Detail
	p.State = wantState
	p.ClaimedBy, p.ClaimExpires = "", nil // ClaimID stays: only that worker may correct this
	summary := fmt.Sprintf("outcome reported for proposal %s: %s", p.ID, wantState)
	if p.UnapprovedApply {
		summary += " (never approved)"
	}
	s.traceLocked(p.IncidentID, api.TraceEvent{
		Kind: api.TraceProposalOutcome, Actor: by,
		Summary: summary,
		Detail:  map[string]any{"proposalId": p.ID, "detail": o.Detail, "unapprovedApply": p.UnapprovedApply},
	})
	s.persistLocked()
	return nil
}

// refusedOutcomeLocked records an outcome that doesn't count. The caller may
// well have changed the cluster, for example after its claim expired, and
// whoever holds the claim now needs to know. A retry of the same report is
// recorded once.
func (s *Store) refusedOutcomeLocked(p *api.RemediationProposal, by string, state api.ProposalState, detail string, why error) {
	ev := api.TraceEvent{
		Kind: api.TraceProposalOutcome, Actor: by, Error: "not accepted: " + why.Error(),
		Summary: fmt.Sprintf("%s reported %s for proposal %s without holding it", by, state, p.ID),
		Detail:  map[string]any{"proposalId": p.ID, "detail": detail},
	}
	for _, old := range s.Traces[p.IncidentID] {
		if old.Kind == ev.Kind && old.Actor == by && old.Summary == ev.Summary && old.Error == ev.Error {
			return
		}
	}
	s.traceLocked(p.IncidentID, ev)
	s.persistLocked()
}

// ProposalCluster returns the cluster a proposal is for.
func (s *Store) ProposalCluster(id string) (string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, ok := s.Proposals[id]
	if !ok {
		return "", false
	}
	return p.Cluster, true
}

// ListIncidents returns incidents newest-first, optionally filtered to one
// cluster (matched against the incident's own findings, same as proposals).
func (s *Store) ListIncidents(cluster string) []api.Incident {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]api.Incident, 0, len(s.Incidents))
	for _, inc := range s.Incidents {
		if cluster != "" && !incidentInCluster(inc, cluster) {
			continue
		}
		out = append(out, s.withCompleteLocked(*inc))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].LastSeen.After(out[j].LastSeen) })
	return out
}

func incidentInCluster(inc *api.Incident, cluster string) bool {
	return incidentCluster(*inc) == cluster
}

// incidentCluster is the cluster that raised inc. Fingerprints include the
// cluster, so all of an incident's findings share one.
func incidentCluster(inc api.Incident) string {
	if len(inc.Findings) == 0 {
		return ""
	}
	return inc.Findings[0].Cluster
}

// withCompleteLocked computes Incident.Complete: true once every proposal for
// this incident has a reported outcome (Applied or Failed) and there's at
// least one. A Rejected proposal leaves the incident incomplete — see ADR-0005.
// Caller must hold s.mu.
func (s *Store) withCompleteLocked(inc api.Incident) api.Incident {
	n := 0
	for _, p := range s.Proposals {
		if p.IncidentID != inc.ID {
			continue
		}
		n++
		if p.State != api.ProposalApplied && p.State != api.ProposalFailed {
			inc.Complete = false
			return inc
		}
	}
	inc.Complete = n > 0
	return inc
}

// GetIncident returns one incident by ID.
func (s *Store) GetIncident(id string) (api.Incident, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	inc, ok := s.Incidents[id]
	if !ok {
		return api.Incident{}, false
	}
	return s.withCompleteLocked(*inc), true
}

// ListProposals returns proposals newest-first, optionally filtered.
func (s *Store) ListProposals(state api.ProposalState, cluster string) []api.RemediationProposal {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.expireClaimsLocked()
	out := []api.RemediationProposal{}
	for _, p := range s.Proposals {
		if state != "" && p.State != state {
			continue
		}
		if cluster != "" && p.Cluster != cluster {
			continue
		}
		out = append(out, *p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out
}

// Stats summarizes store contents for the dashboard.
type Stats struct {
	OpenIncidents     int            `json:"openIncidents"`
	ResolvedIncidents int            `json:"resolvedIncidents"`
	BySeverity        map[string]int `json:"bySeverity"`
	PendingProposals  int            `json:"pendingProposals"`
	AppliedProposals  int            `json:"appliedProposals"`
	Clusters          []string       `json:"clusters"`
	LLMProvider       string         `json:"llmProvider"`
	LLM               api.LLMStatus  `json:"llm"`
	// TelltaleCertNotAfter is when the certificate served to agents expires.
	TelltaleCertNotAfter *time.Time `json:"telltaleCertNotAfter,omitempty"`
}

// Stats counts what is in the clusters allowed returns true for.
func (s *Store) Stats(allowed func(cluster string) bool) Stats {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.expireClaimsLocked()
	st := Stats{BySeverity: map[string]int{}}
	clusters := map[string]bool{}
	for _, inc := range s.Incidents {
		if !allowed(incidentCluster(*inc)) {
			continue
		}
		if inc.State == api.IncidentOpen {
			st.OpenIncidents++
			if len(inc.Findings) > 0 {
				st.BySeverity[string(latestSeverity(inc))]++
			}
		} else {
			st.ResolvedIncidents++
		}
		for _, f := range inc.Findings {
			clusters[f.Cluster] = true
		}
	}
	for _, p := range s.Proposals {
		if !allowed(p.Cluster) {
			continue
		}
		switch p.State {
		case api.ProposalPending:
			st.PendingProposals++
		case api.ProposalApplied:
			st.AppliedProposals++
		}
	}
	for c := range clusters {
		st.Clusters = append(st.Clusters, c)
	}
	sort.Strings(st.Clusters)
	return st
}

func latestSeverity(inc *api.Incident) mesh.Severity {
	return inc.Findings[len(inc.Findings)-1].Severity
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

// ---------------------------------------------------------------------------
// Investigation trace (ADR-0012)

// Record appends an event to an incident's trace. It satisfies the recorder
// interfaces of the LLM gateway and the MCP enricher.
func (s *Store) Record(incidentID string, ev api.TraceEvent) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.Incidents[incidentID]; !ok {
		return
	}
	s.traceLocked(incidentID, ev)
	s.dirty = true
}

func (s *Store) traceLocked(incidentID string, ev api.TraceEvent) {
	if ev.At.IsZero() {
		ev.At = time.Now().UTC()
	}
	ev.Detail = truncateDetail(ev.Detail)
	ev.Error = truncateString(ev.Error)
	events := append(s.Traces[incidentID], ev)
	for len(events) > maxTraceEventsPerIncident {
		events = evictOne(events)
		s.TracesCut[incidentID] = true
	}
	if ev.Kind == api.TraceAlertMatched {
		events = keepNewest(events, ev.Kind, maxMatchEvents)
	}
	s.Traces[incidentID] = events
}

// keepNewest removes all but the newest n events of a kind.
func keepNewest(events []api.TraceEvent, kind api.TraceEventKind, n int) []api.TraceEvent {
	for _, ev := range events {
		if ev.Kind == kind {
			n--
		}
	}
	return slices.DeleteFunc(slices.Clone(events), func(ev api.TraceEvent) bool {
		if ev.Kind != kind || n >= 0 {
			return false
		}
		n++
		return true
	})
}

// auditKinds are the trace events that make up the audit trail: who
// reported it first, what was proposed, who decided, what was applied.
// Eviction drops everything else first, so a flapping incident's repeated
// MCP and LLM rounds can't push them out.
var auditKinds = map[api.TraceEventKind]bool{
	api.TraceIncidentOpened:  true,
	api.TraceProposalCreated: true,
	api.TraceProposalDecided: true,
	api.TraceProposalOutcome: true,
}

// evictOne removes the oldest non-audit event, or the oldest event if all
// are audit events.
func evictOne(events []api.TraceEvent) []api.TraceEvent {
	drop := 0
	for i, ev := range events {
		if !auditKinds[ev.Kind] {
			drop = i
			break
		}
	}
	return append(events[:drop:drop], events[drop+1:]...)
}

// Trace returns an incident's trace, oldest first.
func (s *Store) Trace(incidentID string) ([]api.TraceEvent, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.Incidents[incidentID]; !ok {
		return nil, false
	}
	return append([]api.TraceEvent{}, s.Traces[incidentID]...), true
}

// truncateDetail cuts long strings anywhere in a detail map. Non-string
// values are kept as they are; they come from talam's own bounded types.
func truncateDetail(d map[string]any) map[string]any {
	if d == nil {
		return nil
	}
	out := make(map[string]any, len(d))
	for k, v := range d {
		if str, ok := v.(string); ok {
			out[k] = truncateString(str)
		} else {
			out[k] = v
		}
	}
	return out
}

func truncateString(s string) string {
	if len(s) <= maxTraceStringBytes {
		return s
	}
	return strings.ToValidUTF8(s[:maxTraceStringBytes], "") + fmt.Sprintf("\n[truncated by talam: %d more bytes]", len(s)-maxTraceStringBytes)
}

// ---------------------------------------------------------------------------
// Compliance (ADR-0011)

// ComplianceEntry is the latest compliance report from one cluster.
type ComplianceEntry struct {
	ReceivedAt time.Time               `json:"receivedAt"`
	Report     policy.ComplianceReport `json:"report"`
}

// ComplianceAlreadyApplied reports whether report's version is the last
// compliance report applied for its cluster. If so, the report becomes the
// stored one again (a stale report may have replaced it meanwhile) without
// being applied: an agent resends its unchanged report on every new stream,
// every keepalive interval and after every policy set, and applying it again
// would add the same findings to every policy incident's history once more.
//
// The applied version is kept on the cluster's record and changed only by
// an authoritative report, so a stale report in between (for example one
// received after a restart, before the policies loaded) can't clear it.
func (s *Store) ComplianceAlreadyApplied(report policy.ComplianceReport) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec := s.clusterLocked(report.Cluster)
	if report.Version == "" || rec.ComplianceVersion != report.Version {
		return false
	}
	now := time.Now().UTC()
	rec.LastSeen = now
	prev := s.Compliance[report.Cluster]
	if prev == nil || prev.Report.Version != report.Version {
		s.Compliance[report.Cluster] = &ComplianceEntry{ReceivedAt: now, Report: report}
		s.persistLocked()
		return true
	}
	prev.ReceivedAt = now
	return true
}

// IngestCompliance stores a cluster's compliance report, replacing its last
// one. If the report is authoritative (it evaluated the policy set the server
// holds now), findings, the NonCompliant results of policies with
// RaiseIncident, open incidents. Those incidents resolve only here, and only
// for policies this report evaluated without error. A non-authoritative
// report is stored but opens and resolves nothing.
func (s *Store) IngestCompliance(report policy.ComplianceReport, authoritative bool, findings []mesh.Finding) (newIncidents []api.Incident) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.clusterLocked(report.Cluster).LastSeen = time.Now().UTC()
	s.Compliance[report.Cluster] = &ComplianceEntry{ReceivedAt: time.Now().UTC(), Report: report}
	if !authoritative {
		s.persistLocked()
		return nil
	}

	errored := map[string]bool{}
	for _, sum := range report.Summaries {
		if sum.Status == policy.StatusError {
			errored[policyAnalyzerPrefix+sum.Policy] = true
		}
	}
	newIncidents = s.ingestLocked(report.Cluster, findings, func(analyzerID string) bool {
		return strings.HasPrefix(analyzerID, policyAnalyzerPrefix) && !errored[analyzerID]
	})
	s.clusterLocked(report.Cluster).ComplianceVersion = report.Version
	s.persistLocked()
	return newIncidents
}

// ComplianceStatuses returns every cluster's latest report, with Stale set
// where it evaluated a policy set other than the one currentVersion returns
// for that cluster.
func (s *Store) ComplianceStatuses(currentVersion func(cluster string) string) []api.ComplianceStatus {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]api.ComplianceStatus, 0, len(s.Compliance))
	for cluster, e := range s.Compliance {
		cur := currentVersion(cluster)
		out = append(out, api.ComplianceStatus{
			Cluster:                 cluster,
			CurrentPolicySetVersion: cur,
			Stale:                   e.Report.PolicySetVersion != cur,
			ReceivedAt:              e.ReceivedAt,
			Report:                  e.Report,
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Cluster < out[j].Cluster })
	return out
}
