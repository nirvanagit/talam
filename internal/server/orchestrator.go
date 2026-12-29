package server

import (
	"context"
	"errors"
	"log/slog"
	"reflect"
	"sync"
	"time"

	"github.com/nirvanagit/talam/internal/server/enrich"
	"github.com/nirvanagit/talam/internal/server/llm"
	"github.com/nirvanagit/talam/pkg/api"
	"github.com/nirvanagit/talam/pkg/mesh"
)

// Orchestrator runs the two-call LLM flow (ADR-0002) against every newly
// opened or reopened incident: explain, then propose. A malformed or
// declined proposal leaves the incident as "explanation only" — never a
// fatal error for the incident. RunRetries tries again what failed.
type Orchestrator struct {
	Store    *Store
	Gateway  *llm.Gateway
	Enricher *enrich.Enricher // nil is fine — Enrich is a no-op then (ADR-0010)
	Log      *slog.Logger

	locks sync.Map // incident ID -> *sync.Mutex; one LLM flow per incident at a time
}

func (o *Orchestrator) lockFor(incidentID string) *sync.Mutex {
	l, _ := o.locks.LoadOrStore(incidentID, &sync.Mutex{})
	return l.(*sync.Mutex)
}

// Handle processes one batch of newly (re)opened incidents synchronously.
// Called from the ingest handler; v0.1 scale (single fleet, low finding
// volume) doesn't need a queue in front of this yet.
func (o *Orchestrator) Handle(ctx context.Context, incidents []api.Incident) {
	for _, inc := range incidents {
		o.process(ctx, inc)
	}
}

func (o *Orchestrator) process(ctx context.Context, inc api.Incident) {
	lock := o.lockFor(inc.ID)
	lock.Lock()
	defer lock.Unlock()
	o.Store.LLMDone(inc.ID) // failures from before it (re)opened don't count
	o.explain(ctx, inc)
}

// explain explains the incident, then proposes a fix. It returns false if the
// LLM didn't reply. The caller holds the incident's lock.
func (o *Orchestrator) explain(ctx context.Context, inc api.Incident) bool {
	inc.Findings = latestFindings(inc.Findings)
	reported := inc.Findings
	o.Store.LLMStarted(inc.ID, stepExplain, time.Now())
	inc = o.Enricher.FollowUp(ctx, o.Enricher.Enrich(ctx, inc))
	explanation, err := o.Gateway.Explain(ctx, inc)
	if err != nil {
		if ctx.Err() != nil {
			o.Store.LLMInterrupted(inc.ID, time.Now())
			return false // shutting down, not a failure of the LLM
		}
		o.Store.SetExplanation(inc.ID, "", err.Error())
		return o.failed(inc.ID, stepExplain, err)
	}
	o.Store.SetExplanation(inc.ID, explanation, "")
	o.Log.Info("incident explained", "incident", inc.ID, "provider", o.Gateway.ProviderFunc().Name())

	// Propose from the evidence that was explained, unless the agent has
	// reported something newer since. The store never keeps tool results.
	current, ok := o.Store.GetIncident(inc.ID)
	if !ok {
		o.Store.LLMDone(inc.ID)
		return true
	}
	if reflect.DeepEqual(latestFindings(current.Findings), reported) {
		return o.proposeFrom(ctx, inc, explanation)
	}
	return o.propose(ctx, current, explanation)
}

// propose proposes a fix from the incident's latest scan.
func (o *Orchestrator) propose(ctx context.Context, inc api.Incident, explanation string) bool {
	inc.Findings = latestFindings(inc.Findings)
	return o.proposeFrom(ctx, o.Enricher.Enrich(ctx, inc), explanation)
}

// proposeFrom proposes a fix from exactly the evidence in inc.
func (o *Orchestrator) proposeFrom(ctx context.Context, inc api.Incident, explanation string) bool {
	if !o.Store.ReserveProposalSlot(inc.ID) {
		// A proposal already exists, e.g. from before the incident reopened.
		o.Store.LLMDone(inc.ID)
		return true
	}
	defer o.Store.ReleaseProposalSlot(inc.ID)
	o.Store.LLMStarted(inc.ID, stepPropose, time.Now())
	proposal, err := o.Gateway.Propose(ctx, inc, explanation)
	var noPatch llm.ErrNoPatch
	switch {
	case err == nil:
		o.Store.AddProposal(proposal)
		o.Log.Info("remediation proposed", "incident", inc.ID, "proposal", proposal.ID, "risk", proposal.RiskTier)
	case errors.As(err, &noPatch):
		o.Log.Info("no patch proposed", "incident", inc.ID, "reason", err)
	case ctx.Err() != nil:
		o.Store.LLMInterrupted(inc.ID, time.Now())
		return false
	default:
		return o.failed(inc.ID, stepPropose, err)
	}
	o.Store.LLMDone(inc.ID)
	return true
}

// failed records a failed step, and reports whether the LLM replied at all.
func (o *Orchestrator) failed(incidentID, step string, err error) (replied bool) {
	replied = errors.As(err, new(llm.UnusableReply))
	next := o.Store.LLMFailed(incidentID, step, err, time.Now())
	if next.IsZero() {
		o.Log.Error(step+" failed; not retrying until the ModelBinding changes, the server restarts or the incident reopens", "incident", incidentID, "err", err)
		return replied
	}
	o.Log.Error(step+" failed; will retry", "incident", incidentID, "err", err, "at", next)
	return replied
}

// latestFindings returns the findings of the newest scan, which all carry the
// same time. An incident also keeps older ones, and the LLM must not see them:
// they describe the resource as it was, so a patch built from one could
// change the wrong thing.
func latestFindings(fs []mesh.Finding) []mesh.Finding {
	i := len(fs)
	for i > 0 && fs[i-1].DetectedAt.Equal(fs[len(fs)-1].DetectedAt) {
		i--
	}
	return fs[i:]
}
