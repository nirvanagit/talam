package server

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/nirvanagit/talam/internal/server/llm"
	"github.com/nirvanagit/talam/pkg/api"
)

// The steps of the LLM flow that can be retried.
const (
	stepExplain = "explain"
	stepPropose = "propose"
)

// retryDelays are the waits after each failed attempt. When they are used
// up, the incident waits for a changed ModelBinding, a server restart or the
// problem's return. Each attempt may cost money, so the total is small.
var retryDelays = []time.Duration{time.Minute, 5 * time.Minute, 15 * time.Minute, time.Hour}

const retryInterval = 15 * time.Second

// LLMRetry is a step of the LLM flow that failed for an open incident. It's
// persisted, so a restart doesn't start counting again.
type LLMRetry struct {
	Step     string `json:"step"`
	Attempts int    `json:"attempts"`
	// Next is when to try again; zero when talam has given up.
	Next time.Time `json:"next,omitzero"`
}

// attemptLimit is how often a step runs in total. A model that did reply is
// billed and likely to reply the same again, so only an explanation, without
// which the incident says nothing, gets a second try.
func attemptLimit(step string, err error) int {
	var unusable llm.UnusableReply
	switch {
	case !errors.As(err, &unusable):
		return len(retryDelays) + 1
	case step == stepExplain:
		return 2
	default:
		return 1
	}
}

// LLMFailed records a failed step and returns when it will be tried again,
// zero if it won't.
func (s *Store) LLMFailed(incidentID, step string, err error, now time.Time) time.Time {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.Incidents[incidentID] == nil {
		return time.Time{}
	}
	r := s.LLMRetries[incidentID]
	if r == nil || r.Step != step {
		r = &LLMRetry{Step: step}
		s.LLMRetries[incidentID] = r
	}
	r.Attempts++
	r.Next = time.Time{}
	if r.Attempts < attemptLimit(step, err) {
		r.Next = now.UTC().Add(retryDelays[r.Attempts-1])
	}
	s.persistLocked()
	return r.Next
}

// LLMDone forgets an incident's failures.
func (s *Store) LLMDone(incidentID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.LLMRetries[incidentID] != nil {
		delete(s.LLMRetries, incidentID)
		s.persistLocked()
	}
}

// ResumeLLMRetries runs once at startup. A restart may have brought a new API
// key, so each incident talam had given up on gets one more attempt. So do
// those that failed before failures were counted.
func (s *Store) ResumeLLMRetries(now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	next := now.UTC().Add(retryDelays[0])
	for id, inc := range s.Incidents {
		r := s.LLMRetries[id]
		switch {
		case inc.State != api.IncidentOpen:
		case r == nil && inc.ExplainError != "":
			s.LLMRetries[id] = &LLMRetry{Step: stepExplain, Attempts: len(retryDelays), Next: next}
		case r != nil && r.Next.IsZero():
			r.Attempts, r.Next = len(retryDelays), next
		}
	}
	s.persistLocked()
}

// RestartLLMRetries makes every failed step due now, with all its attempts:
// a different provider may succeed where the last one failed.
func (s *Store) RestartLLMRetries(now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, r := range s.LLMRetries {
		r.Attempts, r.Next = 0, now.UTC()
	}
	s.persistLocked()
}

// dueRetry is an incident whose failed step should run again.
type dueRetry struct {
	incidentID, step string
	next             time.Time
}

// dueLLMRetries lists what to try again, longest waiting first, and forgets
// incidents that have been resolved.
func (s *Store) dueLLMRetries(now time.Time) []dueRetry {
	s.mu.Lock()
	defer s.mu.Unlock()
	var due []dueRetry
	for id, r := range s.LLMRetries {
		inc := s.Incidents[id]
		switch {
		case inc == nil || inc.State != api.IncidentOpen:
			delete(s.LLMRetries, id)
			s.dirty = true
		case !r.Next.IsZero() && !now.Before(r.Next):
			due = append(due, dueRetry{id, r.Step, r.Next})
		}
	}
	slices.SortFunc(due, func(a, b dueRetry) int {
		if c := a.next.Compare(b.next); c != 0 {
			return c
		}
		return strings.Compare(a.incidentID, b.incidentID)
	})
	return due
}

// RunRetries retries failed LLM steps until ctx is done.
func (o *Orchestrator) RunRetries(ctx context.Context) {
	o.Store.ResumeLLMRetries(time.Now())
	ticker := time.NewTicker(retryInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			o.retryDue(ctx, time.Now())
		}
	}
}

// retryDue tries what is due, one at a time, and stops at the first failure:
// during an outage the other incidents would only fail too.
func (o *Orchestrator) retryDue(ctx context.Context, now time.Time) {
	for _, d := range o.Store.dueLLMRetries(now) {
		if ctx.Err() != nil || !o.retry(ctx, d) {
			return
		}
	}
}

// retry reports whether the LLM can be asked about the next incident.
func (o *Orchestrator) retry(ctx context.Context, d dueRetry) bool {
	lock := o.lockFor(d.incidentID)
	if !lock.TryLock() {
		return true // Handle is on it
	}
	defer lock.Unlock()
	inc, ok := o.Store.GetIncident(d.incidentID)
	if !ok || inc.State != api.IncidentOpen {
		return true
	}
	o.Log.Info("retrying the LLM", "incident", inc.ID, "step", d.step)
	if d.step == stepPropose {
		return o.propose(ctx, inc, inc.Explanation)
	}
	return o.explain(ctx, inc)
}
