package server

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/nirvanagit/talam/internal/server/llm"
	"github.com/nirvanagit/talam/pkg/api"
	"github.com/nirvanagit/talam/pkg/mesh"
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

// LLMRetry is a step of the LLM flow that is running or has failed for an open
// incident. It's persisted before each call, so an attempt counts even if the
// server is killed during it.
type LLMRetry struct {
	Step     string `json:"step"`
	Attempts int    `json:"attempts"`
	// Next is when to try again; zero when talam has given up.
	Next time.Time `json:"next,omitzero"`
	// Queued is since when the step waits for its turn on the schedule
	// (ADR-0019); zero once it has had it.
	Queued time.Time `json:"queued,omitzero"`

	provider int // Store.llmProvider when the attempt began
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

func nextAttempt(attempts, limit int, now time.Time) time.Time {
	if attempts >= limit {
		return time.Time{}
	}
	return now.UTC().Add(retryDelays[attempts-1])
}

// LLMStarted counts an attempt at a step, before its call.
func (s *Store) LLMStarted(incidentID, step string, now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.LLMRetries[incidentID]
	if r == nil || r.Step != step {
		r = &LLMRetry{Step: step}
		s.LLMRetries[incidentID] = r
	}
	r.Attempts++
	r.Queued = time.Time{}
	if step == stepExplain {
		delete(s.LLMAnswers, incidentID)
	}
	r.Next = nextAttempt(r.Attempts, len(retryDelays)+1, now)
	r.provider = s.llmProvider
	s.persistLocked()
}

// LLMFailed records that the attempt failed and returns when the step will be
// tried again, zero if it won't.
func (s *Store) LLMFailed(incidentID, step string, err error, now time.Time) time.Time {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.LLMRetries[incidentID]
	if r == nil || r.Step != step {
		return time.Time{}
	}
	if r.provider != s.llmProvider {
		// The provider changed during the call: this says nothing about the
		// new one, for which RestartLLMRetries has made the step due.
		return r.Next
	}
	r.Next = nextAttempt(r.Attempts, attemptLimit(step, err), now)
	s.persistLocked()
	return r.Next
}

// LLMInterrupted takes back an attempt that a shutdown cut short.
func (s *Store) LLMInterrupted(incidentID string, now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if r := s.LLMRetries[incidentID]; r != nil {
		r.Attempts, r.Next = max(r.Attempts-1, 0), now.UTC()
		s.persistLocked()
	}
}

// LLMDone forgets an incident's attempts.
func (s *Store) LLMDone(incidentID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.LLMRetries[incidentID] != nil {
		delete(s.LLMRetries, incidentID)
		s.persistLocked()
	}
}

// ResumeLLMRetries runs once at startup, before agents can report: it would
// take an incident still waiting for its first explanation for a failed one.
// A restart may have brought a new API key, so each incident talam had given
// up on gets one more attempt. So do those that failed, or were cut short,
// before attempts were counted.
func (s *Store) ResumeLLMRetries(now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	next := now.UTC().Add(retryDelays[0])
	for id, inc := range s.Incidents {
		r := s.LLMRetries[id]
		switch {
		case inc.State != api.IncidentOpen:
		case r == nil && inc.Explanation == "":
			s.LLMRetries[id] = &LLMRetry{Step: stepExplain, Attempts: len(retryDelays), Next: next, Queued: now.UTC()}
		case r != nil && r.Next.IsZero():
			r.Attempts, r.Next, r.Queued = len(retryDelays), next, now.UTC()
		}
	}
	s.persistLocked()
}

// RestartLLMRetries makes every failed step due now, with all its attempts:
// a different provider may succeed where the last one failed.
func (s *Store) RestartLLMRetries(now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.llmProvider++
	for _, r := range s.LLMRetries {
		r.Attempts, r.Next = 0, now.UTC()
		if r.Queued.IsZero() {
			r.Queued = now.UTC() // a new key is no reason to skip the schedule
		}
	}
	s.persistLocked()
}

// dueRetry is an incident whose failed step should run again.
type dueRetry struct {
	incidentID, step string
	next             time.Time
	critical         bool
}

// dueLLMRetries lists what to ask the LLM now, critical incidents first and
// then the longest waiting, and forgets incidents that have been resolved.
func (s *Store) dueLLMRetries(l llm.Limits, now time.Time) []dueRetry {
	s.mu.Lock()
	defer s.mu.Unlock()
	var due []dueRetry
	for id, r := range s.LLMRetries {
		inc := s.Incidents[id]
		switch {
		case inc == nil || inc.State != api.IncidentOpen:
			delete(s.LLMRetries, id)
			s.dirty = true
		case !r.Next.IsZero() && !now.Before(r.Next) && (r.Queued.IsZero() || l.Due(r.Queued, now)):
			due = append(due, dueRetry{id, r.Step, r.Next, len(inc.Findings) > 0 && latestSeverity(inc) == mesh.SeverityCritical})
		}
	}
	slices.SortFunc(due, func(a, b dueRetry) int {
		if a.critical != b.critical {
			if a.critical {
				return -1
			}
			return 1
		}
		if c := a.next.Compare(b.next); c != 0 {
			return c
		}
		return strings.Compare(a.incidentID, b.incidentID)
	})
	return due
}

// missLLMTurn has incidents wait for the schedule's next run: the daily limit
// was reached before their turn. They would otherwise start at midnight, when
// the count does.
func (s *Store) missLLMTurn(due []dueRetry, now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, d := range due {
		if r := s.LLMRetries[d.incidentID]; r != nil && r.Next.Equal(d.next) {
			r.Queued = now.UTC()
		}
	}
	s.persistLocked()
}

// stillDue reports whether nothing has happened to d since it was listed.
func (s *Store) stillDue(d dueRetry) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.LLMRetries[d.incidentID]
	return r != nil && r.Step == d.step && r.Next.Equal(d.next)
}

// RunRetries runs LLM steps that failed or were put off until ctx is done. Call
// ResumeLLMRetries first, before agents can report.
func (o *Orchestrator) RunRetries(ctx context.Context) {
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

// retryDue tries what is due, one at a time, and stops at the first call that
// gets no reply: during an outage the other incidents would only fail too.
func (o *Orchestrator) retryDue(ctx context.Context, now time.Time) {
	l, known := o.limits()
	if !known || o.Store.Durable() != nil { // a call that can't be counted isn't made
		return
	}
	due := o.Store.dueLLMRetries(l, now)
	for i, d := range due {
		// Checked here too, because a try starts with tool calls.
		if o.Store.LLMCallsLeft(l, now) == 0 {
			if !l.Schedule.IsZero() {
				o.Store.missLLMTurn(due[i:], now)
			}
			return
		}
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
	// The round may have taken minutes to get here.
	if !o.Store.stillDue(d) {
		return true
	}
	inc, ok := o.Store.GetIncident(d.incidentID)
	if !ok || inc.State != api.IncidentOpen {
		return true
	}
	o.Log.Info("asking the LLM about a waiting incident", "incident", inc.ID, "step", d.step)
	if d.step == stepPropose {
		return o.propose(ctx, inc, inc.Explanation)
	}
	return o.explain(ctx, inc)
}
