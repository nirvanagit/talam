package server

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"time"

	"github.com/nirvanagit/talam/internal/server/llm"
	"github.com/nirvanagit/talam/pkg/api"
	"github.com/nirvanagit/talam/pkg/mesh"
)

// LLMUsage counts the calls of one day.
type LLMUsage struct {
	Day   string `json:"day,omitempty"`
	Calls int    `json:"calls,omitempty"`
}

func (s *Store) callsLocked(l llm.Limits, now time.Time) int {
	// A day just before the counted one means that the clock or the time zone
	// moved back, which must not start a new count. A counted day further
	// ahead comes from a clock that was wrong, and would block every call
	// until then.
	if l.Day(now) > s.LLMUsage.Day || s.LLMUsage.Day > l.Day(now.AddDate(0, 0, 2)) {
		return 0
	}
	return s.LLMUsage.Calls
}

// LLMCallsLeft is how many calls the limit still allows today.
func (s *Store) LLMCallsLeft(l llm.Limits, now time.Time) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return max(0, l.CallsPerDay-s.callsLocked(l, now))
}

// TakeLLMCall counts a call that is about to be made, or returns llm.ErrLimit
// if fewer than leave calls would be left after it. The count is on disk
// before the call, so a server that keeps crashing can't exceed the limit.
func (s *Store) TakeLLMCall(l llm.Limits, leave int, now time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	calls := s.callsLocked(l, now)
	if calls+1+leave > l.CallsPerDay {
		return llm.ErrLimit
	}
	old, day := s.LLMUsage, l.Day(now)
	if calls > 0 {
		day = max(day, old.Day)
	}
	s.LLMUsage = LLMUsage{Day: day, Calls: calls + 1}
	if s.persistLocked(); s.persistErr != nil {
		s.LLMUsage = old // it won't be made
		return fmt.Errorf("%w: a call that can't be counted isn't made: %w", llm.ErrLimit, s.persistErr)
	}
	return nil
}

// LLMQueue puts a step off until the schedule and the daily limit allow it.
func (s *Store) LLMQueue(incidentID, step string, now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.LLMRetries[incidentID]
	if r == nil || r.Step != step {
		r = &LLMRetry{Step: step}
		s.LLMRetries[incidentID] = r
	} else if r.Queued.IsZero() { // LLMStarted counted a call that wasn't made
		r.Attempts = max(r.Attempts-1, 0)
	}
	r.Next, r.Queued = now.UTC(), now.UTC()
	if inc := s.Incidents[incidentID]; inc != nil && step == stepExplain {
		inc.ExplanationPending = true
	}
	s.persistLocked()
}

// llmAnswer is the evidence an incident's explanation is about.
type llmAnswer struct {
	Evidence string `json:"evidence"`
	// Done is true once the proposal step is over too.
	Done bool `json:"done,omitempty"`
}

// evidenceKey is the same for two scans that found the same.
func evidenceKey(findings []mesh.Finding) string {
	fs := make([]mesh.Finding, len(findings))
	for i, f := range findings {
		f.DetectedAt = time.Time{}
		fs[i] = f
	}
	raw, err := json.Marshal(fs)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// keepLLMAnswer reports whether the LLM has already dealt with exactly what
// the incident's newest scan found. If so, nothing is left to wait for.
func (s *Store) keepLLMAnswer(inc api.Incident) bool {
	key := evidenceKey(latestFindings(inc.Findings))
	s.mu.Lock()
	defer s.mu.Unlock()
	a, cur := s.LLMAnswers[inc.ID], s.Incidents[inc.ID]
	if key == "" || a == nil || !a.Done || a.Evidence != key || cur == nil || cur.Explanation == "" {
		return false
	}
	// The incident may have been back with other evidence in between, and
	// gone again before its turn.
	delete(s.LLMRetries, inc.ID)
	cur.ExplanationPending = false
	s.persistLocked()
	return true
}

func (s *Store) setLLMAnswer(incidentID, evidence string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.LLMAnswers[incidentID] = &llmAnswer{Evidence: evidence}
	s.dirty = true
}

func (s *Store) finishLLMAnswer(incidentID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if a := s.LLMAnswers[incidentID]; a != nil {
		a.Done = true
		s.dirty = true
	}
}

// limits returns what holds the LLM back, and false while that isn't known.
func (o *Orchestrator) limits() (llm.Limits, bool) {
	if o.Limits == nil {
		return llm.Limits{CallsPerDay: 1 << 30}, true
	}
	return o.Limits()
}

// LLMStatus summarizes the use of the LLM. Waiting counts the incidents in
// the clusters that allowed returns true for.
func (o *Orchestrator) LLMStatus(now time.Time, allowed func(cluster string) bool) api.LLMStatus {
	l, known := o.limits()
	left := o.Store.LLMCallsLeft(l, now)
	st := api.LLMStatus{CallsPerDay: l.CallsPerDay, Held: !known}
	o.Store.mu.Lock()
	st.CallsToday = o.Store.callsLocked(l, now)
	for id, r := range o.Store.LLMRetries {
		if inc := o.Store.Incidents[id]; !r.Queued.IsZero() && inc != nil && inc.State == api.IncidentOpen && allowed(incidentCluster(*inc)) {
			st.Waiting++
		}
	}
	o.Store.mu.Unlock()
	if !known || l.CallsPerDay == 0 {
		return st
	}
	from := now
	if left == 0 {
		from = l.NextDay(now)
	}
	if !l.Schedule.IsZero() {
		st.Schedule = l.Schedule.String()
		next := l.Schedule.Next(from.Add(-time.Second)) // midnight itself counts
		st.NextRun = &next
	} else if left == 0 {
		st.NextRun = &from
	}
	return st
}
