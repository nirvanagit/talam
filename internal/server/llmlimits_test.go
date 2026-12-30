package server

import (
	"context"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nirvanagit/talam/internal/schedule"
	"github.com/nirvanagit/talam/internal/server/llm"
	"github.com/nirvanagit/talam/pkg/api"
	"github.com/nirvanagit/talam/pkg/mesh"
)

// limit applies l to o as cmd/talam-server does.
func limit(o *Orchestrator, l *llm.Limits, now func() time.Time) {
	o.Limits = func() (llm.Limits, bool) { return *l, true }
	o.Gateway.Budget = func(leave int) error { return o.Store.TakeLLMCall(*l, leave, now()) }
}

func daily(t *testing.T, text string) schedule.Schedule {
	t.Helper()
	s, err := schedule.ParseCron(text, "")
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func anywhere(string) bool { return true }

func TestDailyLimitIsNeverExceeded(t *testing.T) {
	p := &scriptedLLM{}
	now := time.Now()
	s, o, news := retrySetup(t, "", p, "a", "b", "c", "d")
	l := &llm.Limits{CallsPerDay: 5}
	limit(o, l, func() time.Time { return now })
	ctx := context.Background()
	o.Handle(ctx, news)
	for range 20 {
		o.retryDue(ctx, now)
	}
	if p.explains != 3 || p.proposes != 2 {
		t.Fatalf("explains = %d, proposes = %d; want 3 and 2", p.explains, p.proposes)
	}
	st := o.LLMStatus(now, anywhere)
	if st.CallsToday != 5 || st.Waiting != 2 || st.NextRun == nil || !st.NextRun.Equal(l.NextDay(now)) {
		t.Errorf("status = %+v", st)
	}
	inc, _ := s.GetIncident(news[3].ID)
	if !inc.ExplanationPending || inc.ExplainError != "" {
		t.Errorf("a waiting incident must say so, and isn't a failure: %+v", inc)
	}

	// The next day the rest is done, and nothing more.
	now = l.NextDay(now)
	for range 20 {
		o.retryDue(ctx, now)
	}
	if p.explains != 4 || p.proposes != 4 || len(s.LLMRetries) != 0 {
		t.Errorf("explains = %d, proposes = %d, left %v", p.explains, p.proposes, s.LLMRetries)
	}
	if inc, _ = s.GetIncident(news[3].ID); inc.ExplanationPending || inc.Explanation == "" {
		t.Errorf("incident = %+v", inc)
	}
	if st := o.LLMStatus(now, anywhere); st.CallsToday != 3 || st.Waiting != 0 || st.NextRun != nil {
		t.Errorf("status = %+v", st)
	}
}

func TestLimitHoldsUnderConcurrentCalls(t *testing.T) {
	s, _, _ := retrySetup(t, "", &scriptedLLM{}, "a")
	var took atomic.Int32
	var wg sync.WaitGroup
	for range 50 {
		wg.Go(func() {
			if s.TakeLLMCall(llm.Limits{CallsPerDay: 7}, 0, time.Now()) == nil {
				took.Add(1)
			}
		})
	}
	wg.Wait()
	if took.Load() != 7 {
		t.Errorf("%d calls, want 7", took.Load())
	}
}

func TestLimitSurvivesARestartAndAClockSetBack(t *testing.T) {
	path := filepath.Join(t.TempDir(), "store.json")
	s, _, _ := retrySetup(t, path, &scriptedLLM{}, "a")
	l, now := llm.Limits{CallsPerDay: 2}, time.Now()
	for range 2 {
		if err := s.TakeLLMCall(l, 0, now); err != nil {
			t.Fatal(err)
		}
	}
	s, err := NewStore(path) // killed: not closed
	if err != nil {
		t.Fatal(err)
	}
	for _, at := range []time.Time{now, now.Add(-48 * time.Hour)} {
		if s.TakeLLMCall(l, 0, at) == nil {
			t.Errorf("a third call was allowed at %s", at)
		}
	}
	if err := s.TakeLLMCall(l, 0, now.Add(24*time.Hour)); err != nil {
		t.Errorf("the next day: %v", err)
	}
}

func TestCallThatCannotBeCountedIsNotMade(t *testing.T) {
	path := filepath.Join(t.TempDir(), "store.json")
	s, _, _ := retrySetup(t, path, &scriptedLLM{}, "a")
	s.Close()
	l := llm.Limits{CallsPerDay: 5}
	for range 10 {
		if s.TakeLLMCall(l, 0, time.Now()) == nil {
			t.Error("the call was allowed without a record on disk")
		}
	}
	if left := s.LLMCallsLeft(l, time.Now()); left != 5 {
		t.Errorf("%d calls left: those that weren't made were counted", left)
	}
}

func TestZeroMeansNoCalls(t *testing.T) {
	p := &scriptedLLM{}
	_, o, news := retrySetup(t, "", p, "a")
	limit(o, &llm.Limits{}, time.Now)
	o.Handle(context.Background(), news)
	o.retryDue(context.Background(), later(100))
	if st := o.LLMStatus(time.Now(), anywhere); p.explains != 0 || st.Waiting != 1 || st.NextRun != nil {
		t.Errorf("explains = %d, status = %+v", p.explains, st)
	}
}

func TestNothingIsAskedWhileTheLimitsAreUnknown(t *testing.T) {
	p := &scriptedLLM{}
	_, o, news := retrySetup(t, "", p, "a")
	known := false
	o.Limits = func() (llm.Limits, bool) { return llm.Limits{CallsPerDay: 9}, known }
	ctx := context.Background()
	o.Handle(ctx, news)
	o.retryDue(ctx, later(1))
	if p.explains != 0 {
		t.Fatal("asked without knowing the limits")
	}
	known = true
	o.retryDue(ctx, time.Now())
	if p.explains != 1 || p.proposes != 1 {
		t.Errorf("explains = %d, proposes = %d", p.explains, p.proposes)
	}
}

func TestIncidentsWaitForTheSchedule(t *testing.T) {
	path := filepath.Join(t.TempDir(), "store.json")
	p := &scriptedLLM{}
	s, o, news := retrySetup(t, path, p, "a", "b", "gone")
	l := &llm.Limits{CallsPerDay: 100, Schedule: daily(t, "0 6 * * *")}
	now := time.Now()
	limit(o, l, func() time.Time { return now })
	ctx := context.Background()
	o.Handle(ctx, news)
	next := l.Schedule.Next(now)
	if st := o.LLMStatus(now, anywhere); st.Waiting != 3 || st.NextRun == nil || !st.NextRun.Equal(next) {
		t.Fatalf("status = %+v, want the run at %s", st, next)
	}
	ingest(s, "c1", []mesh.Finding{news[0].Findings[0], news[1].Findings[0]}) // the third is over

	// Neither a restart nor a new key starts it early.
	s.Close()
	s, err := NewStore(path)
	if err != nil {
		t.Fatal(err)
	}
	o.Store = s
	s.ResumeLLMRetries(now)
	s.RestartLLMRetries(now)
	o.retryDue(ctx, next.Add(-time.Second))
	if p.explains != 0 {
		t.Fatalf("%d calls before the scheduled time", p.explains)
	}
	now = next
	o.retryDue(ctx, now)
	if p.explains != 2 || p.proposes != 2 {
		t.Fatalf("explains = %d, proposes = %d; want only the two open ones", p.explains, p.proposes)
	}
}

func TestRemovingTheScheduleReleasesWhatWaits(t *testing.T) {
	p := &scriptedLLM{}
	_, o, news := retrySetup(t, "", p, "a")
	l := &llm.Limits{CallsPerDay: 100, Schedule: daily(t, "0 6 1 * *")}
	limit(o, l, time.Now)
	o.Handle(context.Background(), news)
	l.Schedule = schedule.Schedule{}
	o.retryDue(context.Background(), time.Now())
	if p.explains != 1 {
		t.Errorf("explains = %d", p.explains)
	}
}

// Those that the day's calls weren't enough for wait for the next 6:00, not
// for midnight.
func TestLimitReachedDuringAScheduledRun(t *testing.T) {
	p := &scriptedLLM{}
	_, o, news := retrySetup(t, "", p, "a", "b", "c")
	l := &llm.Limits{CallsPerDay: 2, Schedule: daily(t, "0 6 * * *")}
	now := time.Now()
	limit(o, l, func() time.Time { return now })
	ctx := context.Background()
	o.Handle(ctx, news)
	now = l.Schedule.Next(now)
	o.retryDue(ctx, now)
	if p.explains != 1 || p.proposes != 1 {
		t.Fatalf("explains = %d, proposes = %d", p.explains, p.proposes)
	}
	second := l.Schedule.Next(now)
	if st := o.LLMStatus(now, anywhere); !st.NextRun.Equal(second) {
		t.Errorf("next run = %s, want %s", st.NextRun, second)
	}
	now = l.NextDay(now)
	o.retryDue(ctx, now)
	if p.explains != 1 {
		t.Fatal("asked at midnight")
	}
	now = second
	o.retryDue(ctx, now)
	if p.explains != 2 {
		t.Errorf("explains = %d", p.explains)
	}
}

func TestCriticalIncidentsGoFirst(t *testing.T) {
	s, o, news := retrySetup(t, "", &scriptedLLM{}, "a", "b")
	limit(o, &llm.Limits{}, time.Now)
	o.Handle(context.Background(), news)
	worse := news[1].Findings[0]
	worse.Severity = mesh.SeverityCritical
	first := news[0].Findings[0]
	first.Severity = mesh.SeverityWarning
	ingest(s, "c1", []mesh.Finding{first, worse})
	if due := s.dueLLMRetries(llm.Limits{}, later(1)); len(due) != 2 || due[0].incidentID != news[1].ID {
		t.Errorf("due = %+v", due)
	}
}

// A problem that comes and goes would otherwise cost a call every time.
func TestSameEvidenceIsExplainedOnce(t *testing.T) {
	p := &scriptedLLM{}
	s, o, news := retrySetup(t, "", p, "x")
	ctx := context.Background()
	o.Handle(ctx, news)
	at := time.Now()
	back := func(evidence map[string]any) []api.Incident {
		ingest(s, "c1", nil)
		f := news[0].Findings[0]
		at = at.Add(time.Minute) // every scan has its own time
		f.DetectedAt, f.RawEvidence = at, evidence
		return ingest(s, "c1", []mesh.Finding{f})
	}
	for range 5 {
		o.Handle(ctx, back(news[0].Findings[0].RawEvidence))
	}
	if p.explains != 1 || p.proposes != 1 {
		t.Fatalf("explains = %d, proposes = %d", p.explains, p.proposes)
	}
	o.Handle(ctx, back(map[string]any{"new": "evidence"}))
	if p.explains != 2 {
		t.Error("new evidence wasn't explained")
	}
	// Failed since: the older evidence's explanation is gone.
	p.explainErr = errDown
	o.Handle(ctx, back(map[string]any{"third": "evidence"}))
	p.explainErr = nil
	o.Handle(ctx, back(map[string]any{"new": "evidence"}))
	if p.explains != 4 {
		t.Errorf("explains = %d, want 4", p.explains)
	}
}

// A clock that was years ahead for a moment must not stop the LLM for years.
func TestCountRecoversFromAWrongClock(t *testing.T) {
	s, _, _ := retrySetup(t, "", &scriptedLLM{}, "a")
	l, now := llm.Limits{CallsPerDay: 2}, time.Now()
	_ = s.TakeLLMCall(l, 0, now.AddDate(3, 0, 0))
	for i, want := range []bool{true, true, false} {
		if ok := s.TakeLLMCall(l, 0, now) == nil; ok != want {
			t.Errorf("call %d allowed = %t", i+1, ok)
		}
	}
	if err := s.TakeLLMCall(l, 0, now.AddDate(0, 0, 1)); err != nil {
		t.Errorf("the next day: %v", err)
	}
}

// Explained for A, back with B while the schedule holds the LLM back, and then
// back with A: the explanation is right again, and nothing is waited for.
func TestBackToExplainedEvidenceStopsWaiting(t *testing.T) {
	for _, dropped := range []bool{false, true} {
		p := &scriptedLLM{}
		s, o, news := retrySetup(t, "", p, "x")
		ctx := context.Background()
		o.Handle(ctx, news)
		l := &llm.Limits{CallsPerDay: 100, Schedule: daily(t, "0 6 * * *")}
		limit(o, l, time.Now)
		f := news[0].Findings[0]
		evidence := f.RawEvidence
		for i, ev := range []map[string]any{{"b": 1}, evidence} {
			ingest(s, "c1", nil)
			if dropped {
				o.retryDue(ctx, time.Now()) // forgets resolved incidents
			}
			f.DetectedAt, f.RawEvidence = time.Now().Add(time.Duration(i+1)*time.Minute), ev
			o.Handle(ctx, ingest(s, "c1", []mesh.Finding{f}))
			if inc, _ := s.GetIncident(news[0].ID); inc.ExplanationPending != (i == 0) {
				t.Errorf("step %d: pending = %t", i, inc.ExplanationPending)
			}
		}
		o.retryDue(ctx, later(50))
		if p.explains != 1 {
			t.Errorf("explains = %d", p.explains)
		}
	}
}
