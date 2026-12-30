package server

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nirvanagit/talam/internal/server/llm"
	"github.com/nirvanagit/talam/pkg/api"
	"github.com/nirvanagit/talam/pkg/mesh"
)

// scriptedLLM fails each step while its error is set.
type scriptedLLM struct {
	explainErr, proposeErr error
	explains, proposes     int
	during                 func()
}

func (*scriptedLLM) Name() string { return "scripted" }
func (p *scriptedLLM) Complete(_ context.Context, system, _ string) (string, error) {
	if p.during != nil {
		p.during()
	}
	if strings.Contains(system, "RFC 6902") {
		p.proposes++
		return `{"noPatch":true,"reason":"none"}`, p.proposeErr
	}
	p.explains++
	return "the cause", p.explainErr
}

var errDown = errors.New("connection refused")

func retrySetup(t *testing.T, path string, p *scriptedLLM, names ...string) (*Store, *Orchestrator, []api.Incident) {
	t.Helper()
	s, err := NewStore(path)
	if err != nil {
		t.Fatal(err)
	}
	var fs []mesh.Finding
	for _, n := range names {
		fs = append(fs, finding("c1", "istio.destinationrule.orphaned-subset", n, time.Now()))
	}
	o := &Orchestrator{Store: s, Log: quiet(), Gateway: &llm.Gateway{ProviderFunc: func() llm.Provider { return p }}}
	return s, o, ingest(s, "c1", fs)
}

// later is past every delay, so whatever hasn't been given up is due.
func later(n int) time.Time { return time.Now().Add(time.Duration(n) * 2 * time.Hour) }

func TestExplanationIsRetriedAfterAnOutage(t *testing.T) {
	p := &scriptedLLM{explainErr: errDown}
	s, o, news := retrySetup(t, "", p, "x")
	ctx := context.Background()
	o.Handle(ctx, news)
	o.retryDue(ctx, time.Now().Add(30*time.Second))
	if p.explains != 1 {
		t.Fatalf("retried before the delay: %d calls", p.explains)
	}
	p.explainErr = nil
	o.retryDue(ctx, later(1))
	inc, _ := s.GetIncident(news[0].ID)
	if inc.Explanation != "the cause" || inc.ExplainError != "" || p.proposes != 1 {
		t.Fatalf("incident = %+v, proposes = %d", inc, p.proposes)
	}
	o.retryDue(ctx, later(2))
	if p.explains != 2 || p.proposes != 1 || len(s.LLMRetries) != 0 {
		t.Errorf("a finished incident is still retried: %+v", p)
	}
}

func TestRetriesAreLimited(t *testing.T) {
	cutOff := llm.UnusableReply{Err: errors.New("the reply was cut off")}
	for name, c := range map[string]struct {
		p                  scriptedLLM
		explains, proposes int
	}{
		"explain, no reply":      {scriptedLLM{explainErr: errDown}, 5, 0},
		"explain, unusable":      {scriptedLLM{explainErr: cutOff}, 2, 0},
		"propose, no reply":      {scriptedLLM{proposeErr: errDown}, 1, 5},
		"propose, unusable":      {scriptedLLM{proposeErr: cutOff}, 1, 1},
		"nothing wrong, no more": {scriptedLLM{}, 1, 1},
	} {
		t.Run(name, func(t *testing.T) {
			_, o, news := retrySetup(t, "", &c.p, "x")
			o.Handle(context.Background(), news)
			for i := 1; i <= 10; i++ {
				o.retryDue(context.Background(), later(i))
			}
			if c.p.explains != c.explains || c.p.proposes != c.proposes {
				t.Errorf("explains = %d, proposes = %d; want %d, %d", c.p.explains, c.p.proposes, c.explains, c.proposes)
			}
		})
	}
}

func TestOutageCostsOneCallPerRound(t *testing.T) {
	p := &scriptedLLM{explainErr: errDown}
	_, o, news := retrySetup(t, "", p, "x", "y", "z")
	o.Handle(context.Background(), news)
	o.retryDue(context.Background(), later(1))
	if p.explains != 4 {
		t.Errorf("want one retry in the round, got %d", p.explains-3)
	}
	p.explainErr = nil
	o.retryDue(context.Background(), later(2))
	if p.explains != 7 {
		t.Errorf("want all three explained once it works, got %d", p.explains-4)
	}
}

func TestNewProviderAndRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "store.json")
	p := &scriptedLLM{explainErr: errDown}
	s, o, news := retrySetup(t, path, p, "x")
	ctx := context.Background()
	o.Handle(ctx, news)
	giveUp := func() {
		for i := 1; i <= 10; i++ {
			o.retryDue(ctx, later(i))
		}
	}
	giveUp()
	s.Close()

	// Restarted: the count survives, and there is one more attempt.
	s, err := NewStore(path)
	if err != nil {
		t.Fatal(err)
	}
	o.Store = s
	s.ResumeLLMRetries(time.Now())
	giveUp()
	if p.explains != 6 {
		t.Fatalf("want one attempt after a restart, got %d", p.explains-5)
	}

	// A changed provider starts over, at once.
	s.RestartLLMRetries(time.Now())
	p.explainErr = nil
	o.retryDue(ctx, time.Now())
	if inc, _ := s.GetIncident(news[0].ID); inc.Explanation == "" {
		t.Error("not explained by the new provider")
	}
}

func TestResumeFindsFailuresFromAnOlderVersion(t *testing.T) {
	p := &scriptedLLM{}
	s, o, news := retrySetup(t, "", p, "x")
	s.SetExplanation(news[0].ID, "", "401 Unauthorized") // v0.1.0 recorded no more than this
	s.ResumeLLMRetries(time.Now())
	o.retryDue(context.Background(), later(1))
	if inc, _ := s.GetIncident(news[0].ID); inc.Explanation == "" || inc.ExplainError != "" {
		t.Errorf("incident = %+v", inc)
	}
}

func TestResolvedIncidentIsNotRetriedAndReopeningStartsOver(t *testing.T) {
	p := &scriptedLLM{explainErr: errDown}
	s, o, news := retrySetup(t, "", p, "x")
	ctx := context.Background()
	o.Handle(ctx, news)
	ingest(s, "c1", nil)
	o.retryDue(ctx, later(1))
	if p.explains != 1 || len(s.LLMRetries) != 0 {
		t.Fatalf("a resolved incident was retried: %d calls, %v", p.explains, s.LLMRetries)
	}
	again := ingest(s, "c1", []mesh.Finding{finding("c1", "istio.destinationrule.orphaned-subset", "x", time.Now().Add(time.Minute))})
	o.Handle(ctx, again)
	if r := s.LLMRetries[again[0].ID]; r == nil || r.Attempts != 1 {
		t.Errorf("retry = %+v", r)
	}
}

func TestShutdownIsNotAFailure(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	p := &scriptedLLM{explainErr: errDown}
	s, o, news := retrySetup(t, "", p, "x")
	o.Handle(context.Background(), news)
	p.during, p.explainErr = cancel, context.Canceled
	o.retryDue(ctx, later(1))
	if r := s.LLMRetries[news[0].ID]; r.Attempts != 1 {
		t.Errorf("attempts = %d", r.Attempts)
	}
}

// While a round is busy with one incident, another can come back and be
// explained. Repeating it could replace a good explanation with an error.
func TestRoundSkipsWhatWasExplainedMeanwhile(t *testing.T) {
	p := &scriptedLLM{explainErr: errDown}
	s, o, news := retrySetup(t, "", p, "x", "y")
	ctx := context.Background()
	o.Handle(ctx, news)
	due := s.dueLLMRetries(llm.Limits{}, later(1))
	if len(due) != 2 {
		t.Fatalf("due = %+v", due)
	}
	second, _ := s.GetIncident(due[1].incidentID)
	p.explainErr = nil
	p.during = func() {
		p.during = nil
		o.Handle(ctx, []api.Incident{second})
	}
	o.retryDue(ctx, later(1))
	if p.explains != 4 || p.proposes != 2 {
		t.Errorf("explains = %d, proposes = %d; want 4 and 2", p.explains, p.proposes)
	}
}

func TestProposalCutShortByAShutdownIsMadeLater(t *testing.T) {
	path := filepath.Join(t.TempDir(), "store.json")
	p := &scriptedLLM{explainErr: errDown}
	s, o, news := retrySetup(t, path, p, "x")
	o.Handle(context.Background(), news)
	ctx, cancel := context.WithCancel(context.Background())
	p.explainErr, p.proposeErr = nil, context.Canceled
	calls := 0
	p.during = func() {
		if calls++; calls == 2 {
			cancel()
		}
	}
	o.retryDue(ctx, later(1))
	s.Close()

	s, err := NewStore(path)
	if err != nil {
		t.Fatal(err)
	}
	o.Store, p.during, p.proposeErr = s, nil, nil
	s.ResumeLLMRetries(time.Now())
	o.retryDue(context.Background(), later(2))
	if p.explains != 2 || p.proposes != 2 || len(s.LLMRetries) != 0 {
		t.Errorf("explains = %d, proposes = %d, retries = %v", p.explains, p.proposes, s.LLMRetries)
	}
}

// A killed server never learns how its call ended.
func TestAttemptCountsEvenIfTheServerIsKilled(t *testing.T) {
	path := filepath.Join(t.TempDir(), "store.json")
	s, _, news := retrySetup(t, path, &scriptedLLM{}, "x")
	s.LLMStarted(news[0].ID, stepExplain, time.Now())
	s, err := NewStore(path) // not closed
	if err != nil {
		t.Fatal(err)
	}
	s.ResumeLLMRetries(time.Now())
	if r := s.LLMRetries[news[0].ID]; r == nil || r.Attempts != 1 || !r.Next.After(time.Now().Add(50*time.Second)) {
		t.Errorf("retry = %+v", r)
	}
}

func TestResumeFindsAnExplanationThatNeverFinished(t *testing.T) {
	p := &scriptedLLM{}
	s, o, news := retrySetup(t, "", p, "x")
	s.ResumeLLMRetries(time.Now())
	o.retryDue(context.Background(), later(1))
	if inc, _ := s.GetIncident(news[0].ID); inc.Explanation == "" {
		t.Error("never explained")
	}
}

// The old provider's failure must not use up the new one's attempts.
func TestProviderChangedDuringACall(t *testing.T) {
	p := &scriptedLLM{proposeErr: llm.UnusableReply{Err: errors.New("nonsense")}}
	s, o, news := retrySetup(t, "", p, "x")
	p.during = func() {
		if p.explains == 1 {
			s.RestartLLMRetries(time.Now())
		}
	}
	o.Handle(context.Background(), news)
	p.during, p.proposeErr = nil, nil
	o.retryDue(context.Background(), time.Now())
	if p.explains != 1 || p.proposes != 2 {
		t.Errorf("explains = %d, proposes = %d; want 1 and 2", p.explains, p.proposes)
	}
}
