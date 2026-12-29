package llm

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"

	analyzers "github.com/nirvanagit/talam/internal/analyzers/istio"
	"github.com/nirvanagit/talam/pkg/mesh"
)

func TestEveryAnalyzerHasNotes(t *testing.T) {
	for _, a := range analyzers.All() {
		if notes[a.ID()] == "" {
			t.Errorf("no notes for %s: say how Istio behaves for what it reports", a.ID())
		}
	}
	if len(notes) != len(analyzers.All()) {
		t.Errorf("%d notes for %d analyzers", len(notes), len(analyzers.All()))
	}
}

type systemRecorder struct{ systems []string }

func (*systemRecorder) Name() string { return "recorder" }
func (r *systemRecorder) Complete(_ context.Context, system, _ string) (string, error) {
	r.systems = append(r.systems, system)
	return `{"noPatch":true,"reason":"x"}`, nil
}

func TestNotesGoIntoTheSystemPromptOnce(t *testing.T) {
	inc := testIncident()
	inc.Findings = []mesh.Finding{{AnalyzerID: "istio.authz.deny-all-shadow"}, {AnalyzerID: "istio.authz.deny-all-shadow"}, {AnalyzerID: "made.up"}}
	r := &systemRecorder{}
	g := &Gateway{ProviderFunc: func() Provider { return r }}
	if _, err := g.Explain(context.Background(), inc); err != nil {
		t.Fatal(err)
	}
	_, _ = g.Propose(context.Background(), inc, "x")
	if len(r.systems) != 2 {
		t.Fatalf("want two calls, got %d", len(r.systems))
	}
	for _, s := range r.systems {
		if strings.Count(s, "AuthorizationPolicies have no priority") != 1 {
			t.Errorf("want the analyzer's notes exactly once in: %s", s)
		}
	}
}

type reply string

func (r reply) RoundTrip(*http.Request) (*http.Response, error) {
	return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(string(r)))}, nil
}

// Half an explanation can read like a whole one.
func TestRepliesThatWereCutOffAreNotUsed(t *testing.T) {
	anthropic := func(stop string) Provider {
		return &Anthropic{APIKey: "k", Client: &http.Client{Transport: reply(`{"content":[{"type":"text","text":"half"}],"stop_reason":"` + stop + `"}`)}}
	}
	openai := func(finish string) Provider {
		return &OpenAICompatible{BaseURL: "http://llm", Client: &http.Client{Transport: reply(`{"choices":[{"message":{"content":"half"},"finish_reason":"` + finish + `"}]}`)}}
	}
	for _, c := range []struct {
		name string
		p    Provider
		ok   bool
	}{
		{"anthropic end_turn", anthropic("end_turn"), true},
		{"anthropic max_tokens", anthropic("max_tokens"), false},
		{"anthropic refusal", anthropic("refusal"), false},
		{"openai stop", openai("stop"), true},
		{"openai without a reason", openai(""), true},
		{"openai length", openai("length"), false},
		{"openai content_filter", openai("content_filter"), false},
	} {
		text, err := c.p.Complete(context.Background(), "", "")
		if (err == nil) != c.ok || (text == "half") != c.ok {
			t.Errorf("%s: got %q, %v", c.name, text, err)
		}
	}
}
