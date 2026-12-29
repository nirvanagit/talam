package server

import (
	"context"
	"fmt"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/nirvanagit/talam/internal/server/llm"
	"github.com/nirvanagit/talam/pkg/mesh"
)

// firstIndexLLM removes the first subset it finds in the evidence, like a
// model that doesn't notice that some findings are old.
type firstIndexLLM struct{ prompts []string }

func (*firstIndexLLM) Name() string { return "first-index" }
func (p *firstIndexLLM) Complete(_ context.Context, _, user string) (string, error) {
	p.prompts = append(p.prompts, user)
	m := regexp.MustCompile(`"subsetIndex": (\d+)`).FindStringSubmatch(user)
	if m == nil {
		return "", fmt.Errorf("no index in the evidence: %s", user)
	}
	return `{"summary":"x","riskTier":"Low","target":{"kind":"DestinationRule","namespace":"demo","name":"x"},"patch":[{"op":"remove","path":"/spec/subsets/` + m[1] + `"}]}`, nil
}

// An incident that comes back also holds findings from before it was
// resolved. A patch built from one would change the wrong subset.
func TestLLMSeesOnlyTheLatestScan(t *testing.T) {
	s, err := NewStore("")
	if err != nil {
		t.Fatal(err)
	}
	at := func(when time.Time, version string, index int) mesh.Finding {
		f := finding("c1", "istio.destinationrule.orphaned-subset", "x", when)
		f.RawEvidence = map[string]any{"resourceVersion": version, "subsetIndex": index}
		return f
	}
	t0 := time.Now()
	ingest(s, "c1", []mesh.Finding{at(t0, "100", 2)})
	ingest(s, "c1", nil)
	t1 := t0.Add(time.Hour)
	news := ingest(s, "c1", []mesh.Finding{at(t1, "200", 0), at(t1, "200", 1)})
	if len(news) != 1 || len(news[0].Findings) != 3 {
		t.Fatalf("want one incident with both new findings, got %+v", news)
	}

	p := &firstIndexLLM{}
	o := &Orchestrator{Store: s, Log: quiet(), Gateway: &llm.Gateway{ProviderFunc: func() llm.Provider { return p }}}
	o.Handle(context.Background(), news)

	if len(p.prompts) != 2 {
		t.Fatalf("want an explain and a propose call, got %d", len(p.prompts))
	}
	for _, prompt := range p.prompts {
		if strings.Contains(prompt, `"100"`) || strings.Count(prompt, `"subsetIndex"`) != 2 {
			t.Errorf("want only the latest scan's two findings in the prompt: %s", prompt)
		}
	}
	got := s.ListProposals("", "")
	if len(got) != 1 || got[0].TargetResourceVersion != "200" || got[0].Patch[1].Path != "/spec/subsets/0" {
		t.Errorf("proposals = %+v", got)
	}
}
