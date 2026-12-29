package server

import (
	"context"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/nirvanagit/talam/internal/server/enrich"
	"github.com/nirvanagit/talam/internal/server/llm"
	"github.com/nirvanagit/talam/pkg/mesh"
)

// What an agent says about its tools goes into every plan prompt.
func TestToolListIsBounded(t *testing.T) {
	long := strings.Repeat("x", maxToolName+1)
	schema := map[string]any{"type": "object", "description": strings.Repeat("s", maxToolSchema)}
	got := boundTools([]*mcp.Tool{nil, {Name: "ok", Description: strings.Repeat("d", 5000)}, {Name: long}, {Name: "schema", InputSchema: schema}, {Name: "last"}})
	if len(got) != 2 || got[0].Name != "ok" || len(got[0].Description) != maxToolDescription || got[1].Name != "last" {
		t.Errorf("kept %d tools: %.200v", len(got), got)
	}
	var many []*mcp.Tool
	for range 500 {
		many = append(many, &mcp.Tool{Name: strings.Repeat("n", maxToolName), Description: strings.Repeat("d", maxToolDescription), InputSchema: map[string]any{"d": strings.Repeat("s", 3000)}})
	}
	total := 0
	for _, x := range boundTools(many) {
		total += len(x.Name) + len(x.Description) + 3000
	}
	if total == 0 || total > maxToolList {
		t.Errorf("the list is %d bytes", total)
	}
	if n := len(boundTools(append(make([]*mcp.Tool, 0), repeat(&mcp.Tool{Name: "t"}, 500)...))); n != maxTools {
		t.Errorf("%d tools", n)
	}
}

func repeat(t *mcp.Tool, n int) (out []*mcp.Tool) {
	for range n {
		out = append(out, t)
	}
	return out
}

type countingTools struct{ calls int }

func (c *countingTools) CallTool(context.Context, enrich.ToolCall) (string, error) {
	c.calls++
	return "LIVE-STATE", nil
}
func (c *countingTools) FollowUpTools(string) []enrich.ToolInfo { return nil }

type promptLog struct{ prompts []string }

func (p *promptLog) Name() string { return "log" }
func (p *promptLog) Complete(_ context.Context, _, user string) (string, error) {
	p.prompts = append(p.prompts, user)
	return "because", nil
}

// The fix is proposed from the evidence that was explained, not from a second
// look that may differ.
func TestProposalUsesTheExplainedEvidence(t *testing.T) {
	store, _ := NewStore("")
	incs, _ := store.IngestFindings("c1", "v1", []mesh.Finding{{AnalyzerID: "istio.destinationrule.orphaned-subset", Cluster: "c1",
		Resource: mesh.ResourceRef{Kind: "DestinationRule", Namespace: "demo", Name: "web"}, RawEvidence: map[string]any{"subset": "v2"}}}, func(string) bool { return true })
	tools, model := &countingTools{}, &promptLog{}
	o := &Orchestrator{Store: store, Log: quiet(), Enricher: &enrich.Enricher{Tools: tools, Log: quiet()},
		Gateway: &llm.Gateway{ProviderFunc: func() llm.Provider { return model }}}
	o.Handle(context.Background(), incs)
	if len(incs) != 1 || len(model.prompts) != 2 || tools.calls != 1 {
		t.Fatalf("%d incidents, %d prompts, %d tool calls", len(incs), len(model.prompts), tools.calls)
	}
	for i, p := range model.prompts {
		if !strings.Contains(p, "LIVE-STATE") {
			t.Errorf("prompt %d lacks the tool result", i)
		}
	}
}
