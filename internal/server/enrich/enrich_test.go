package enrich

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"reflect"
	"strings"
	"testing"

	"github.com/nirvanagit/talam/internal/telltale"
	"github.com/nirvanagit/talam/pkg/api"
	"github.com/nirvanagit/talam/pkg/mesh"
)

type fakeToolCaller struct {
	calls     []ToolCall
	result    string
	err       error
	followUps []ToolInfo
}

func (f *fakeToolCaller) CallTool(_ context.Context, c ToolCall) (string, error) {
	f.calls = append(f.calls, c)
	return f.result, f.err
}

func (f *fakeToolCaller) FollowUpTools(string) []ToolInfo { return f.followUps }

func testLogger() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func TestEnrichAddsEvidenceForKnownAnalyzer(t *testing.T) {
	tools := &fakeToolCaller{result: `{"host":"httpbin"}`}
	e := &Enricher{Tools: tools, Log: testLogger()}
	f := mesh.Finding{
		AnalyzerID:  "istio.destinationrule.orphaned-subset",
		Cluster:     "c1",
		Resource:    mesh.ResourceRef{Kind: "DestinationRule", Namespace: "demo", Name: "httpbin"},
		RelatedRefs: []mesh.ResourceRef{{Kind: "VirtualService", Namespace: "clients", Name: "x"}},
		RawEvidence: map[string]any{"subset": "v2"},
	}
	inc := api.Incident{ID: "inc-1", Findings: []mesh.Finding{f, f}}

	out := e.Enrich(context.Background(), inc)

	// Two findings for the same object need one call.
	want := []ToolCall{{Cluster: "c1", Tool: "get_destination_rule", Arguments: map[string]any{"namespace": "demo", "name": "httpbin"},
		IncidentID: "inc-1", Namespaces: []string{"clients", "demo"}, Origin: telltale.OriginCode}}
	if !reflect.DeepEqual(tools.calls, want) {
		t.Fatalf("calls = %+v, want %+v", tools.calls, want)
	}
	enrichment, ok := out.Findings[1].RawEvidence["mcpEnrichment"]
	if !ok {
		t.Fatal("expected mcpEnrichment key added to evidence")
	}
	results := enrichment.([]map[string]any)
	if results[0]["tool"] != "get_destination_rule" || results[0]["result"] != `{"host":"httpbin"}` {
		t.Errorf("unexpected enrichment content: %+v", results)
	}
	// The original evidence key must survive alongside the new one.
	if out.Findings[1].RawEvidence["subset"] != "v2" {
		t.Error("enrichment must not drop existing evidence keys")
	}
	if out.Findings[0].RawEvidence["mcpEnrichment"] != nil {
		t.Error("the same result is in the prompt twice")
	}
	if _, changed := inc.Findings[0].RawEvidence["mcpEnrichment"]; changed {
		t.Error("the incident's own evidence was modified")
	}
}

func TestEnrichLeavesUnknownAnalyzerUntouched(t *testing.T) {
	tools := &fakeToolCaller{result: "should never be called"}
	e := &Enricher{Tools: tools, Log: testLogger()}
	inc := api.Incident{Findings: []mesh.Finding{{AnalyzerID: "some.unmapped.analyzer", RawEvidence: map[string]any{"x": 1}}}}

	out := e.Enrich(context.Background(), inc)

	if len(tools.calls) != 0 {
		t.Fatalf("expected no MCP calls for an analyzer with no table entry, got %v", tools.calls)
	}
	if len(out.Findings[0].RawEvidence) != 1 {
		t.Errorf("evidence should be unmodified, got %+v", out.Findings[0].RawEvidence)
	}
}

func TestEnrichToolFailureIsNonFatal(t *testing.T) {
	tools := &fakeToolCaller{err: fmt.Errorf("connection refused")}
	e := &Enricher{Tools: tools, Log: testLogger()}
	inc := api.Incident{Findings: []mesh.Finding{{
		AnalyzerID: "istio.destinationrule.orphaned-subset",
		Resource:   mesh.ResourceRef{Namespace: "demo", Name: "httpbin"},
	}}}

	out := e.Enrich(context.Background(), inc)

	if _, ok := out.Findings[0].RawEvidence["mcpEnrichment"]; ok {
		t.Error("a failed tool call must not add an mcpEnrichment key at all")
	}
}

func TestEnrichNilEnricherIsNoOp(t *testing.T) {
	var e *Enricher
	inc := api.Incident{Findings: []mesh.Finding{{AnalyzerID: "istio.destinationrule.orphaned-subset"}}}
	out := e.Enrich(context.Background(), inc)
	if len(out.Findings) != 1 {
		t.Fatal("nil Enricher must safely pass the incident through unchanged")
	}
}

func TestEnrichNilToolsIsNoOp(t *testing.T) {
	e := &Enricher{Tools: nil, Log: testLogger()}
	inc := api.Incident{Findings: []mesh.Finding{{AnalyzerID: "istio.destinationrule.orphaned-subset"}}}
	out := e.Enrich(context.Background(), inc)
	if _, ok := out.Findings[0].RawEvidence["mcpEnrichment"]; ok {
		t.Error("an Enricher with no ToolCaller configured must not attempt any call")
	}
}

type fakeRecorder struct {
	incident string
	events   []api.TraceEvent
}

func (r *fakeRecorder) Record(incidentID string, ev api.TraceEvent) {
	r.incident = incidentID
	r.events = append(r.events, ev)
}

func TestEnrichRecordsToolCallsIncludingFailures(t *testing.T) {
	rec := &fakeRecorder{}
	e := &Enricher{Tools: &fakeToolCaller{err: fmt.Errorf("unreachable")}, Log: testLogger(), Recorder: rec}
	e.Enrich(context.Background(), api.Incident{ID: "inc-7", Findings: []mesh.Finding{{
		Cluster:    "c1",
		AnalyzerID: "istio.destinationrule.orphaned-subset",
		Resource:   mesh.ResourceRef{Kind: "DestinationRule", Namespace: "demo", Name: "httpbin"},
	}}})
	if rec.incident != "inc-7" || len(rec.events) != 1 {
		t.Fatalf("recorded %+v for %q", rec.events, rec.incident)
	}
	ev := rec.events[0]
	if ev.Kind != api.TraceMCPCall || ev.Actor != "mcp:c1" || ev.Detail["chosenBy"] != telltale.OriginCode || ev.Error != "unreachable" || ev.Detail["tool"] != "get_destination_rule" {
		t.Errorf("event = %+v", ev)
	}
	if args, _ := ev.Detail["arguments"].(map[string]any); args["name"] != "httpbin" {
		t.Errorf("arguments not recorded: %+v", ev.Detail)
	}
}

func TestOneResultIsCutBeforeItGoesIntoAPrompt(t *testing.T) {
	e := &Enricher{Tools: &fakeToolCaller{result: strings.Repeat("x", 10*maxEvidenceBytes)}, Log: testLogger()}
	out := e.Enrich(context.Background(), api.Incident{Findings: []mesh.Finding{{AnalyzerID: "istio.destinationrule.orphaned-subset"}}})
	got := out.Findings[0].RawEvidence["mcpEnrichment"].([]map[string]any)[0]["result"].(string)
	if len(got) > maxEvidenceBytes+100 || !strings.Contains(got, "cut by talam-server") {
		t.Errorf("%d bytes go into the prompt", len(got))
	}
}
