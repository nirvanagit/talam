package enrich

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/nirvanagit/talam/internal/telltale"
	"github.com/nirvanagit/talam/pkg/api"
	"github.com/nirvanagit/talam/pkg/mesh"
)

// scriptedPlanner answers with its plans in order, then is done.
type scriptedPlanner struct {
	plans []*PlannedCall
	err   error
	seen  []any // the followUpCalls evidence at each turn
	left  []int
}

func (p *scriptedPlanner) PlanToolCall(_ context.Context, inc api.Incident, _ []string, _ []ToolInfo, left int) (*PlannedCall, error) {
	p.seen = append(p.seen, inc.Findings[len(inc.Findings)-1].RawEvidence["followUpCalls"])
	p.left = append(p.left, left)
	if len(p.plans) == 0 {
		return nil, p.err
	}
	next := p.plans[0]
	p.plans = p.plans[1:]
	return next, nil
}

func plan(tool, ns string) *PlannedCall {
	return &PlannedCall{Tool: tool, Arguments: map[string]any{"namespace": ns}, Why: "because"}
}

func followUpIncident() api.Incident {
	return api.Incident{ID: "inc-1", Findings: []mesh.Finding{{Cluster: "c1",
		Resource:    mesh.ResourceRef{Kind: "DestinationRule", Namespace: "demo", Name: "web"},
		RelatedRefs: []mesh.ResourceRef{{Kind: "VirtualService", Namespace: "clients", Name: "x"}},
		RawEvidence: map[string]any{"subset": "v2"},
	}}}
}

var podTools = []ToolInfo{{Name: "list_pods"}, {Name: "list_sidecars"}}

func TestFollowUpsAreCappedAndRecordedBeforeTheyAreSent(t *testing.T) {
	tools := &fakeToolCaller{result: "pods", followUps: podTools}
	rec := &fakeRecorder{}
	p := &scriptedPlanner{plans: []*PlannedCall{plan("list_pods", "demo"), plan("list_sidecars", "demo"), plan("list_pods", "clients"), plan("list_sidecars", "clients")}}
	in := followUpIncident()
	out := (&Enricher{Tools: tools, Planner: p, Log: testLogger(), Recorder: rec}).FollowUp(context.Background(), in)

	if len(tools.calls) != MaxFollowUps {
		t.Fatalf("%d calls made, the cap is %d", len(tools.calls), MaxFollowUps)
	}
	for _, c := range tools.calls {
		if c.Origin != telltale.OriginLLM || c.Cluster != "c1" || c.IncidentID != "inc-1" || len(c.Namespaces) != 2 {
			t.Errorf("call = %+v", c)
		}
	}
	if len(rec.events) != 2*MaxFollowUps {
		t.Fatalf("events = %+v", rec.events)
	}
	for i, ev := range rec.events {
		want := api.TraceMCPRequest
		if i%2 == 1 {
			want = api.TraceMCPCall
		}
		if ev.Kind != want || ev.Detail["arguments"] == nil {
			t.Errorf("event %d = %+v, want kind %s with arguments", i, ev, want)
		}
	}
	if got := out.Findings[0].RawEvidence["followUpCalls"].([]map[string]any); len(got) != 3 || got[0]["result"] != "pods" {
		t.Errorf("evidence = %+v", got)
	}
	if p.seen[0] != nil || len(p.seen[2].([]map[string]any)) != 2 {
		t.Errorf("the planner should see earlier results: %v", p.seen)
	}
	if in.Findings[0].RawEvidence["followUpCalls"] != nil {
		t.Error("the incident's own evidence was modified")
	}
}

// What a misled model asks for beyond its limits is refused, recorded, and
// still counted.
func TestFollowUpRefusals(t *testing.T) {
	for name, c := range map[string]struct {
		plans []*PlannedCall
		calls int
		want  string
	}{
		"unknown tool":       {[]*PlannedCall{plan("delete_everything", "demo")}, 0, "there is no tool"},
		"another namespace":  {[]*PlannedCall{plan("list_pods", "kube-system")}, 0, "isn't one of the incident's"},
		"namespace as list":  {[]*PlannedCall{{Tool: "list_pods", Arguments: map[string]any{"namespace": []any{"demo"}}}}, 0, "isn't one of the incident's"},
		"oversized":          {[]*PlannedCall{{Tool: "list_pods", Arguments: map[string]any{"namespace": "demo", "x": strings.Repeat("a", maxPlanArguments)}}}, 0, "arguments are over"},
		"repeated":           {[]*PlannedCall{plan("list_pods", "demo"), plan("list_pods", "demo")}, 1, "already made"},
		"refusals are bound": {[]*PlannedCall{plan("a", "demo"), plan("b", "demo"), plan("c", "demo"), plan("list_pods", "demo")}, 0, "there is no tool"},
	} {
		t.Run(name, func(t *testing.T) {
			tools, rec := &fakeToolCaller{followUps: podTools}, &fakeRecorder{}
			(&Enricher{Tools: tools, Planner: &scriptedPlanner{plans: c.plans}, Log: testLogger(), Recorder: rec}).FollowUp(context.Background(), followUpIncident())
			if len(tools.calls) != c.calls {
				t.Errorf("%d calls sent, want %d", len(tools.calls), c.calls)
			}
			last := rec.events[len(rec.events)-1]
			if last.Kind != api.TraceMCPRequest || !strings.Contains(last.Error, c.want) {
				t.Errorf("last event = %+v, want a refusal with %q", last, c.want)
			}
		})
	}
}

func TestNoFollowUpsUnlessTheClusterAllowsThem(t *testing.T) {
	p := &scriptedPlanner{plans: []*PlannedCall{plan("list_pods", "demo")}}
	(&Enricher{Tools: &fakeToolCaller{}, Planner: p, Log: testLogger()}).FollowUp(context.Background(), followUpIncident())
	if len(p.left) != 0 {
		t.Error("the LLM was asked although the cluster offers it no tools")
	}
}

func TestFollowUpFailuresDoNotBlockExplaining(t *testing.T) {
	tools := &fakeToolCaller{err: errors.New("gone"), followUps: podTools}
	p := &scriptedPlanner{plans: []*PlannedCall{plan("list_pods", "demo")}, err: errors.New("model down")}
	out := (&Enricher{Tools: tools, Planner: p, Log: testLogger()}).FollowUp(context.Background(), followUpIncident())
	got := out.Findings[0].RawEvidence["followUpCalls"].([]map[string]any)
	if len(got) != 1 || got[0]["error"] != "gone" {
		t.Errorf("evidence = %+v", got)
	}
}

type deadlinePlanner struct{ left time.Duration }

func (p *deadlinePlanner) PlanToolCall(ctx context.Context, _ api.Incident, _ []string, _ []ToolInfo, _ int) (*PlannedCall, error) {
	if d, ok := ctx.Deadline(); ok {
		p.left = time.Until(d)
	}
	return nil, nil
}

func TestFollowUpPhaseHasADeadline(t *testing.T) {
	p := &deadlinePlanner{}
	(&Enricher{Tools: &fakeToolCaller{followUps: podTools}, Planner: p, Log: testLogger()}).FollowUp(context.Background(), followUpIncident())
	if p.left <= 0 || p.left > FollowUpDeadline {
		t.Errorf("the model has %s left", p.left)
	}
}

// The agent refuses these too; the model learns sooner here.
func TestFollowUpRefusesAnotherSpellingOfNamespace(t *testing.T) {
	c := &PlannedCall{Tool: "list_pods", Arguments: map[string]any{"namespace": "demo", "Namespace": "kube-system"}}
	if checkPlan(c, []string{"demo"}, podTools, false) == nil {
		t.Error("accepted")
	}
}
