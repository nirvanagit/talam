package enrich

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/nirvanagit/talam/internal/telltale"
	"github.com/nirvanagit/talam/pkg/api"
)

// Limits on the calls an LLM may choose for one incident (ADR-0010). The
// server applies them to bound a misled model; the agent has its own limits,
// which don't depend on these.
const (
	MaxFollowUps     = 3
	FollowUpDeadline = 30 * time.Second // for the whole phase, the model's thinking included
	maxPlanArguments = 4 << 10
)

// PlannedCall is a tool call the LLM asks for.
type PlannedCall struct {
	Tool      string
	Arguments map[string]any
	Why       string
}

// Planner asks the LLM for its next follow-up call; nil means it has enough.
// Implemented by llm.Gateway.
type Planner interface {
	PlanToolCall(ctx context.Context, inc api.Incident, namespaces []string, tools []ToolInfo, left int) (*PlannedCall, error)
}

// FollowUp lets the LLM look further, if the cluster that raised the
// incident allows it: up to MaxFollowUps calls, to that cluster only, about
// the incident's own namespaces only. Results land in the last finding's
// RawEvidence["followUpCalls"]. Every request is recorded in the trace
// before it is sent, so a reviewer sees what the model asked and not only
// what it concluded.
func (e *Enricher) FollowUp(ctx context.Context, inc api.Incident) api.Incident {
	if e == nil || e.Tools == nil || e.Planner == nil || len(inc.Findings) == 0 {
		return inc
	}
	last := len(inc.Findings) - 1
	cluster := inc.Findings[last].Cluster
	tools := e.Tools.FollowUpTools(cluster)
	if len(tools) == 0 {
		return inc
	}
	ctx, cancel := context.WithTimeout(ctx, FollowUpDeadline)
	defer cancel()

	namespaces := incidentNamespaces(inc)
	original := inc.Findings[last]
	inc.Findings = slices.Clone(inc.Findings)
	var results []map[string]any
	asked := map[string]bool{}
	for left := MaxFollowUps; left > 0; left-- {
		plan, err := e.Planner.PlanToolCall(ctx, inc, namespaces, tools, left)
		if err != nil {
			e.Log.Warn("planning a follow-up call failed; explaining with what there is", "incident", inc.ID, "err", err)
			break
		}
		if plan == nil {
			break
		}
		c := ToolCall{Cluster: cluster, Tool: plan.Tool, Arguments: plan.Arguments, IncidentID: inc.ID, Namespaces: namespaces, Origin: telltale.OriginLLM}
		result := map[string]any{"tool": plan.Tool, "arguments": plan.Arguments}
		ev := api.TraceEvent{Kind: api.TraceMCPRequest, Actor: "talam-server", Summary: "the LLM asked for " + plan.Tool,
			Detail: map[string]any{"tool": plan.Tool, "arguments": plan.Arguments, "why": plan.Why}}
		if err := checkPlan(plan, namespaces, tools, asked[callKey(c)]); err != nil {
			// Counted, and told to the model, so it can ask better.
			ev.Error = "refused: " + err.Error()
			if size(plan.Arguments) > maxPlanArguments {
				delete(ev.Detail, "arguments")
				delete(result, "arguments")
			}
			e.record(inc.ID, ev)
			result["error"] = ev.Error
		} else {
			e.record(inc.ID, ev)
			asked[callKey(c)] = true
			if text, err := e.call(ctx, c, "chosen by the LLM"); err != nil {
				result["error"] = forPrompt(err.Error())
			} else {
				result["result"] = forPrompt(text)
			}
		}
		results = append(results, result)
		inc.Findings[last] = withEvidence(original, "followUpCalls", results)
	}
	return inc
}

func checkPlan(p *PlannedCall, namespaces []string, tools []ToolInfo, repeated bool) error {
	if !slices.ContainsFunc(tools, func(t ToolInfo) bool { return t.Name == p.Tool }) {
		return fmt.Errorf("there is no tool %q", p.Tool)
	}
	if size(p.Arguments) > maxPlanArguments {
		return fmt.Errorf("the arguments are over %d bytes", maxPlanArguments)
	}
	if repeated {
		return fmt.Errorf("this call was already made")
	}
	// Whether a call without a namespace is acceptable depends on the tool,
	// which the agent knows.
	for k := range p.Arguments {
		if k != "namespace" && strings.EqualFold(k, "namespace") {
			return fmt.Errorf("the argument %q must be spelled \"namespace\"", k)
		}
	}
	if v, ok := p.Arguments["namespace"]; ok {
		if ns, _ := v.(string); !slices.Contains(namespaces, ns) {
			return fmt.Errorf("namespace %v isn't one of the incident's", v)
		}
	}
	return nil
}

func size(args map[string]any) int {
	b, _ := json.Marshal(args)
	return len(b)
}
