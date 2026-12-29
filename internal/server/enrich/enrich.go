// Package enrich gathers more evidence for an incident before the LLM
// explains it, by calling the read-only tools of the cluster's agent
// (ADR-0006, ADR-0010). First a fixed table from analyzer ID to tool calls,
// then, if the cluster's owner allows it, a few follow-up calls the LLM
// chooses (followup.go).
package enrich

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"time"

	"github.com/nirvanagit/talam/internal/telltale"
	"github.com/nirvanagit/talam/pkg/api"
	"github.com/nirvanagit/talam/pkg/mesh"
)

// ToolCall is one call to one cluster's agent. The agent checks the
// incident's namespaces itself and logs the rest.
type ToolCall struct {
	Cluster    string
	Tool       string
	Arguments  map[string]any
	IncidentID string
	Namespaces []string // of the incident's resources
	Origin     string   // telltale.OriginCode or telltale.OriginLLM
}

// ToolInfo describes a tool an agent serves.
type ToolInfo struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	InputSchema any    `json:"inputSchema"`
}

// ErrNoTools is returned for a cluster whose agent isn't connected or
// doesn't serve tools.
var ErrNoTools = errors.New("the cluster's agent isn't serving tools")

// Tools reaches the agents. Implemented by server.Telltale.
type Tools interface {
	CallTool(ctx context.Context, c ToolCall) (string, error)
	// FollowUpTools lists the tools the LLM may choose from in a cluster;
	// empty if the cluster's owner hasn't allowed follow-ups.
	FollowUpTools(cluster string) []ToolInfo
}

// call is one tool call to make for a matching Finding, with its arguments
// built from that finding's own Resource, never from anything an LLM says.
type call struct {
	tool string
	args func(f mesh.Finding) map[string]any
}

func byObject(f mesh.Finding) map[string]any {
	return map[string]any{"namespace": f.Resource.Namespace, "name": f.Resource.Name}
}

func byNamespace(f mesh.Finding) map[string]any {
	return map[string]any{"namespace": f.Resource.Namespace}
}

// table maps an analyzer ID to the calls to make for its findings. Adding
// evidence for an analyzer is a new entry here, not a prompt change.
var table = map[string][]call{
	"istio.destinationrule.orphaned-subset": {{tool: "get_destination_rule", args: byObject}},
	"istio.virtualservice.dangling-host":    {{tool: "list_service_entries", args: byNamespace}},
	"istio.gateway.unbound-selector":        {{tool: "get_mtls_status", args: byNamespace}},
}

// maxEvidenceBytes bounds how much of one tool result goes into a prompt.
const maxEvidenceBytes = 32 << 10

type Enricher struct {
	Tools   Tools
	Planner Planner // nil: no follow-ups
	Log     *slog.Logger
	// Recorder, if set, receives every tool call with its arguments and
	// result, for the incident's investigation trace (ADR-0012).
	Recorder Recorder
}

// Recorder records investigation-trace events. Satisfied by server.Store.
type Recorder interface {
	Record(incidentID string, ev api.TraceEvent)
}

// Enrich returns a copy of inc whose findings carry the results of the
// table's tool calls in RawEvidence["mcpEnrichment"]. It is best effort: a
// failed call is recorded and skipped, never a reason not to explain.
func (e *Enricher) Enrich(ctx context.Context, inc api.Incident) api.Incident {
	if e == nil || e.Tools == nil {
		return inc
	}
	out := inc
	out.Findings = slices.Clone(inc.Findings)
	namespaces := incidentNamespaces(inc)
	// An incident keeps every finding that was reported for it, so the same
	// call usually comes up many times. Make it once and attach the result
	// once, to the newest finding: every finding goes into the prompt.
	done := map[string]bool{}
	for i, f := range slices.Backward(inc.Findings) {
		var results []map[string]any
		for _, c := range table[f.AnalyzerID] {
			tc := ToolCall{Cluster: f.Cluster, Tool: c.tool, Arguments: c.args(f), IncidentID: inc.ID, Namespaces: namespaces, Origin: telltale.OriginCode}
			key := callKey(tc)
			if done[key] {
				continue
			}
			done[key] = true
			if text, err := e.call(ctx, tc, "for "+f.Resource.String()); err == nil {
				results = append(results, map[string]any{"tool": c.tool, "arguments": tc.Arguments, "result": forPrompt(text)})
			}
		}
		if len(results) > 0 {
			out.Findings[i] = withEvidence(f, "mcpEnrichment", results)
		}
	}
	return out
}

// call makes one tool call and records it, with its result or error.
func (e *Enricher) call(ctx context.Context, c ToolCall, why string) (string, error) {
	started := time.Now()
	text, err := e.Tools.CallTool(ctx, c)
	ev := api.TraceEvent{
		Kind: api.TraceMCPCall, Actor: "mcp:" + c.Cluster, Summary: c.Tool + " " + why,
		Detail:     map[string]any{"tool": c.Tool, "arguments": c.Arguments, "chosenBy": c.Origin, "result": text, "resultBytes": len(text)},
		DurationMS: time.Since(started).Milliseconds(),
	}
	log := e.Log.With("cluster", c.Cluster, "incident", c.IncidentID, "tool", c.Tool, "chosenBy", c.Origin)
	if err != nil {
		ev.Error = err.Error()
		log.Warn("tool call failed", "err", err)
	} else {
		log.Info("tool call succeeded", "resultBytes", len(text))
	}
	e.record(c.IncidentID, ev)
	return text, err
}

func (e *Enricher) record(incidentID string, ev api.TraceEvent) {
	if e.Recorder != nil {
		e.Recorder.Record(incidentID, ev)
	}
}

// withEvidence returns f with one more evidence key, leaving the original
// map, which the store may share, untouched.
func withEvidence(f mesh.Finding, key string, v any) mesh.Finding {
	evidence := make(map[string]any, len(f.RawEvidence)+1)
	for k, old := range f.RawEvidence {
		evidence[k] = old
	}
	evidence[key] = v
	f.RawEvidence = evidence
	return f
}

// incidentNamespaces are those of the incident's resource and its related
// resources, sorted.
func incidentNamespaces(inc api.Incident) []string {
	set := map[string]bool{}
	for _, f := range inc.Findings {
		set[f.Resource.Namespace] = true
		for _, r := range f.RelatedRefs {
			set[r.Namespace] = true
		}
	}
	delete(set, "")
	out := make([]string, 0, len(set))
	for ns := range set {
		out = append(out, ns)
	}
	slices.Sort(out)
	return out
}

func callKey(c ToolCall) string {
	b, _ := json.Marshal([]any{c.Cluster, c.Tool, c.Arguments}) // map keys are sorted
	return string(b)
}

func forPrompt(s string) string {
	if len(s) <= maxEvidenceBytes {
		return s
	}
	return strings.ToValidUTF8(s[:maxEvidenceBytes], "") + fmt.Sprintf("\n[cut by talam-server: %d of %d bytes]", maxEvidenceBytes, len(s))
}
