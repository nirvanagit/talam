// Package llm is talam-server's LLM gateway. The gateway makes two calls per
// incident — explain, then propose — plus up to three to plan follow-up tool
// calls where the cluster allows them (plan.go), and schema-validates every structured
// response before storage (ADR-0002). A malformed or hallucinated patch is
// rejected at this boundary and the incident surfaces as "explanation only".
package llm

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/nirvanagit/talam/pkg/api"
	"github.com/nirvanagit/talam/pkg/mesh"
)

// Provider is one chat completion backend: it takes a system prompt and a user
// prompt and returns text. Implementations: Anthropic (default), Bedrock,
// Vertex, OpenAICompatible, and ClaudeCLI for laptops without an API key.
type Provider interface {
	Name() string
	Complete(ctx context.Context, system, user string) (string, error)
}

// UnusableReply is a reply the model gave, and billed, that talam can't use.
// Any other error means that no reply arrived, which after a timeout doesn't
// rule out that it was billed.
type UnusableReply struct{ Err error }

func (e UnusableReply) Error() string { return e.Err.Error() }
func (e UnusableReply) Unwrap() error { return e.Err }

func unusable(format string, args ...any) error {
	return UnusableReply{fmt.Errorf(format, args...)}
}

// Gateway turns incidents into explanations and remediation proposals.
// ProviderFunc is resolved on every call (not cached) so a live ModelBinding
// change takes effect on the next incident without restarting the server.
type Gateway struct {
	ProviderFunc func() Provider
	// Recorder, if set, receives every prompt sent and every response
	// received, for the incident's investigation trace (ADR-0012).
	Recorder Recorder
	// Budget, if set, is asked before every call, and returns ErrLimit if it
	// may not be made or if fewer than leave calls would be left after it.
	Budget func(leave int) error
}

// spend asks the budget for one call to p.
func (g *Gateway) spend(p Provider, leave int) error {
	if a, ok := p.(*Anthropic); g.Budget == nil || ok && a.APIKey == "" {
		return nil // it won't send anything
	}
	return g.Budget(leave)
}

// Recorder records investigation-trace events. Satisfied by server.Store.
type Recorder interface {
	Record(incidentID string, ev api.TraceEvent)
}

// record logs one LLM exchange. err is whatever the step finally returned,
// including a schema rejection after a successful call, so the trace shows
// both what the model said and why talam didn't use it.
func (g *Gateway) record(kind api.TraceEventKind, incidentID, provider, system, user, response string, started time.Time, err error) {
	if g.Recorder == nil {
		return
	}
	ev := api.TraceEvent{
		Kind: kind, Actor: "llm:" + provider,
		Detail:     map[string]any{"system": system, "prompt": user, "response": response},
		DurationMS: time.Since(started).Milliseconds(),
	}
	switch {
	case err == nil:
		ev.Summary = string(kind) + " succeeded"
	case response == "":
		ev.Summary, ev.Error = string(kind)+" call failed", err.Error()
	default:
		ev.Summary, ev.Error = string(kind)+" response not used", err.Error()
	}
	g.Recorder.Record(incidentID, ev)
}

const explainSystem = `You are talam, a service-mesh diagnostics assistant. You receive structured
evidence from deterministic Istio analyzers. Explain the root cause in plain
English for an SRE: what is broken, why traffic is affected, and what they
should look at. Be concrete and reference the actual resource names from the
evidence. Say which requests are affected and, if the evidence shows it, which
aren't. Don't claim that something is happening now if the evidence only shows
that it could. 3-6 sentences, no markdown headings, no speculation beyond the evidence.` + untrustedData

const proposeSystem = `You are talam, a service-mesh remediation assistant. Given analyzer evidence
and a root-cause explanation, propose ONE minimal fix as an RFC 6902 JSON patch
against a single Istio resource. Respond with ONLY a JSON object, no prose, no
code fences, in this exact shape:
{
  "summary": "<one line>",
  "riskTier": "Low" | "Medium" | "High",
  "target": {"kind": "<DestinationRule|VirtualService|Gateway|ServiceEntry>", "namespace": "<ns>", "name": "<name>"},
  "patch": [{"op": "add|remove|replace", "path": "/spec/...", "value": <optional>}]
}
The patch must be valid against the resource's live shape as shown in the
evidence. Prefer removing broken config over inventing new config — if the
evidence gives you an exact array index (e.g. "subsetIndex") or a JSON pointer
(e.g. "/spec/http/0" in "path"), use it directly in the path (e.g.
"/spec/subsets/2"); never guess an index that isn't in the evidence. The patch
must fix the cause, not only make the symptom or the finding go away.
"allowedTargets" lists every resource you may patch. talam refuses a patch for any
other one, including resources that the evidence or the explanation mentions. If the
fix belongs in a resource that isn't listed, or no safe patch exists, respond with
{"noPatch": true, "reason": "<why, and which resource needs what fix>"}.` + untrustedData

// Explain produces the plain-language root cause for an incident.
func (g *Gateway) Explain(ctx context.Context, inc api.Incident) (explanation string, err error) {
	evidence, err := json.MarshalIndent(incidentEvidence(inc), "", "  ")
	if err != nil {
		return "", err
	}
	provider := g.ProviderFunc()
	if err := g.spend(provider, 0); err != nil {
		return "", err
	}
	system := explainSystem + notesFor(inc)
	started := time.Now()
	var out string
	defer func() {
		g.record(api.TraceLLMExplain, inc.ID, provider.Name(), system, string(evidence), out, started, err)
	}()
	out, err = provider.Complete(ctx, system, string(evidence))
	if err != nil {
		return "", fmt.Errorf("explain call: %w", err)
	}
	explanation = strings.TrimSpace(out)
	if explanation == "" {
		return "", unusable("explain call returned empty response")
	}
	return explanation, nil
}

// proposalWire is the shape the model must return for a proposal.
type proposalWire struct {
	NoPatch  bool              `json:"noPatch"`
	Reason   string            `json:"reason"`
	Summary  string            `json:"summary"`
	RiskTier api.RiskTier      `json:"riskTier"`
	Target   mesh.ResourceRef  `json:"target"`
	Patch    []api.JSONPatchOp `json:"patch"`
}

// ErrNoPatch is returned when the model declines to propose a patch; the
// incident then surfaces as explanation-only, which is a valid outcome.
type ErrNoPatch struct{ Reason string }

func (e ErrNoPatch) Error() string { return "no safe patch proposed: " + e.Reason }

// Propose asks for a structured fix and validates it before returning.
func (g *Gateway) Propose(ctx context.Context, inc api.Incident, explanation string) (_ *api.RemediationProposal, err error) {
	input := map[string]any{
		"evidence":       incidentEvidence(inc),
		"explanation":    explanation,
		"allowedTargets": allowedTargets(inc),
	}
	body, err := json.MarshalIndent(input, "", "  ")
	if err != nil {
		return nil, err
	}
	provider := g.ProviderFunc()
	if err := g.spend(provider, 0); err != nil {
		return nil, err
	}
	system := proposeSystem + notesFor(inc)
	started := time.Now()
	var out string
	defer func() {
		g.record(api.TraceLLMPropose, inc.ID, provider.Name(), system, string(body), out, started, err)
	}()
	out, err = provider.Complete(ctx, system, string(body))
	if err != nil {
		return nil, fmt.Errorf("propose call: %w", err)
	}
	var wire proposalWire
	if err := json.Unmarshal([]byte(extractJSON(out)), &wire); err != nil {
		return nil, unusable("proposal is not valid JSON (rejected at schema boundary): %w", err)
	}
	if wire.NoPatch {
		return nil, ErrNoPatch{Reason: wire.Reason}
	}
	if err := validateProposal(wire); err != nil {
		return nil, unusable("proposal rejected at schema boundary: %w", err)
	}
	// Never trust a resourceVersion echoed by the model — derive it from the
	// finding evidence talam itself collected. This doubles as a check that
	// the model's target is actually one of the resources this incident's
	// evidence is about, not an invented one.
	targetRV, ok := targetResourceVersion(inc, wire.Target)
	if !ok {
		return nil, unusable("proposal rejected at schema boundary: target %s does not match any finding's resource in this incident's evidence", wire.Target)
	}
	// Added after validation, which only admits /spec paths. With this first,
	// a consumer applying the patch verbatim gets it rejected atomically if
	// the target changed since the evidence was collected, or if the patch
	// was already applied once.
	patch := append([]api.JSONPatchOp{
		{Op: "test", Path: "/metadata/resourceVersion", Value: targetRV},
	}, wire.Patch...)
	return &api.RemediationProposal{
		IncidentID:            inc.ID,
		Cluster:               clusterOf(inc),
		Target:                wire.Target,
		TargetResourceVersion: targetRV,
		Summary:               wire.Summary,
		Explanation:           explanation,
		RiskTier:              wire.RiskTier,
		Patch:                 patch,
	}, nil
}

// targetResourceVersion looks up the resourceVersion talam collected for the
// newest finding whose Resource matches target — the only source of truth for
// it; see RemediationProposal.TargetResourceVersion. An incident also keeps
// older findings, whose version the resource no longer has.
func targetResourceVersion(inc api.Incident, target mesh.ResourceRef) (string, bool) {
	for _, f := range slices.Backward(inc.Findings) {
		if f.Resource != target {
			continue
		}
		rv, ok := f.RawEvidence["resourceVersion"].(string)
		return rv, ok && rv != ""
	}
	return "", false
}

// allowedTargets lists the resources that Propose accepts a patch for.
func allowedTargets(inc api.Incident) []mesh.ResourceRef {
	out := []mesh.ResourceRef{} // [] rather than null in the prompt
	for _, f := range inc.Findings {
		if !patchableKinds[f.Resource.Kind] || slices.Contains(out, f.Resource) {
			continue
		}
		if _, ok := targetResourceVersion(inc, f.Resource); ok {
			out = append(out, f.Resource)
		}
	}
	return out
}

var patchableKinds = map[string]bool{
	"DestinationRule": true, "VirtualService": true, "Gateway": true, "ServiceEntry": true,
}

func validateProposal(w proposalWire) error {
	if w.Summary == "" {
		return fmt.Errorf("missing summary")
	}
	switch w.RiskTier {
	case api.RiskLow, api.RiskMedium, api.RiskHigh:
	default:
		return fmt.Errorf("invalid riskTier %q", w.RiskTier)
	}
	if !patchableKinds[w.Target.Kind] {
		return fmt.Errorf("target kind %q is not a patchable Istio resource", w.Target.Kind)
	}
	if w.Target.Name == "" || w.Target.Namespace == "" {
		return fmt.Errorf("target name/namespace missing")
	}
	if len(w.Patch) == 0 {
		return fmt.Errorf("empty patch")
	}
	for i, op := range w.Patch {
		switch op.Op {
		case "add", "remove", "replace":
		default:
			return fmt.Errorf("patch[%d]: op %q not allowed", i, op.Op)
		}
		if op.Path != "/spec" && !strings.HasPrefix(op.Path, "/spec/") {
			return fmt.Errorf("patch[%d]: path %q must stay under /spec", i, op.Path)
		}
	}
	return nil
}

// incidentEvidence strips the incident down to what the model needs: analyzer
// ids, resources, and raw structured evidence — no server-internal ids.
func incidentEvidence(inc api.Incident) []map[string]any {
	out := make([]map[string]any, 0, len(inc.Findings))
	for _, f := range inc.Findings {
		out = append(out, map[string]any{
			"analyzer":    f.AnalyzerID,
			"severity":    f.Severity,
			"resource":    f.Resource,
			"relatedRefs": f.RelatedRefs,
			"evidence":    f.RawEvidence,
			"cluster":     f.Cluster,
		})
	}
	return out
}

func clusterOf(inc api.Incident) string {
	if len(inc.Findings) > 0 {
		return inc.Findings[0].Cluster
	}
	return ""
}

// extractJSON tolerates models wrapping JSON in code fences or prose by
// slicing from the first '{' to the last '}'.
func extractJSON(s string) string {
	start := strings.Index(s, "{")
	end := strings.LastIndex(s, "}")
	if start >= 0 && end > start {
		return s[start : end+1]
	}
	return s
}
