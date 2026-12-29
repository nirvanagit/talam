package llm

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"testing"

	"github.com/nirvanagit/talam/pkg/api"
	"github.com/nirvanagit/talam/pkg/mesh"
)

// fakeProvider returns a canned response, letting gateway tests run without
// network access — the schema validation is what's under test, not any
// particular model's behavior.
type fakeProvider struct {
	response string
	err      error
	user     string // the last user prompt
}

func (f *fakeProvider) Name() string { return "fake" }
func (f *fakeProvider) Complete(ctx context.Context, system, user string) (string, error) {
	f.user = user
	return f.response, f.err
}

func testIncident() api.Incident {
	return api.Incident{
		ID: "inc-1",
		Findings: []mesh.Finding{{
			AnalyzerID:  "istio.destinationrule.orphaned-subset",
			Severity:    mesh.SeverityCritical,
			Resource:    mesh.ResourceRef{Kind: "DestinationRule", Namespace: "demo", Name: "httpbin"},
			Cluster:     "kind",
			RawEvidence: map[string]any{"resourceVersion": "123"},
		}},
	}
}

func TestProposeRejectsMalformedJSON(t *testing.T) {
	g := &Gateway{ProviderFunc: func() Provider { return &fakeProvider{response: "not json at all"} }}
	_, err := g.Propose(context.Background(), testIncident(), "explanation")
	if err == nil {
		t.Fatal("expected malformed JSON to be rejected at the schema boundary")
	}
}

func TestProposeRejectsWriteOutsideSpec(t *testing.T) {
	g := &Gateway{ProviderFunc: func() Provider {
		return &fakeProvider{response: `{"summary":"x","riskTier":"Low","target":{"kind":"DestinationRule","namespace":"demo","name":"httpbin"},"patch":[{"op":"replace","path":"/metadata/name","value":"evil"}]}`}
	}}
	_, err := g.Propose(context.Background(), testIncident(), "explanation")
	if err == nil {
		t.Fatal("a patch touching /metadata must be rejected — patches must stay under /spec")
	}
}

func TestProposeRejectsUnpatchableKind(t *testing.T) {
	g := &Gateway{ProviderFunc: func() Provider {
		return &fakeProvider{response: `{"summary":"x","riskTier":"Low","target":{"kind":"Secret","namespace":"demo","name":"creds"},"patch":[{"op":"replace","path":"/spec/x","value":1}]}`}
	}}
	_, err := g.Propose(context.Background(), testIncident(), "explanation")
	if err == nil {
		t.Fatal("Secret must never be a valid remediation target")
	}
}

func TestProposeAcceptsValidPatch(t *testing.T) {
	g := &Gateway{ProviderFunc: func() Provider {
		return &fakeProvider{response: "```json\n" + `{"summary":"remove orphaned subset","riskTier":"Low","target":{"kind":"DestinationRule","namespace":"demo","name":"httpbin"},"patch":[{"op":"remove","path":"/spec/subsets/1"}]}` + "\n```"}
	}}
	p, err := g.Propose(context.Background(), testIncident(), "explanation")
	if err != nil {
		t.Fatalf("valid proposal wrapped in a code fence should still parse: %v", err)
	}
	if p.RiskTier != api.RiskLow || p.Target.Name != "httpbin" {
		t.Errorf("unexpected proposal: %+v", p)
	}
	// The resourceVersion must come from talam's own collected evidence, not
	// anything the model could influence — the model never even sees a field
	// named that way to echo back.
	if p.TargetResourceVersion != "123" {
		t.Errorf("expected TargetResourceVersion pinned from evidence, got %q", p.TargetResourceVersion)
	}
	// The pin must be enforced inside the patch itself, so applying it
	// verbatim fails closed on a drifted or already-patched object.
	if len(p.Patch) != 2 {
		t.Fatalf("expected the test op plus the model's one op, got %d ops: %+v", len(p.Patch), p.Patch)
	}
	if first := p.Patch[0]; first.Op != "test" || first.Path != "/metadata/resourceVersion" || first.Value != "123" {
		t.Errorf("first op must test the pinned resourceVersion, got %+v", first)
	}
	if p.Patch[1].Op != "remove" || p.Patch[1].Path != "/spec/subsets/1" {
		t.Errorf("model's op must follow the test op unchanged, got %+v", p.Patch[1])
	}
}

// A reopened incident still holds findings from before the resource changed.
// A patch pinned to one of those versions could never be applied.
func TestProposePinsTheNewestVersion(t *testing.T) {
	inc := testIncident()
	newest := inc.Findings[0]
	newest.RawEvidence = map[string]any{"resourceVersion": "456"}
	inc.Findings = append(inc.Findings, newest)
	g := &Gateway{ProviderFunc: func() Provider {
		return &fakeProvider{response: `{"summary":"x","riskTier":"Low","target":{"kind":"DestinationRule","namespace":"demo","name":"httpbin"},"patch":[{"op":"remove","path":"/spec/subsets/1"}]}`}
	}}
	p, err := g.Propose(context.Background(), inc, "explanation")
	if err != nil {
		t.Fatal(err)
	}
	if p.TargetResourceVersion != "456" || p.Patch[0].Value != "456" {
		t.Errorf("pinned to %q, patch tests %v; want 456", p.TargetResourceVersion, p.Patch[0].Value)
	}
}

func TestProposeRejectsPathThatOnlyLooksLikeSpec(t *testing.T) {
	g := &Gateway{ProviderFunc: func() Provider {
		return &fakeProvider{response: `{"summary":"x","riskTier":"Low","target":{"kind":"DestinationRule","namespace":"demo","name":"httpbin"},"patch":[{"op":"replace","path":"/specialFieldThatIsntSpec","value":1}]}`}
	}}
	_, err := g.Propose(context.Background(), testIncident(), "explanation")
	if err == nil {
		t.Fatal("a path merely prefixed with the string \"/spec\" (not \"/spec\" or \"/spec/...\") must be rejected")
	}
}

func TestProposeRejectsTargetNotInEvidence(t *testing.T) {
	g := &Gateway{ProviderFunc: func() Provider {
		// Targets a resource name the incident's evidence never mentioned.
		return &fakeProvider{response: `{"summary":"x","riskTier":"Low","target":{"kind":"DestinationRule","namespace":"demo","name":"some-other-rule"},"patch":[{"op":"remove","path":"/spec/subsets/0"}]}`}
	}}
	_, err := g.Propose(context.Background(), testIncident(), "explanation")
	if err == nil {
		t.Fatal("a proposal targeting a resource absent from the incident's evidence must be rejected — it can't be pinned to a trusted resourceVersion")
	}
}

// The prompt must name exactly the targets that Propose accepts.
func TestProposeListsAllowedTargets(t *testing.T) {
	inc := testIncident()
	first := inc.Findings[0]
	again := first
	policy := first
	policy.Resource = mesh.ResourceRef{Kind: "AuthorizationPolicy", Namespace: "demo", Name: "deny"}
	unpinned := first
	unpinned.Resource.Name, unpinned.RawEvidence = "no-version", map[string]any{}
	older := unpinned
	older.RawEvidence = map[string]any{"resourceVersion": "1"}

	for name, c := range map[string]struct {
		findings []mesh.Finding
		want     []mesh.ResourceRef
	}{
		"only patchable, pinned, once": {[]mesh.Finding{first, again, policy, older, unpinned}, []mesh.ResourceRef{first.Resource}},
		"none":                         {[]mesh.Finding{policy}, []mesh.ResourceRef{}},
	} {
		t.Run(name, func(t *testing.T) {
			inc.Findings = c.findings
			p := &fakeProvider{response: `{"noPatch": true, "reason": "x"}`}
			g := &Gateway{ProviderFunc: func() Provider { return p }}
			_, _ = g.Propose(context.Background(), inc, "explanation")
			var sent struct {
				AllowedTargets []mesh.ResourceRef `json:"allowedTargets"`
			}
			if err := json.Unmarshal([]byte(p.user), &sent); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(sent.AllowedTargets, c.want) {
				t.Errorf("allowedTargets = %v, want %v", sent.AllowedTargets, c.want)
			}
			for _, f := range c.findings {
				target, _ := json.Marshal(f.Resource)
				p.response = `{"summary":"x","riskTier":"Low","target":` + string(target) + `,"patch":[{"op":"remove","path":"/spec/x"}]}`
				_, err := g.Propose(context.Background(), inc, "explanation")
				if listed := slices.Contains(c.want, f.Resource); listed != (err == nil) {
					t.Errorf("%v: listed is %v, but Propose returned %v", f.Resource, listed, err)
				}
			}
		})
	}
}

func TestProposeHonorsNoPatch(t *testing.T) {
	g := &Gateway{ProviderFunc: func() Provider {
		return &fakeProvider{response: `{"noPatch": true, "reason": "requires manual investigation"}`}
	}}
	_, err := g.Propose(context.Background(), testIncident(), "explanation")
	if _, ok := err.(ErrNoPatch); !ok {
		t.Fatalf("expected ErrNoPatch, got %v (%T)", err, err)
	}
}

func TestExplainRejectsEmptyResponse(t *testing.T) {
	g := &Gateway{ProviderFunc: func() Provider { return &fakeProvider{response: "   "} }}
	_, err := g.Explain(context.Background(), testIncident())
	if err == nil {
		t.Fatal("an empty explanation should be treated as a failed call")
	}
}

type fakeRecorder struct{ events []api.TraceEvent }

func (r *fakeRecorder) Record(incidentID string, ev api.TraceEvent) {
	if incidentID == "inc-1" {
		r.events = append(r.events, ev)
	}
}

func TestGatewayRecordsPromptsResponsesAndRejections(t *testing.T) {
	rec := &fakeRecorder{}
	provider := &fakeProvider{response: "The subset matches no pods."}
	g := &Gateway{ProviderFunc: func() Provider { return provider }, Recorder: rec}

	if _, err := g.Explain(context.Background(), testIncident()); err != nil {
		t.Fatal(err)
	}
	provider.response = "not json at all"
	if _, err := g.Propose(context.Background(), testIncident(), "explanation"); err == nil {
		t.Fatal("expected schema rejection")
	}

	if len(rec.events) != 2 {
		t.Fatalf("recorded %d events, want 2", len(rec.events))
	}
	explain, propose := rec.events[0], rec.events[1]
	if explain.Kind != api.TraceLLMExplain || explain.Actor != "llm:fake" || explain.Error != "" ||
		explain.Detail["response"] != "The subset matches no pods." || explain.Detail["prompt"] == "" {
		t.Errorf("explain event = %+v", explain)
	}
	if propose.Kind != api.TraceLLMPropose || propose.Detail["response"] != "not json at all" ||
		propose.Error == "" || propose.Summary != "llm.propose response not used" {
		t.Errorf("propose event = %+v", propose)
	}
}

// Whatever arrives with a 200 may have been billed, so it is retried less.
func TestAnswersThatCannotBeReadAreUnusable(t *testing.T) {
	for body, want := range map[string]bool{"<html>": true, `{"choices":[]}`: true, "": false} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			if body == "" {
				w.WriteHeader(http.StatusServiceUnavailable)
			}
			_, _ = w.Write([]byte(body))
		}))
		_, err := (&OpenAICompatible{BaseURL: srv.URL}).Complete(context.Background(), "", "")
		srv.Close()
		if got := errors.As(err, new(UnusableReply)); err == nil || got != want {
			t.Errorf("%q: err = %v, unusable = %v, want %v", body, err, got, want)
		}
	}
}

type noNetwork struct{ t *testing.T }

func (n noNetwork) RoundTrip(*http.Request) (*http.Response, error) {
	n.t.Error("sent a request")
	return nil, errors.New("no network")
}

func TestNothingIsSentWithoutAKey(t *testing.T) {
	t.Setenv("ANTHROPIC_API_KEY", " \n")
	a := NewAnthropic()
	a.Client = &http.Client{Transport: noNetwork{t}}
	if _, err := a.Complete(context.Background(), "system", "evidence"); !errors.Is(err, errNoAPIKey) {
		t.Errorf("err = %v", err)
	}
}
