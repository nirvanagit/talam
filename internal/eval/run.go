package eval

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/nirvanagit/talam/internal/server/llm"
	"github.com/nirvanagit/talam/pkg/api"
	"github.com/nirvanagit/talam/pkg/mesh"
)

// Result is one answer to one case.
type Result struct {
	Case        string            `json:"case"`
	Run         int               `json:"run"`
	Explanation string            `json:"explanation,omitempty"`
	Problems    []string          `json:"explanationProblems"`
	Patch       []api.JSONPatchOp `json:"patch,omitempty"`
	PatchNote   string            `json:"patchNote"` // what the patch did, or why there is none
	PatchOK     bool              `json:"patchOK"`
	// Error is set when a call failed. Such a run says nothing about
	// accuracy and isn't scored.
	Error string `json:"error,omitempty"`
}

// ExplanationOK reports whether the explanation passed every check.
func (r Result) ExplanationOK() bool { return r.Error == "" && len(r.Problems) == 0 }

// Incident builds the incident that talam opens for a case.
func Incident(dir string, c Case) (*Cluster, api.Incident, error) {
	cl, err := Load(dir, c)
	if err != nil {
		return nil, api.Incident{}, err
	}
	fs, err := cl.Findings()
	if err != nil {
		return nil, api.Incident{}, err
	}
	if got := fingerprints(fs); len(got) != 1 || got[0] != c.Finding {
		return nil, api.Incident{}, fmt.Errorf("%s: findings are %v, want only %q", c.File, got, c.Finding)
	}
	return cl, api.Incident{ID: "eval", State: api.IncidentOpen, Findings: fs}, nil
}

// Run asks the LLM to explain one case and to propose a fix, and scores both.
func Run(ctx context.Context, g *llm.Gateway, dir string, c Case, run int) Result {
	res := Result{Case: c.File, Run: run, Problems: []string{}}
	cl, inc, err := Incident(dir, c)
	if err != nil {
		res.Error = err.Error()
		return res
	}
	if res.Explanation, err = g.Explain(ctx, inc); err != nil {
		res.Error = err.Error()
		return res
	}
	res.Problems = append(res.Problems, c.CheckExplanation(res.Explanation)...)
	p, err := g.Propose(ctx, inc, res.Explanation)
	var none llm.ErrNoPatch
	switch {
	case errors.As(err, &none):
		res.PatchOK, res.PatchNote = !c.WantPatch, "none proposed: "+none.Reason
	case err != nil && strings.Contains(err.Error(), "schema boundary"):
		res.PatchNote = err.Error()
	case err != nil:
		res.Error = err.Error()
	default:
		res.Patch = p.Patch
		res.PatchOK, res.PatchNote = c.checkPatch(cl, inc.Findings, p)
	}
	return res
}

// CheckExplanation returns what is wrong with an explanation.
func (c Case) CheckExplanation(text string) []string {
	var out []string
	for _, s := range c.Says {
		if !s.Pattern.MatchString(text) {
			out = append(out, "doesn't say: "+s.Name)
		}
	}
	for _, a := range c.Avoids {
		for _, sentence := range sentences(text) {
			if a.Pattern.MatchString(sentence) && (a.Unless == nil || !a.Unless.MatchString(sentence)) {
				out = append(out, a.Name)
				break
			}
		}
	}
	return out
}

func sentences(text string) []string {
	return strings.FieldsFunc(strings.NewReplacer(". ", "\n", ".\n", "\n").Replace(text), func(r rune) bool { return r == '\n' })
}

// checkPatch applies a patch and runs the analyzers again: the finding must
// be gone, and nothing new may have appeared.
func (c Case) checkPatch(cl *Cluster, before []mesh.Finding, p *api.RemediationProposal) (bool, string) {
	if err := cl.Apply(p); err != nil {
		return false, "can't be applied: " + err.Error()
	}
	after, err := cl.Findings()
	if err != nil {
		return false, "after the patch: " + err.Error()
	}
	was := fingerprints(before)
	for _, id := range fingerprints(after) {
		if slices.Contains(was, id) {
			return false, "the finding is still there"
		}
		return false, "causes " + id
	}
	if !c.WantPatch {
		return false, "hides the finding, but the fault is elsewhere"
	}
	return true, "resolves the finding"
}
