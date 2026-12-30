package report

import (
	"html"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	istio "github.com/nirvanagit/talam/internal/analyzers/istio"
	"github.com/nirvanagit/talam/pkg/api"
	"github.com/nirvanagit/talam/pkg/mesh"
	"github.com/nirvanagit/talam/pkg/policy"
)

var t0 = time.Date(2026, 12, 30, 10, 0, 0, 0, time.UTC)

func at(min int) time.Time { return t0.Add(time.Duration(min) * time.Minute) }

func ev(min int, kind api.TraceEventKind) api.TraceEvent {
	return api.TraceEvent{At: at(min), Kind: kind, Actor: "agent:c1", Summary: string(kind)}
}

func input(state api.IncidentState, trace ...api.TraceEvent) Input {
	return Input{
		Incident: api.Incident{ID: "inc-1", State: state, FirstSeen: t0, LastSeen: at(5), Findings: []mesh.Finding{{
			AnalyzerID: "istio.peerauth.mtls-mismatch", Severity: mesh.SeverityCritical, Cluster: "c1", DetectedAt: t0,
			Resource:    mesh.ResourceRef{Kind: "DestinationRule", Namespace: "shop", Name: "pay"},
			RelatedRefs: []mesh.ResourceRef{{Kind: "Service", Namespace: "payments", Name: "pay"}},
			RawEvidence: map[string]any{"clientTlsMode": "DISABLE", "servicePorts": []int{80, 443}, "resourceVersion": "7", "fix": "change it"},
		}}},
		Trace: trace, Now: at(60),
	}
}

func seconds(r api.IncidentReport) int64 {
	if r.SecondsOpen == nil {
		return -1
	}
	return *r.SecondsOpen
}

func TestEveryAnalyzerIsDescribed(t *testing.T) {
	ids := map[string]bool{}
	for _, a := range istio.All() {
		ids[a.ID()] = true
		if k := kinds[a.ID()]; k.title == "" || k.effect == "" || len(k.prevention) == 0 {
			t.Errorf("%s has no title, effect or prevention in kinds.go", a.ID())
		}
	}
	for id := range kinds {
		if !ids[id] {
			t.Errorf("kinds.go describes %s, which doesn't exist", id)
		}
	}
}

func TestHowLongItWasThere(t *testing.T) {
	const opened, reopened, resolved = api.TraceIncidentOpened, api.TraceIncidentReopened, api.TraceIncidentResolved
	stale := at(20)
	for _, c := range []struct {
		name       string
		state      api.IncidentState
		trace      []api.TraceEvent
		full       bool
		stale      *time.Time
		seconds    int64 // -1 if not known
		periods    int
		incomplete bool
	}{
		{"resolved", api.IncidentResolved, []api.TraceEvent{ev(0, opened), ev(10, resolved)}, false, nil, 600, 1, false},
		{"still open", api.IncidentOpen, []api.TraceEvent{ev(0, opened)}, false, nil, 3600, 1, false},
		{"open, agent gone", api.IncidentOpen, []api.TraceEvent{ev(0, opened)}, false, &stale, 1200, 1, false},
		{"came back", api.IncidentOpen, []api.TraceEvent{ev(0, opened), ev(10, resolved), ev(50, reopened)}, false, nil, 1200, 2, false},
		{"an end is missing", api.IncidentResolved, []api.TraceEvent{ev(0, opened), ev(50, reopened), ev(55, resolved)}, false, nil, -1, 1, true},
		{"the end is missing", api.IncidentResolved, []api.TraceEvent{ev(0, opened)}, false, nil, -1, 1, true},
		// The first end may belong to a later period whose start was dropped.
		{"full trace", api.IncidentResolved, []api.TraceEvent{ev(0, opened), ev(40, resolved), ev(50, reopened), ev(55, resolved)}, true, nil, -1, 1, true},
		{"no trace", api.IncidentOpen, nil, false, nil, -1, 0, true},
	} {
		in := input(c.state, c.trace...)
		in.TraceCut, in.OutOfDateSince = c.full, c.stale
		r := Build(in)
		if seconds(r) != c.seconds || len(r.Periods) != c.periods || r.PeriodsIncomplete != c.incomplete {
			t.Errorf("%s: %d seconds, %+v, incomplete %v", c.name, seconds(r), r.Periods, r.PeriodsIncomplete)
		}
		if _, err := HTML(r, true); err != nil {
			t.Errorf("%s: %v", c.name, err)
		}
		Markdown(r)
	}
}

func TestWhatBecameOfAFix(t *testing.T) {
	decided := at(3)
	p := api.RemediationProposal{ID: "prop-1", Summary: "use mTLS", State: api.ProposalApplied, DecidedAt: &decided, DecidedBy: "ana", AppliedBy: "argo",
		Outcome: "synced", ClaimID: "secret-claim", Patch: []api.JSONPatchOp{{Op: "replace", Path: "/spec/x", Value: "a<b"}}}
	outcome := func(min int) api.TraceEvent {
		e := ev(min, api.TraceProposalOutcome)
		e.Detail = map[string]any{"proposalId": "prop-1"}
		return e
	}
	for name, trace := range map[string][]api.TraceEvent{
		"reported before the scan": {ev(0, api.TraceIncidentOpened), outcome(4), ev(5, api.TraceIncidentResolved)},
		"reported after the scan":  {ev(0, api.TraceIncidentOpened), ev(5, api.TraceIncidentResolved), outcome(6)},
	} {
		in := input(api.IncidentResolved, trace...)
		in.Proposals = []api.RemediationProposal{p}
		r := Build(in)
		if f := r.Fixes[0]; f.GoneAt == nil || !f.GoneAt.Equal(at(5)) || !strings.Contains(f.Status, "Approved by ana") || !strings.Contains(f.Status, "argo reported") {
			t.Errorf("%s: %+v", name, f)
		}
		if strings.Contains(strings.Join(r.ToFillIn, " "), "What fixed it") || len(r.FixNotes) > 0 {
			t.Errorf("%s: asks what fixed it: %v %q", name, r.ToFillIn, r.FixNotes)
		}
		page, _ := HTML(r, false)
		if strings.Contains(string(page)+string(Markdown(r)), "secret-claim") {
			t.Error("the report has the claim ID, with which others could report an outcome")
		}
	}

	// It is still there: the fix didn't work.
	in := input(api.IncidentOpen, ev(0, api.TraceIncidentOpened), outcome(4))
	in.Proposals = []api.RemediationProposal{p}
	if r := Build(in); r.Fixes[0].GoneAt != nil {
		t.Errorf("%+v", r.Fixes[0])
	}

	// Gone without a fix that talam knows of.
	declined := ev(1, api.TraceLLMPropose)
	declined.Error = "no safe patch proposed: it needs pod labels"
	r := Build(input(api.IncidentResolved, ev(0, api.TraceIncidentOpened), declined, ev(5, api.TraceIncidentResolved)))
	if notes := strings.Join(r.FixNotes, " "); !strings.Contains(notes, "it needs pod labels") || !strings.Contains(notes, "nobody told talam") || !slices.Contains(r.ToFillIn, "What fixed it, and who did it?") {
		t.Errorf("%q %v", r.FixNotes, r.ToFillIn)
	}
}

func TestOnlyTheNewestScanCounts(t *testing.T) {
	in := input(api.IncidentOpen, ev(0, api.TraceIncidentOpened))
	old := in.Incident.Findings[0]
	a, b := old, old
	a.DetectedAt, b.DetectedAt = at(5), at(5)
	a.RawEvidence, b.RawEvidence = map[string]any{"n": 1}, map[string]any{"n": 2}
	in.Incident.Findings = []mesh.Finding{old, a, b}
	r := Build(in)
	if len(r.Evidence) != 2 || r.Suggestion != "" || len(r.RelatedRefs) != 1 {
		t.Errorf("%+v", r)
	}
}

func TestPolicyIncident(t *testing.T) {
	in := input(api.IncidentOpen, ev(0, api.TraceIncidentOpened))
	in.Incident.Findings[0].AnalyzerID = "policy/mtls-strict"
	in.Incident.Findings[0].RawEvidence = map[string]any{"message": "shop is PERMISSIVE"}
	if r := Build(in); r.Title != `The policy "mtls-strict" isn't met` || r.Effect != "shop is PERMISSIVE" {
		t.Errorf("%q %q", r.Title, r.Effect)
	}
	in.Policy = &policy.Policy{Name: "mtls-strict", Title: "Mutual TLS everywhere"}
	if r := Build(in); !strings.Contains(r.Title, "Mutual TLS everywhere") {
		t.Errorf("%q", r.Title)
	}
}

// Text from clusters, alerts and the LLM must stay text in both formats.
func TestUntrustedTextStaysText(t *testing.T) {
	const evil = "<img src=x onerror=alert(1)> ![x](https://evil.example/p.png) [go](https://evil.example)\n# heading\n</style><script>alert(1)</script>"
	bad := evil
	in := input(api.IncidentOpen, ev(0, api.TraceIncidentOpened))
	in.Incident.Explanation = evil
	in.Incident.Findings[0].RawEvidence = map[string]any{"message": evil, "nested": []any{map[string]any{"a": "```\n" + evil}}, "fix": evil}
	in.Incident.Findings[0].Cluster = "c`1"
	in.Trace[0].Summary, in.Trace[0].Actor = evil, evil
	in.Alerts = []api.Diagnosis{{Alert: evil, From: "am", Annotations: map[string]string{"summary": evil}}}
	in.Proposals = []api.RemediationProposal{{Summary: evil, State: api.ProposalRejected, RejectReason: evil, DecidedAt: &t0, DecidedBy: evil,
		Patch: []api.JSONPatchOp{{Op: "add", Path: "/spec", Value: bad}}}}
	r := Build(in)

	page, err := HTML(r, false)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"<img", "<script", "<h1># "} {
		if strings.Contains(string(page), s) {
			t.Errorf("the page contains %q", s)
		}
	}
	if n := strings.Count(string(page), "</style>"); n != 1 {
		t.Errorf("%d </style>", n)
	}

	// Outside code blocks, nothing may start a tag, a link or an image.
	md := regexp.MustCompile("(?s)(?m)^( *)(`{3,})json\n.*?\n *`{3,}\n").ReplaceAllString(string(Markdown(r)), "")
	for _, re := range []string{`(^|[^\\])<`, `(^|[^\\])\]\(`, `(^|[^\\])!\[`, `(?m)^# heading`} {
		if m := regexp.MustCompile(re).FindString(md); m != "" {
			t.Errorf("Markdown matches %s: %q\n%s", re, m, md)
		}
	}
}

func TestInlineMarkdown(t *testing.T) {
	for in, want := range map[string]string{
		"cluster_not_found in `spec.subsets[1]` of [x]": "cluster_not_found in `spec.subsets[1]` of \\[x\\]",
		"an odd ` and *stars*":                          "an odd \\` and \\*stars\\*",
		"- not a list":                                  `\- not a list`,
		"1. not a list":                                 `1\. not a list`,
		"two\nlines":                                    "two lines",
		"a | b":                                         `a \| b`,
		"see http://evil.example/x_y or www.evil.example": "see `http://evil.example/x_y` or `www.evil.example`",
		"ask @org/team, a@evil.example, #12":              "ask `@org/team,` `a@evil.example,` `#12`",
		"http://x.example`a` ":                            "`http://x.example` `a`",
		"# not a heading: `x":                             "\\# not a heading: \\`x",
		"trailing ##":                                     `trailing \#\#`,
		":---":                                            `\:---`,
		"0`a@b.co`":                                       "0 `a@b.co`",
		"__init__":                                        `\_\_init\_\_`,
	} {
		if got := inline(in); got != want {
			t.Errorf("inline(%q) = %q, want %q", in, got, want)
		}
	}
	if got := code("a``b"); got != "``` a``b ```" {
		t.Errorf("code: %q", got)
	}
}

// The page's policy names its style by hash, so the two must match exactly.
func TestPageCarriesItsPolicy(t *testing.T) {
	r := Build(input(api.IncidentOpen, ev(0, api.TraceIncidentOpened)))
	with, _ := HTML(r, true)
	without, _ := HTML(r, false)
	if !strings.Contains(string(with), "<style>"+pageCSS+"</style>") || strings.Contains(string(with), "ZgotmplZ") {
		t.Error("the style isn't the one that was hashed")
	}
	if !strings.Contains(string(with), "download=1") || strings.Contains(string(without), "download=1") {
		t.Error("only the page on the server links to downloads")
	}
	for _, p := range []string{"unsafe-inline", "<script", " style=", " onclick="} {
		if strings.Contains(string(with), p) {
			t.Errorf("the page has %q", p)
		}
	}
}

func TestDuration(t *testing.T) {
	for d, want := range map[time.Duration]string{
		30 * time.Second: "30 s", 90 * time.Second: "1 min 30 s", 125 * time.Minute: "2 h 5 min", 50 * time.Hour: "2 d 2 h",
	} {
		if got := Duration(d); got != want {
			t.Errorf("%s: %q, want %q", d, got, want)
		}
	}
}

// Each of these once made the report say something false.
func TestWhatTheReportDoesNotClaim(t *testing.T) {
	const opened, reopened, resolved = api.TraceIncidentOpened, api.TraceIncidentReopened, api.TraceIncidentResolved
	outcome := func(min int, refused string) api.TraceEvent {
		e := ev(min, api.TraceProposalOutcome)
		e.Actor, e.Error = "argo", refused
		e.Detail = map[string]any{"proposalId": "p"}
		return e
	}
	decided := at(2)
	for _, c := range []struct {
		name      string
		change    func(*Input)
		state     api.IncidentState
		trace     []api.TraceEvent
		want, not []string
	}{
		{name: "check fails", state: api.IncidentOpen, trace: []api.TraceEvent{ev(0, opened)},
			change: func(in *Input) { in.CheckFailing = true }, want: []string{"Unknown. It was there before", "Not known, because the check"}, not: []string{"Still there", "so far"}},
		{name: "resolved, agent gone", state: api.IncidentResolved, trace: []api.TraceEvent{ev(0, opened), ev(1, resolved)},
			change: func(in *Input) { at := at(5); in.OutOfDateSince = &at }, want: []string{"no scan after"}, not: []string{"newest scan", "until 20"}},
		{name: "policy no longer reports", state: api.IncidentResolved, trace: []api.TraceEvent{ev(0, opened), ev(1, resolved)},
			change: func(in *Input) { in.Incident.Findings[0].AnalyzerID = "policy/x" }, want: []string{"its exemptions may have changed", "no longer raises an incident", "What ended it"}, not: []string{"The problem is gone", "What fixed it"}},
		{name: "old explanation", state: api.IncidentOpen, trace: []api.TraceEvent{ev(0, opened)},
			change: func(in *Input) { in.Incident.Explanation = "v2 is missing"; in.ExplanationOld = true }, want: []string{"may be about an earlier scan"}},
		{name: "refused outcome", state: api.IncidentResolved, trace: []api.TraceEvent{ev(0, opened), outcome(3, "claimed by bob (claim SECRET)"), ev(5, resolved)},
			change: func(in *Input) {
				in.Proposals = []api.RemediationProposal{{ID: "p", State: api.ProposalApproved, DecidedAt: &decided, DecidedBy: "ana"}}
			}, want: []string{"argo reported an outcome that", "it can't say what ended it"}, not: []string{"SECRET", "nobody told talam", "Nobody has reported"}},
		{name: "came back often, record cut", state: api.IncidentOpen, trace: []api.TraceEvent{ev(0, opened), ev(5, resolved), ev(6, reopened)},
			change: func(in *Input) { in.TraceCut = true }, want: []string{"at least once", "Some steps are missing"}},
		{name: "applied after a rejection", state: api.IncidentOpen, trace: []api.TraceEvent{ev(0, opened), outcome(3, "")},
			change: func(in *Input) {
				in.Proposals = []api.RemediationProposal{{ID: "p", State: api.ProposalApplied, UnapprovedApply: true, DecidedAt: &decided, DecidedBy: "ana", RejectReason: "breaks prod", AppliedBy: "argo"}}
			}, want: []string{"Rejected by ana", "breaks prod", "not followed: argo reported"}},
		{name: "gone a second time by itself", state: api.IncidentResolved, trace: []api.TraceEvent{ev(0, opened), outcome(3, ""), ev(5, resolved), ev(6, reopened), ev(9, resolved)},
			change: func(in *Input) {
				in.Proposals = []api.RemediationProposal{{ID: "p", State: api.ProposalApplied, DecidedAt: &decided, DecidedBy: "ana", AppliedBy: "argo"}}
			}, want: []string{"the times don't show", "What fixed it, and who did it?"}},
		{name: "gone before the fix was approved", state: api.IncidentResolved, trace: []api.TraceEvent{ev(0, opened), ev(1, resolved), outcome(3, "")},
			change: func(in *Input) {
				in.Proposals = []api.RemediationProposal{{ID: "p", State: api.ProposalApplied, DecidedAt: &decided, DecidedBy: "ana", AppliedBy: "argo"}}
			}, want: []string{"the times don't show", "What fixed it, and who did it?"}, not: []string{"no longer found the problem."}},
		{name: "record cut after a fix", state: api.IncidentResolved, trace: []api.TraceEvent{ev(0, opened), outcome(3, ""), ev(9, resolved)},
			change: func(in *Input) {
				in.TraceCut = true
				in.Proposals = []api.RemediationProposal{{ID: "p", State: api.ProposalApplied, DecidedAt: &decided, DecidedBy: "ana", AppliedBy: "argo"}}
			}, want: []string{"record of it is incomplete", "What fixed it, and who did it?"}, not: []string{"no longer found the problem."}},
		{name: "agent's clock is ahead", state: api.IncidentResolved, trace: []api.TraceEvent{ev(0, opened), ev(5, resolved)},
			change: func(in *Input) { in.Incident.FirstSeen = at(10) }, want: []string{"5 min 0 s"}},
		{name: "the resource changed", state: api.IncidentOpen, trace: []api.TraceEvent{ev(0, opened)},
			change: func(in *Input) {
				in.Proposals = []api.RemediationProposal{{ID: "p", State: api.ProposalPending, Target: in.Incident.Findings[0].Resource, TargetResourceVersion: "6"}}
			}, want: []string{"has changed since this patch"}},
		{name: "more findings than kept", state: api.IncidentOpen, trace: []api.TraceEvent{ev(0, opened)},
			change: func(in *Input) { in.FindingsCut = true }, want: []string{"There may be more"}},
	} {
		in := input(c.state, c.trace...)
		c.change(&in)
		r := Build(in)
		page, err := HTML(r, false)
		if err != nil {
			t.Fatal(err)
		}
		for format, out := range map[string]string{"page": html.UnescapeString(string(page)), "Markdown": string(Markdown(r))} {
			for _, s := range c.want {
				if !strings.Contains(out, s) {
					t.Errorf("%s, %s: no %q", c.name, format, s)
				}
			}
			for _, s := range c.not {
				if strings.Contains(out, s) {
					t.Errorf("%s, %s: says %q", c.name, format, s)
				}
			}
		}
	}
}
