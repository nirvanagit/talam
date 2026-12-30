package report

import (
	"bytes"
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"html/template"
	"maps"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/nirvanagit/talam/pkg/api"
	"github.com/nirvanagit/talam/pkg/mesh"
)

//go:embed page.html
var pageHTML string

//go:embed page.css
var pageCSS string

// PagePolicy is the Content-Security-Policy of the page: its own style and
// nothing else. The page carries it too, so it holds for a downloaded copy.
var PagePolicy = func() string {
	sum := sha256.Sum256([]byte(pageCSS))
	return "default-src 'none'; style-src 'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) + "'; base-uri 'none'; form-action 'none'"
}()

const (
	scanNote  = "Times are those of talam's scans. The problem may have begun before the first scan that found it, and ended before the first that didn't."
	moreNote  = "There may be more: talam keeps a limited number of findings for each incident."
	stepsNote = "Some steps are missing: talam keeps a limited number for each incident."
	alertNote = "These alerts from other monitoring name what is broken here. That alone doesn't prove that this caused them."
	// maxFact bounds one measured value. All of it is in the trace.
	maxFact = 4 << 10
)

var page = template.Must(template.New("page").Funcs(template.FuncMap{
	"time": Time, "now": now, "howLong": howLong, "period": period, "alertTimes": alertTimes,
	"facts": facts, "patch": patch, "goneAt": goneAt,
	"manyPeriods": manyPeriods,
	"scanNote":    func() string { return scanNote },
	"alertNote":   func() string { return alertNote },
	"moreNote":    func() string { return moreNote },
	"stepsNote":   func() string { return stepsNote },
}).Parse(pageHTML))

// HTML renders the report as one file that needs nothing else. toolbar adds
// links to download it, which make no sense in a downloaded copy.
func HTML(r api.IncidentReport, toolbar bool) ([]byte, error) {
	var b bytes.Buffer
	err := page.Execute(&b, map[string]any{"R": r, "Toolbar": toolbar, "CSS": template.CSS(pageCSS), "CSP": PagePolicy})
	return b.Bytes(), err
}

// Sentences that both formats use.

func now(r api.IncidentReport) string {
	resolved := "Resolved: the newest scan doesn't find it."
	if isPolicy(r) {
		resolved = "Resolved: the policy no longer raises an incident for it."
	}
	switch {
	case r.State == api.IncidentResolved && r.OutOfDateSince != nil:
		return "It was resolved, but talam knows of no scan after " + Time(*r.OutOfDateSince) + "."
	case r.State == api.IncidentResolved && r.CheckFailing:
		return "It was resolved, but the check that found it fails now, so it could be back unnoticed."
	case r.State == api.IncidentResolved:
		return resolved
	case r.OutOfDateSince != nil:
		return "Unknown. It was there before, but talam knows of no scan after " + Time(*r.OutOfDateSince) + "."
	case r.CheckFailing:
		return "Unknown. It was there before, but the check that found it fails now."
	}
	return "Still there when this report was made."
}

func howLong(r api.IncidentReport) string {
	if r.SecondsOpen == nil {
		if !r.PeriodsIncomplete {
			return "Not known, because the check that found it fails now."
		}
		return "Not known: talam's record of when it came and went is incomplete."
	}
	s := Duration(time.Duration(*r.SecondsOpen) * time.Second)
	switch {
	case r.State == api.IncidentOpen && r.OutOfDateSince != nil:
		s += " until " + Time(*r.OutOfDateSince)
	case r.State == api.IncidentOpen:
		s += " so far"
	}
	if n := len(r.Periods); n > 1 {
		s += fmt.Sprintf(", in %d periods", n)
	}
	return s
}

func manyPeriods(r api.IncidentReport) bool {
	return len(r.Periods) > 1 || r.PeriodsIncomplete && len(r.Periods) > 0
}

func period(p api.ReportPeriod) string {
	if p.To == nil {
		return "From " + Time(p.From)
	}
	return "From " + Time(p.From) + " to " + Time(*p.To) + " (" + Duration(p.To.Sub(p.From)) + ")"
}

func alertTimes(a api.ReportAlert) string {
	s := "From " + Time(a.StartsAt)
	if a.ResolvedAt != nil {
		return s + " to " + Time(*a.ResolvedAt)
	}
	return s + ", not reported as over yet"
}

func goneAt(f api.ReportFix) string {
	return "A scan at " + Time(*f.GoneAt) + " no longer found the problem."
}

type fact struct {
	Name, Value string
	Nested      bool
}

// facts lists what was measured by name. Lists of plain values become text,
// anything deeper stays JSON.
func facts(evidence map[string]any) []fact {
	var out []fact
	for _, name := range slices.Sorted(maps.Keys(evidence)) {
		f := fact{Name: name}
		switch v := evidence[name].(type) {
		case nil:
			f.Value = "none"
		case []any:
			var plain []string
			for _, x := range v {
				switch x.(type) {
				case []any, map[string]any:
					f.Nested = true
				}
				plain = append(plain, scalar(x))
			}
			f.Value = strings.Join(plain, ", ")
			if len(v) == 0 {
				f.Value = "none"
			}
		case map[string]any:
			f.Nested = true
		default:
			f.Value = scalar(v)
		}
		if f.Nested {
			f.Value = indented(evidence[name])
		}
		if len(f.Value) > maxFact {
			f.Value = strings.ToValidUTF8(f.Value[:maxFact], "") + "\n[cut]"
		}
		out = append(out, f)
	}
	return out
}

func scalar(v any) string {
	switch v := v.(type) {
	case string:
		if v == "" {
			return `""`
		}
		return v
	case bool:
		if v {
			return "yes"
		}
		return "no"
	}
	return compact(v)
}

func compact(v any) string {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
	return strings.TrimSpace(b.String())
}

func indented(v any) string {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	_ = enc.Encode(v)
	return strings.TrimSpace(b.String())
}

func patch(f api.ReportFix) string {
	lines := make([]string, len(f.Patch))
	for i, op := range f.Patch {
		lines[i] = "  " + compact(op)
	}
	return "[\n" + strings.Join(lines, ",\n") + "\n]"
}

// Markdown renders the report for a wiki, an issue or an editor. Everything
// that isn't talam's own words is escaped: it must not become a link, an
// image or a heading where it is pasted.
func Markdown(r api.IncidentReport) []byte {
	var b strings.Builder
	p := func(format string, a ...any) { fmt.Fprintf(&b, format+"\n", a...) }

	p("# RCA: %s\n", inline(r.Title))
	p("%s in cluster %s\n", code(r.Resource), code(r.Cluster))
	p("**Severity:** %s. **State:** %s.\n", inline(string(r.Severity)), inline(string(r.State)))

	p("## What happened\n")
	if r.Effect != "" {
		p("%s\n", inline(r.Effect))
	}
	p("- **First seen:** %s", Time(r.FirstSeen))
	p("- **Now:** %s", now(r))
	p("- **How long:** %s", howLong(r))
	if len(r.RelatedRefs) > 0 {
		names := make([]string, len(r.RelatedRefs))
		for i, ref := range r.RelatedRefs {
			names[i] = code(ref)
		}
		p("- **Also involved:** %s", strings.Join(names, ", "))
	}
	if manyPeriods(r) {
		p("\n### When it was there\n")
		for _, x := range r.Periods {
			p("- %s", period(x))
		}
	}
	p("\n%s\n", scanNote)
	if len(r.Alerts) > 0 {
		p("### Alerts that name it\n")
		for _, a := range r.Alerts {
			s := "- **" + inline(a.Name) + "**"
			if a.Summary != "" {
				s += ": " + inline(a.Summary)
			}
			p("%s (%s)", s, alertTimes(a))
		}
		p("\n%s\n", alertNote)
	}

	p("## Why it happened\n")
	p("### What was measured\n")
	p("Found by the fixed rule %s in the cluster's configuration. No AI is involved in this part.\n", code(r.AnalyzerID))
	for _, e := range r.Evidence {
		for _, f := range facts(e) {
			if f.Nested {
				p("- %s:\n\n%s\n", code(f.Name), indent(block(f.Value)))
			} else {
				p("- %s: %s", code(f.Name), inline(f.Value))
			}
		}
		p("")
	}
	if r.EvidenceIncomplete {
		p("%s\n", moreNote)
	}
	p("### What the AI model says\n")
	if r.ExplanationNote != "" {
		p("%s\n", r.ExplanationNote)
	}
	if r.Explanation != "" {
		p("%s\n", quote(r.Explanation))
		by := ""
		if r.ExplainedBy != "" {
			by = " (" + inline(r.ExplainedBy) + ")"
		}
		p("An AI model%s wrote this from what talam collected. It can be wrong.\n", by)
	}

	p("## How to fix it\n")
	if r.Suggestion != "" {
		p("From the rule that found it: %s\n", inline(r.Suggestion))
	}
	for _, f := range r.Fixes {
		p("### %s\n", inline(f.Summary))
		p("Proposal %s changes %s. Risk: %s.\n", code(f.ProposalID), code(f.Target), inline(string(f.RiskTier)))
		s := inline(f.Status)
		if f.GoneAt != nil {
			s += " " + goneAt(f)
		}
		p("%s\n", s)
		p("%s\n", block(patch(f)))
		p("An AI model proposed this patch. talam changes nothing in a cluster by itself.\n")
	}
	for _, note := range r.FixNotes {
		p("%s\n", inline(note))
	}

	p("## How to prevent it\n")
	for _, s := range r.Prevention {
		p("- %s", inline(s))
	}
	p("\n## Timeline\n")
	if r.TimelineIncomplete {
		p("%s\n", stepsNote)
	}
	for _, ev := range r.Timeline {
		p("- %s, %s: %s", Time(ev.At), inline(ev.Who), inline(ev.What))
	}
	p("\n## For your team to add\n")
	for _, s := range r.ToFillIn {
		p("**%s**\n\n_To fill in_\n", s)
	}
	p("---\n\nIncident %s. Written by talam at %s from its records, without asking an AI model again. It names clusters, resources and people, so share it only with those who may know them.",
		code(r.IncidentID), Time(r.GeneratedAt))
	return []byte(b.String())
}

var (
	beforeSpan = regexp.MustCompile("[`\\pL\\pN_]$")
	codeSpan   = regexp.MustCompile("`[^`]+`")
	special    = regexp.MustCompile("[\\\\`*\\[\\]<|~&#]|\\b_+|_+\\b|__+|!\\[")
	// Wikis and issue trackers make links and mentions of these by themselves.
	linked  = regexp.MustCompile(`(?i)[a-z][a-z0-9+.-]*://\S+|www\.\S+|\S*@\S+|\S*#\d+`)
	atStart = regexp.MustCompile(`^(\s*)([-+=:>]|\d+([.)]))`)
)

// inline makes text one line of Markdown that reads as it was written. Code
// spans stay, since models write names in them and nothing inside is Markdown.
func inline(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	b := ""
	if strings.Count(s, "`")%2 != 0 {
		b = escape(s)
	} else {
		b = spans(s, codeSpan, escape, func(s string) string { return s })
	}
	return atStart.ReplaceAllStringFunc(b, func(m string) string { return m[:len(m)-1] + `\` + m[len(m)-1:] })
}

func escape(s string) string {
	return spans(s, linked, func(s string) string {
		return special.ReplaceAllStringFunc(s, func(m string) string {
			var b strings.Builder
			for _, c := range m {
				b.WriteString(`\` + string(c))
			}
			return b.String()
		})
	}, func(s string) string { return code(s) })
}

// spans makes code spans of what re matches, with f, and applies rest to the
// text around them. A span never touches another, as their backticks would
// mix, or a word, as some renderers would read an address across its start.
func spans(s string, re *regexp.Regexp, rest, f func(string) string) string {
	var b strings.Builder
	add := func(s string) {
		if strings.HasPrefix(s, "`") && beforeSpan.MatchString(b.String()) {
			b.WriteString(" ")
		}
		b.WriteString(s)
	}
	end := 0
	for _, m := range re.FindAllStringIndex(s, -1) {
		add(rest(s[end:m[0]]))
		add(f(s[m[0]:m[1]]))
		end = m[1]
	}
	add(rest(s[end:]))
	return b.String()
}

// quote is text of several lines, set apart as someone else's words.
func quote(s string) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	for i, l := range lines {
		lines[i] = strings.TrimSpace("> " + inline(l))
	}
	return strings.Join(lines, "\n")
}

func fence(s string, atLeast int) string {
	n, run := atLeast, 0
	for _, c := range s {
		if c != '`' {
			run = 0
			continue
		}
		run++
		n = max(n, run+1)
	}
	return strings.Repeat("`", n)
}

func code(v any) string {
	s := strings.Join(strings.Fields(fmt.Sprint(v)), " ")
	if s == "" {
		s = `""`
	}
	f := fence(s, 1)
	if len(f) > 1 {
		return f + " " + s + " " + f
	}
	return f + s + f
}

func block(s string) string {
	f := fence(s, 3)
	return f + "json\n" + s + "\n" + f
}

func indent(s string) string { return "  " + strings.ReplaceAll(s, "\n", "\n  ") }

var _ fmt.Stringer = mesh.ResourceRef{} // code and the page print it with String
