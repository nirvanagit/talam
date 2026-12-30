// Package report puts what talam recorded about one incident on one page that
// a person can read and pass on (ADR-0021). It is plain code: no LLM, no
// network. What talam doesn't know, the report says it doesn't know.
package report

import (
	"cmp"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/nirvanagit/talam/pkg/api"
	"github.com/nirvanagit/talam/pkg/mesh"
	"github.com/nirvanagit/talam/pkg/policy"
)

const policyPrefix = "policy/"

// Input is everything a report is made from.
type Input struct {
	Incident api.Incident
	// Trace is the incident's trace, oldest first. TraceCut is set when
	// events may have been dropped from it.
	Trace    []api.TraceEvent
	TraceCut bool
	// FindingsCut is set when the newest scan may have found more.
	FindingsCut bool
	// ExplanationOld is set when the explanation isn't known to be about the
	// newest evidence.
	ExplanationOld bool
	// CheckFailing is set when the check that raised the incident failed in
	// the last scan.
	CheckFailing bool
	Proposals    []api.RemediationProposal // for this incident
	Alerts       []api.Diagnosis           // that name what is broken
	// OutOfDateSince is the last scan, set when a newer one is overdue.
	OutOfDateSince *time.Time
	// Policy is the one that raised the incident, if one did and it exists.
	Policy *policy.Policy
	// Similar counts the other open incidents of the same kind that the
	// reader may see.
	Similar int
	Now     time.Time
}

// Build makes the report.
func Build(in Input) api.IncidentReport {
	inc := in.Incident
	r := api.IncidentReport{
		GeneratedAt: in.Now.UTC(), IncidentID: inc.ID, State: inc.State,
		FirstSeen: inc.FirstSeen, OutOfDateSince: in.OutOfDateSince, CheckFailing: in.CheckFailing,
		EvidenceIncomplete: in.FindingsCut, TimelineIncomplete: in.TraceCut,
		Periods: []api.ReportPeriod{}, Evidence: []map[string]any{}, Alerts: []api.ReportAlert{},
		Fixes: []api.ReportFix{}, Prevention: []string{}, Timeline: []api.ReportEvent{},
	}
	findings(&r, inc.Findings)
	describe(&r, in.Policy)
	periods(&r, in)
	explanation(&r, in)
	for _, d := range in.Alerts {
		r.Alerts = append(r.Alerts, api.ReportAlert{Name: d.Alert, From: d.From, StartsAt: d.StartsAt, ResolvedAt: d.ResolvedAt,
			Summary: cmp.Or(d.Annotations["summary"], d.Annotations["description"])})
	}
	slices.SortStableFunc(r.Alerts, func(a, b api.ReportAlert) int { return a.StartsAt.Compare(b.StartsAt) })
	explained := fixes(&r, in)
	back := 0
	for _, ev := range in.Trace {
		if ev.Kind == api.TraceIncidentReopened {
			back++
		}
	}
	if back > 0 {
		n := times(back)
		if in.TraceCut {
			n = "at least " + n
		}
		r.Prevention = append(r.Prevention, fmt.Sprintf("The problem came back %s after it was gone. Look for what brings it back, such as a deployment tool that applies the old configuration again.", n))
	}
	if in.Similar > 0 {
		r.Prevention = append(r.Prevention, fmt.Sprintf("Look at the other open incidents of the same kind too. There %s.", isAre(in.Similar)))
	}
	timeline(&r, in.Trace)
	r.ToFillIn = []string{
		"Who noticed it, and what did it cost them? talam doesn't count failed requests or affected users.",
		"Which change caused it, who made it, and why did nothing stop it? talam sees the configuration, not who changed it.",
	}
	switch {
	case inc.State != api.IncidentResolved || explained:
	case isPolicy(r):
		r.ToFillIn = append(r.ToFillIn, "What ended it: a fix, an exemption, or a change of the policy? Who did it?")
	default:
		r.ToFillIn = append(r.ToFillIn, "What fixed it, and who did it?")
	}
	r.ToFillIn = append(r.ToFillIn, "What will you change so that it doesn't happen again? Give each task an owner and a date.")
	return r
}

func isPolicy(r api.IncidentReport) bool { return strings.HasPrefix(r.AnalyzerID, policyPrefix) }

// findings fills in what the newest scan that found the problem measured. An
// incident also keeps findings of older scans, which may no longer be true.
func findings(r *api.IncidentReport, fs []mesh.Finding) {
	if len(fs) == 0 {
		return
	}
	last := fs[len(fs)-1]
	r.Cluster, r.Severity, r.AnalyzerID, r.Resource = last.Cluster, last.Severity, last.AnalyzerID, last.Resource
	for _, f := range fs {
		if !f.DetectedAt.Equal(last.DetectedAt) {
			continue
		}
		for _, ref := range f.RelatedRefs {
			if !slices.Contains(r.RelatedRefs, ref) {
				r.RelatedRefs = append(r.RelatedRefs, ref)
			}
		}
		// Through JSON, so that a fact looks the same before and after the
		// store was written.
		facts := map[string]any{}
		if raw, err := json.Marshal(f.RawEvidence); err == nil {
			_ = json.Unmarshal(raw, &facts)
		}
		if fix, ok := facts["fix"].(string); ok {
			r.Suggestion = fix
		}
		delete(facts, "fix")
		delete(facts, "resourceVersion") // says nothing to a reader
		r.Evidence = append(r.Evidence, facts)
	}
}

func describe(r *api.IncidentReport, p *policy.Policy) {
	if name, ok := strings.CutPrefix(r.AnalyzerID, policyPrefix); ok {
		r.Title = fmt.Sprintf("The policy %q isn't met", name)
		if p != nil && p.Title != "" {
			r.Title = fmt.Sprintf("The policy %q (%s) isn't met", name, p.Title)
		}
		if len(r.Evidence) > 0 {
			r.Effect, _ = r.Evidence[0]["message"].(string)
		}
		r.Prevention = append(r.Prevention, "Tell the owners of the resource about the policy. If this case is intended, add an exemption with a reason and an end date.")
		return
	}
	k, ok := kinds[r.AnalyzerID]
	if !ok {
		r.Title = r.AnalyzerID + " found a problem"
		return
	}
	r.Title, r.Effect = k.title, k.effect
	r.Prevention = append(r.Prevention, k.prevention...)
}

// periods works out from the trace when the problem was there.
func periods(r *api.IncidentReport, in Input) {
	open := false
	for _, ev := range in.Trace {
		switch ev.Kind {
		case api.TraceIncidentOpened, api.TraceIncidentReopened:
			if open {
				r.PeriodsIncomplete = true // the end of the last one is missing
				r.Periods = r.Periods[:len(r.Periods)-1]
			}
			if ev.Kind == api.TraceIncidentOpened {
				r.FirstSeen = ev.At // on the server's clock, as every other step
			}
			r.Periods = append(r.Periods, api.ReportPeriod{From: ev.At})
			open = true
		case api.TraceIncidentResolved:
			if !open {
				r.PeriodsIncomplete = true
				continue
			}
			to := ev.At
			r.Periods[len(r.Periods)-1].To = &to
			open = false
		}
	}
	if in.TraceCut && len(r.Periods) > 0 {
		// The opening is always kept, but what followed it may be dropped, so
		// the first end may belong to a later period.
		r.PeriodsIncomplete = true
		if in.Trace[0].Kind == api.TraceIncidentOpened && r.Periods[0].From.Equal(in.Trace[0].At) {
			r.Periods = r.Periods[1:]
		}
	}
	if open != (r.State == api.IncidentOpen) || len(r.Periods) == 0 {
		r.PeriodsIncomplete = true
	}
	if r.PeriodsIncomplete || open && r.CheckFailing {
		return
	}
	var total time.Duration
	for _, p := range r.Periods {
		to := in.Now
		if r.OutOfDateSince != nil {
			to = *r.OutOfDateSince
		}
		if p.To != nil {
			to = *p.To
		}
		total += max(0, to.Sub(p.From))
	}
	secs := int64(total.Seconds())
	r.SecondsOpen = &secs
}

func explanation(r *api.IncidentReport, in Input) {
	inc := in.Incident
	r.Explanation = inc.Explanation
	switch {
	case inc.Explanation != "":
		for _, ev := range slices.Backward(in.Trace) {
			if ev.Kind == api.TraceLLMExplain && ev.Error == "" {
				r.ExplainedBy = strings.TrimPrefix(ev.Actor, "llm:")
				break
			}
		}
		if in.ExplanationOld {
			r.ExplanationNote = "This explanation may be about an earlier scan, and not fit what was measured last."
		}
	case inc.ExplainError != "":
		r.ExplanationNote = "There is no explanation by an AI model: asking it failed."
	case inc.State == api.IncidentResolved:
		r.ExplanationNote = "There is no explanation by an AI model."
	default:
		r.ExplanationNote = "There is no explanation by an AI model yet."
	}
}

// fixes lists the proposed fixes. It returns whether one of them was applied
// before the problem went away for the last time.
func fixes(r *api.IncidentReport, in Input) (explained bool) {
	ps := slices.Clone(in.Proposals)
	slices.SortFunc(ps, func(a, b api.RemediationProposal) int { return a.CreatedAt.Compare(b.CreatedAt) })
	applied, refused := false, false
	var lastGone *time.Time
	for _, ev := range in.Trace {
		if ev.Kind == api.TraceIncidentResolved {
			at := ev.At
			lastGone = &at
		}
	}
	for _, p := range ps {
		f := api.ReportFix{ProposalID: p.ID, Summary: p.Summary, Target: p.Target, RiskTier: p.RiskTier, Patch: p.Patch, State: p.State}
		var reported time.Time
		others := ""
		for _, ev := range in.Trace {
			if ev.Kind != api.TraceProposalOutcome || ev.Detail["proposalId"] != p.ID {
				continue
			}
			if ev.Error == "" {
				reported = ev.At
			} else {
				refused = true
				others += " " + ev.Actor + " reported an outcome that talam didn't accept: see the timeline."
			}
		}
		f.Status = status(p, reported)
		if others == "" && p.State == api.ProposalApproved {
			f.Status += " Nobody has reported that it was applied."
		}
		f.Status += others
		if undecided := p.State == api.ProposalPending || p.State == api.ProposalApproved; undecided && r.State == api.IncidentOpen && changed(p, in.Incident.Findings) {
			f.Status += " The resource has changed since this patch was made, so it can't be applied as it is."
		}
		if p.State == api.ProposalApplied {
			applied = true
			if !in.TraceCut { // else the problem may have come and gone in between
				f.GoneAt = gone(p, r.State, in.Trace, reported)
			}
			explained = explained || f.GoneAt != nil && lastGone != nil && f.GoneAt.Equal(*lastGone)
		}
		r.Fixes = append(r.Fixes, f)
	}
	const declined = "no safe patch proposed: " // llm.ErrNoPatch
	if len(ps) == 0 {
		note := "talam has no patch for this."
		for _, ev := range slices.Backward(in.Trace) {
			if ev.Kind != api.TraceLLMPropose {
				continue
			}
			if _, why, ok := strings.Cut(ev.Error, declined); ok && why != "" {
				note = "The AI model proposed no patch. It said: " + why
			}
			break
		}
		r.FixNotes = append(r.FixNotes, note)
	}
	if r.State != api.IncidentResolved || explained {
		return explained
	}
	note := "The incident is resolved, but nobody told talam how the problem was fixed."
	switch {
	case in.TraceCut && (applied || refused):
		note = "The incident is resolved. talam's record of it is incomplete, so it can't say what ended it."
	case refused:
		note = "The incident is resolved. An outcome was reported that talam didn't accept, so it can't say what ended it."
	case applied:
		note = "The incident is resolved, but the times don't show that a fix above ended it."
	case isPolicy(*r):
		note = "The incident is resolved, but nobody told talam why. The problem may be fixed, or the policy or its exemptions may have changed."
	}
	r.FixNotes = append(r.FixNotes, note)
	return false
}

// changed reports whether the target has another version in the newest scan
// than the one the patch insists on.
func changed(p api.RemediationProposal, fs []mesh.Finding) bool {
	for _, f := range slices.Backward(fs) {
		if f.Resource == p.Target {
			rv, _ := f.RawEvidence["resourceVersion"].(string)
			return rv != "" && p.TargetResourceVersion != "" && rv != p.TargetResourceVersion
		}
	}
	return false
}

// gone returns when a scan no longer found the problem: the first time after
// the fix was reported, or, if a scan was quicker than the report, the last.
// A problem that was gone before anyone could apply the fix doesn't count.
func gone(p api.RemediationProposal, state api.IncidentState, trace []api.TraceEvent, reported time.Time) *time.Time {
	var last *time.Time
	for _, ev := range trace {
		if ev.Kind != api.TraceIncidentResolved {
			continue
		}
		at := ev.At
		if last = &at; !reported.IsZero() && at.After(reported) {
			return last
		}
	}
	from := p.CreatedAt
	if p.DecidedAt != nil && !p.UnapprovedApply {
		from = *p.DecidedAt
	}
	if state != api.IncidentResolved || last == nil || last.Before(from) {
		return nil
	}
	return last
}

func status(p api.RemediationProposal, reported time.Time) string {
	decided := ""
	if p.DecidedAt != nil {
		decided = fmt.Sprintf("by %s at %s", p.DecidedBy, Time(*p.DecidedAt))
	}
	switch p.State {
	case api.ProposalPending:
		return "Nobody has decided about it yet."
	case api.ProposalRejected:
		s := "Rejected " + decided + "."
		if p.RejectReason != "" {
			s += " Reason: \"" + p.RejectReason + "\"."
		}
		return s
	case api.ProposalApproved:
		return "Approved " + decided + "."
	case api.ProposalInProgress:
		return fmt.Sprintf("Approved %s. %s is applying it.", decided, p.ClaimedBy)
	}
	s := "Approved " + decided + "."
	switch {
	case p.UnapprovedApply && p.DecidedAt != nil:
		s = "Rejected " + decided + "."
		if p.RejectReason != "" {
			s += " Reason: \"" + p.RejectReason + "\"."
		}
		s += " That was not followed:"
	case p.UnapprovedApply:
		s = "It was never approved."
	}
	what := "applied it"
	if p.State == api.ProposalFailed {
		what = "tried to apply it and failed"
	}
	s += fmt.Sprintf(" %s reported", p.AppliedBy)
	if !reported.IsZero() {
		s += " at " + Time(reported)
	}
	s += " that it " + what + "."
	if p.Outcome != "" {
		s += " Note: \"" + p.Outcome + "\"."
	}
	return s
}

// timeline keeps the steps that matter to someone who wasn't there. Tool calls
// and prompts stay in the trace.
func timeline(r *api.IncidentReport, trace []api.TraceEvent) {
	for _, ev := range trace {
		// Who did it has its own column.
		what := strings.TrimPrefix(strings.TrimPrefix(ev.Summary, ev.Actor+" "), r.Cluster+" ")
		switch ev.Kind {
		case api.TraceIncidentOpened, api.TraceIncidentReopened, api.TraceIncidentResolved,
			api.TraceProposalCreated, api.TraceProposalDecided, api.TraceProposalClaimed, api.TraceClaimExpired, api.TraceAlertMatched:
		case api.TraceProposalOutcome:
			if ev.Error != "" { // it names a claim ID, which doesn't belong here
				what += ". talam didn't accept that"
			}
		case api.TraceLLMExplain:
			what = "explained the problem"
			if ev.Error != "" {
				what = "was asked to explain the problem, without a usable answer"
			}
		default:
			continue
		}
		r.Timeline = append(r.Timeline, api.ReportEvent{At: ev.At, Who: ev.Actor, What: what})
	}
}

func times(n int) string {
	if n == 1 {
		return "once"
	}
	return fmt.Sprintf("%d times", n)
}

func isAre(n int) string {
	if n == 1 {
		return "is 1"
	}
	return fmt.Sprintf("are %d", n)
}

// Time writes a time in UTC: readers of a report are in different places.
func Time(t time.Time) string { return t.UTC().Format("2006-01-02 15:04:05 UTC") }

// Duration writes a duration with its two largest units.
func Duration(d time.Duration) string {
	switch {
	case d < time.Minute:
		return fmt.Sprintf("%d s", int(d.Seconds()))
	case d < time.Hour:
		return fmt.Sprintf("%d min %d s", int(d.Minutes()), int(d.Seconds())%60)
	case d < 24*time.Hour:
		return fmt.Sprintf("%d h %d min", int(d.Hours()), int(d.Minutes())%60)
	}
	return fmt.Sprintf("%d d %d h", int(d.Hours())/24, int(d.Hours())%24)
}
