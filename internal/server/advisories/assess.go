package advisories

import (
	"slices"
	"strings"
)

// Verdict is what is known about one running version.
type Verdict string

const (
	// VerdictAffected: at least one bulletin lists the version.
	VerdictAffected Verdict = "Affected"
	// VerdictNotListed: every bulletin covers the version, and none lists it.
	VerdictNotListed Verdict = "NotListed"
	// VerdictUnknown: it couldn't be checked. Never shown as good news.
	VerdictUnknown Verdict = "Unknown"
)

// Assessment is how the published bulletins apply to one image tag.
type Assessment struct {
	Verdict Verdict
	// Reason says why the verdict is Unknown, or what limits it.
	Reason string
	// Version is the Istio release the tag names, "" if it names none.
	Version string
	// Bulletins are those that list the version, newest first.
	Bulletins []Bulletin
	// WorstCVSS is the highest score among them, nil if none has one.
	WorstCVSS *float64
	// KnownExploited are their CVEs on CISA's list.
	KnownExploited []string
	// UpgradeTo is the first later release no bulletin lists.
	UpgradeTo string
}

// Assess decides how st applies to an image tag.
func (st State) Assess(tag string) Assessment {
	v, err := ParseTag(tag)
	if err != nil {
		return Assessment{Verdict: VerdictUnknown, Reason: err.Error()}
	}
	a := Assessment{Verdict: VerdictNotListed, Version: v.String()}
	if len(st.Bulletins) == 0 {
		a.Verdict, a.Reason = VerdictUnknown, "no bulletin has been read yet"
		return a
	}
	all := st.Newest()
	uncovered := 0
	for _, b := range all {
		switch b.Match(v) {
		case MatchAffected:
			a.Bulletins = append(a.Bulletins, b)
			if b.CVSS != nil && (a.WorstCVSS == nil || *b.CVSS > *a.WorstCVSS) {
				a.WorstCVSS = b.CVSS
			}
			for _, c := range b.CVEs {
				if _, ok := st.KEV[c]; ok && !slices.Contains(a.KnownExploited, c) {
					a.KnownExploited = append(a.KnownExploited, c)
				}
			}
		case MatchNotCovered:
			uncovered++
		}
	}
	if uncovered > 0 {
		a.Reason = "some bulletins list only newer minor versions, so they don't say whether this one is affected"
	}
	switch {
	case len(a.Bulletins) > 0:
		a.Verdict = VerdictAffected
	case uncovered > 0:
		a.Verdict = VerdictUnknown
	}
	if a.Verdict != VerdictNotListed {
		if up := FirstUnlisted(all, v); up != v {
			a.UpgradeTo = up.String()
		}
	}
	return a
}

// Newest returns the bulletins, newest first.
func (st State) Newest() []Bulletin {
	out := make([]Bulletin, 0, len(st.Bulletins))
	for _, b := range st.Bulletins {
		out = append(out, b)
	}
	slices.SortFunc(out, func(a, b Bulletin) int { return strings.Compare(b.ID, a.ID) })
	return out
}
