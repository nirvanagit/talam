package advisories

import (
	"fmt"
	"slices"
	"strings"
)

// Verdict is what is known about one running version.
type Verdict string

const (
	// VerdictAffected: at least one bulletin lists the version.
	VerdictAffected Verdict = "Affected"
	// VerdictNotListed: no bulletin lists the version, and every one that
	// gives versions was read and covers it. Reason names those in words.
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
	uncovered, unreadable, inWords := 0, len(st.Unread), 0
	for _, b := range all {
		if b.unreadable() { // even if another of its entries lists v
			unreadable++
		}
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
		case MatchUnclear:
			inWords++
		}
	}
	switch {
	case unreadable > 0:
		a.Reason = fmt.Sprintf("%d bulletin(s) couldn't be read in full, so they may list this version or later ones", unreadable)
	case uncovered > 0:
		a.Reason = "some bulletins list only newer minor versions, so they don't say whether this one is affected"
	case inWords > 0 && len(a.Bulletins) == 0:
		a.Reason = fmt.Sprintf("%d bulletin(s) describe affected releases in words; check those yourself", inWords)
	}
	switch {
	case len(a.Bulletins) > 0:
		a.Verdict = VerdictAffected
	case uncovered+unreadable > 0:
		a.Verdict = VerdictUnknown
	}
	// With a bulletin unread, no release can be named as unlisted.
	if a.Verdict != VerdictNotListed && unreadable == 0 {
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

// RulesOut reports whether an image tag is known not to have a vulnerability
// that attackers use: either it left CISA's list, or every bulletin was read
// and those that name it say clearly that the version isn't affected.
func (st State) RulesOut(tag, cve string) bool {
	if _, listed := st.KEV[cve]; !listed {
		return len(st.KEV) > 0
	}
	v, err := ParseTag(tag)
	if err != nil || len(st.Unread) > 0 || len(st.Bulletins) == 0 {
		return false
	}
	for _, b := range st.Bulletins {
		if slices.Contains(b.CVEs, cve) && b.Match(v) != MatchNotListed {
			return false
		}
	}
	return true
}
