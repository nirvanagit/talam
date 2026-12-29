package advisories

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"sigs.k8s.io/yaml"
)

// Bulletin is one Istio security bulletin. It covers Istio and the Envoy
// proxy each Istio release ships.
type Bulletin struct {
	ID          string   `json:"id"` // ISTIO-SECURITY-2026-006
	Published   string   `json:"published"`
	Description string   `json:"description"`
	CVEs        []string `json:"cves,omitempty"`
	// CVSS is the bulletin's impact score, nil if it gives none.
	CVSS *float64 `json:"cvss,omitempty"`
	// Releases is the affected releases as published; Ranges is what talam
	// read from them, and Unclear the entries it couldn't.
	Releases []string `json:"releases"`
	Ranges   []Range  `json:"ranges,omitempty"`
	Unclear  []string `json:"unclear,omitempty"`
	// Blob is the git hash of the file this was read from.
	Blob string `json:"blob"`
}

// Match is how a bulletin applies to one release.
type Match string

const (
	// MatchAffected: the bulletin lists the release.
	MatchAffected Match = "Affected"
	// MatchNotListed: it covers the release's minor version or an older one,
	// and doesn't list the release.
	MatchNotListed Match = "NotListed"
	// MatchNotCovered: every release it lists is newer than this one's
	// minor version. Bulletins stop listing versions Istio no longer
	// supports, so this says nothing about whether it is affected.
	MatchNotCovered Match = "NotCovered"
	// MatchUnclear: it describes some affected releases in words, such as
	// "All releases 1.6 and later".
	MatchUnclear Match = "Unclear"
	// MatchUnreadable: it lists versions in a form talam doesn't know, so
	// any version might be among them.
	MatchUnreadable Match = "Unreadable"
)

// unreadable is whether b lists versions in a form talam doesn't know.
func (b Bulletin) unreadable() bool {
	return slices.ContainsFunc(b.Unclear, func(s string) bool {
		return hasVersionRE.MatchString(s) && !andLaterRE.MatchString(s)
	})
}

// Match decides how b applies to v.
func (b Bulletin) Match(v Version) Match {
	covered := false
	for _, r := range b.Ranges {
		if r.contains(v) {
			return MatchAffected
		}
		covered = covered || r.OpenStart || v.compare(r.From.line()) >= 0
	}
	switch {
	case b.unreadable():
		return MatchUnreadable
	case !covered && len(b.Ranges) > 0:
		return MatchNotCovered
	case len(b.Unclear) > 0:
		return MatchUnclear
	}
	return MatchNotListed
}

// FirstUnlisted returns the lowest release from v on that no bulletin lists
// and every bulletin covers. Bulletins described in words are left out: no
// upgrade is known to answer them.
func FirstUnlisted(bulletins []Bulletin, v Version) Version {
	for again := true; again; {
		again = false
		for _, b := range bulletins {
			switch b.Match(v) {
			case MatchAffected:
				for _, r := range b.Ranges {
					if r.contains(v) {
						v, again = r.Next, true
					}
				}
			case MatchNotCovered:
				low := b.Ranges[0].From
				for _, r := range b.Ranges {
					if r.From.compare(low) < 0 {
						low = r.From
					}
				}
				v, again = low.line(), true
			}
		}
	}
	return v
}

const (
	maxDescription = 600
	maxListed      = 200 // CVEs or release entries in one bulletin
)

var (
	bulletinPathRE = regexp.MustCompile(`^istio-security-\d{4}-\d{3}/index\.md$`)
	cveRE          = regexp.MustCompile(`^CVE-\d{4}-\d{4,19}$`)
	dateRE         = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}`)
)

// parserVersion changes whenever parseBulletin would read the same file
// differently, so a new talam doesn't keep what an older one stored.
const parserVersion = 1

// bulletinID is the ID of the bulletin at path, which must match
// bulletinPathRE.
func bulletinID(path string) string { return strings.ToUpper(strings.TrimSuffix(path, "/index.md")) }

// parseBulletin reads a bulletin's front matter. The ID comes from its path,
// never from its text.
func parseBulletin(path, blob string, raw []byte) (Bulletin, error) {
	b := Bulletin{ID: bulletinID(path), Blob: blob}
	raw = bytes.ReplaceAll(raw, []byte("\r\n"), []byte("\n"))
	rest, ok := bytes.CutPrefix(raw, []byte("---\n"))
	head, _, ok2 := bytes.Cut(rest, []byte("\n---\n"))
	if !ok || !ok2 {
		return b, errors.New("no front matter")
	}
	js, err := yaml.YAMLToJSON(head)
	if err != nil {
		return b, fmt.Errorf("front matter: %w", err)
	}
	var fm struct {
		Description string   `json:"description"`
		CVEs        []string `json:"cves"`
		CVSS        any      `json:"cvss"`
		Releases    []string `json:"releases"`
		Published   string   `json:"publishdate"`
	}
	if err := json.Unmarshal(js, &fm); err != nil {
		return b, fmt.Errorf("front matter: %w", err)
	}
	if len(fm.Releases) == 0 {
		return b, errors.New("it lists no affected releases")
	}
	if len(fm.Releases) > maxListed || len(fm.CVEs) > maxListed {
		return b, fmt.Errorf("it lists more than %d releases or CVEs", maxListed)
	}
	if b.Published = dateRE.FindString(fm.Published); b.Published == "" {
		return b, errors.New("it has no publication date")
	}
	b.Description = shorten(fm.Description, maxDescription)
	for _, c := range fm.CVEs {
		if c = strings.ToUpper(strings.TrimSpace(c)); cveRE.MatchString(c) && !slices.Contains(b.CVEs, c) {
			b.CVEs = append(b.CVEs, c)
		}
	}
	if score, err := strconv.ParseFloat(fmt.Sprint(fm.CVSS), 64); err == nil && score >= 0 && score <= 10 {
		b.CVSS = &score
	}
	for _, s := range fm.Releases {
		b.Releases = append(b.Releases, shorten(s, maxDescription))
		if r, ok := parseRange(s); ok {
			b.Ranges = append(b.Ranges, r)
		} else {
			b.Unclear = append(b.Unclear, shorten(s, maxDescription))
		}
	}
	return b, nil
}

func shorten(s string, max int) string {
	s = strings.Join(strings.Fields(strings.ToValidUTF8(s, "")), " ")
	if r := []rune(s); len(r) > max {
		return string(r[:max]) + "…"
	}
	return s
}
