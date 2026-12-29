// Package advisories keeps talam-server's copy of published mesh
// vulnerabilities and decides which running versions they affect (ADR-0013).
//
// Everything here is plain code: no LLM decides whether a version is
// affected, and no source is told which versions run. What the sources
// publish is untrusted text; only the fields parsed here are kept.
package advisories

import (
	"cmp"
	"fmt"
	"math"
	"regexp"
	"strconv"
	"strings"
)

// Version is an Istio release.
type Version struct{ Major, Minor, Patch int }

func (v Version) String() string { return fmt.Sprintf("%d.%d.%d", v.Major, v.Minor, v.Patch) }

func (v Version) compare(o Version) int {
	return cmp.Or(cmp.Compare(v.Major, o.Major), cmp.Compare(v.Minor, o.Minor), cmp.Compare(v.Patch, o.Patch))
}

// line is the version's minor release, e.g. 1.30.0 for 1.30.3.
func (v Version) line() Version { return Version{v.Major, v.Minor, 0} }

const anyPatch = math.MaxInt32

var (
	// Istio's own release images. "-distroless" and "-debug" are variants of
	// the same release.
	releaseTagRE = regexp.MustCompile(`^v?(\d{1,4}\.\d{1,4}\.\d{1,4})(?:-(?:distroless|debug))?$`)
	versionRE    = regexp.MustCompile(`^(\d{1,4})\.(\d{1,4})(?:\.(\d{1,4}))?$`)
	toRE         = regexp.MustCompile(`(?i)^(\S+) to (\S+)$`)
	priorRE      = regexp.MustCompile(`(?i)^all releases prior to (\S+)$`)
	// What Istio has used to describe affected releases without a range.
	andLaterRE   = regexp.MustCompile(`(?i)^all releases \S+ and later$`)
	hasVersionRE = regexp.MustCompile(`\d+\.\d+`)
	allPatchRE   = regexp.MustCompile(`(?i)^all (\S+) patch releases$`)
)

// ParseTag returns the Istio release an image tag names. A tag that isn't
// exactly one of Istio's own releases is refused: a vendor's build may have
// a fix the release doesn't, and a development build may lack one.
func ParseTag(tag string) (Version, error) {
	if tag == "" {
		return Version{}, fmt.Errorf("the image has no version tag")
	}
	m := releaseTagRE.FindStringSubmatch(tag)
	if m == nil {
		return Version{}, fmt.Errorf("the image tag isn't an Istio release; ask whoever builds the image")
	}
	v, _ := parseVersion(m[1])
	return v, nil
}

// parseVersion reads "1.30.3" or "1.30", which means 1.30.0.
func parseVersion(s string) (Version, bool) {
	m := versionRE.FindStringSubmatch(s)
	if m == nil {
		return Version{}, false
	}
	var v Version
	v.Major, _ = strconv.Atoi(m[1])
	v.Minor, _ = strconv.Atoi(m[2])
	if m[3] != "" {
		v.Patch, _ = strconv.Atoi(m[3])
	}
	return v, true
}

// Range is an inclusive range of affected releases.
type Range struct {
	From Version `json:"from"`
	To   Version `json:"to"`
	// Next is the first release after the range.
	Next Version `json:"next"`
	// OpenStart is set for "all releases prior to".
	OpenStart bool `json:"openStart,omitempty"`
}

func (r Range) contains(v Version) bool { return v.compare(r.From) >= 0 && v.compare(r.Next) < 0 }

// parseRange reads one entry of a bulletin's "releases". ok is false for
// text that isn't a range of versions, such as "All releases 1.6 and later":
// whether those apply depends on more than the version.
func parseRange(s string) (r Range, ok bool) {
	s = strings.Join(strings.Fields(s), " ")
	if m := toRE.FindStringSubmatch(s); m != nil {
		from, ok1 := parseVersion(m[1])
		to, ok2 := parseVersion(m[2])
		if !ok1 || !ok2 || from.line() != to.line() || from.compare(to) > 0 {
			return r, false
		}
		return Range{From: from, To: to, Next: Version{to.Major, to.Minor, to.Patch + 1}}, true
	}
	if m := priorRE.FindStringSubmatch(s); m != nil {
		next, ok := parseVersion(m[1])
		return Range{Next: next, OpenStart: true}, ok
	}
	if m := allPatchRE.FindStringSubmatch(s); m != nil {
		v, ok := parseVersion(m[1])
		return Range{From: v.line(), To: Version{v.Major, v.Minor, anyPatch}, Next: Version{v.Major, v.Minor + 1, 0}}, ok
	}
	v, ok := parseVersion(s)
	return Range{From: v, To: v, Next: Version{v.Major, v.Minor, v.Patch + 1}}, ok
}
