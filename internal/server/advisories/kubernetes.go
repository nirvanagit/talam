package advisories

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/nirvanagit/talam/pkg/mesh"
)

// KubeCVE is one entry of Kubernetes' official CVE feed. The feed has no
// field for affected versions: people write them into the text, in a form
// that is mostly the same. talam reads the forms it knows and says so when it
// meets another one; it never guesses.
type KubeCVE struct {
	ID        string   `json:"id"`
	Issue     int      `json:"issue"` // in github.com/kubernetes/kubernetes
	Published string   `json:"published"`
	Summary   string   `json:"summary"`
	CVSS      *float64 `json:"cvss,omitempty"`
	// Ranges are the affected releases talam read.
	Ranges []KubeRange `json:"ranges,omitempty"`
	// Unclear are entries that describe affected releases in words, such as
	// "All versions of Kubernetes".
	Unclear []KubeEntry `json:"unclear,omitempty"`
	// Unreadable are entries in a form talam doesn't know.
	Unreadable []KubeEntry `json:"unreadable,omitempty"`
	// Other is set for a CVE only in software talam doesn't look for, such as
	// a client library or a storage driver.
	Other bool `json:"other,omitempty"`
}

// KubeRange is releases of one component that are affected.
type KubeRange struct {
	Component string `json:"component"`
	Range
	Text string `json:"text"`
}

// KubeEntry is an entry that wasn't read as a range.
type KubeEntry struct {
	Component string `json:"component"` // "" if the entry doesn't say
	Text      string `json:"text"`
	// Highest is the newest release it mentions. Later minor versions are
	// taken not to be affected.
	Highest *Version `json:"highest,omitempty"`
}

// componentAny is for entries that say only "Kubernetes".
const componentAny = "any"

func concerns(entry, component string) bool {
	return entry == component || entry == componentAny && component != mesh.ComponentIngressNginx
}

const verPattern = `[vV]?\d{1,4}\.\d{1,4}(?:\.(?:\d{1,4}|x))?`

var (
	entryRE     = regexp.MustCompile(`^(|.*?[\s:])(<=|>=|=<|=>|<|=)?\s*(` + verPattern + `)(?:\s*(?:-|–|to)\s*(` + verPattern + `))?$`)
	priorToRE   = regexp.MustCompile(`(?i)^all (.*?)\s*(?:versions|releases) prior to (` + verPattern + `)$`)
	allOfRE     = regexp.MustCompile(`(?i)^(?:this issue affects )?all (?:known )?(?:versions of )?(.+?)(?: versions)?(?: are affected)?\s*\.?$`)
	anywhereRE  = regexp.MustCompile(`(?i)\ball (?:known )?(?:kubernetes )?versions\b`)
	parensRE    = regexp.MustCompile(`\([^()]*\)`)
	fixRE       = regexp.MustCompile(`(?i)\b(?:fix|upgrad|patch|mitigat|resolved|safe)`)
	fixNoteRE   = regexp.MustCompile(`(?i)(?:,| -)\s*(?:resolved|fixed) .*$`)
	linkRE      = regexp.MustCompile(`\[([^\[\]]*)\]\([^()]*\)`)
	noiseRE     = regexp.MustCompile(`CVSS:\S+|https?://\S+|\b\d+(?:\.\d+){3}\b`) // also IP addresses
	mentionRE   = regexp.MustCompile(`\b[vV]?(\d{1,4}\.\d{1,4}\.(?:\d{1,4}|x))\b|\b[vV](\d{1,4}\.\d{1,4})\b`)
	bulletRE    = regexp.MustCompile(`^[-*]\s+`)
	affectedRE  = regexp.MustCompile(`(?i)^(?:affected|vulnerable|impacted) versions\b`)
	fixedRE     = regexp.MustCompile(`(?i)^fixed versions?\b`)
	otherHeadRE = regexp.MustCompile(`(?i)^(?:how (?:do|was|to)|mitigation|versions allowing|vulnerable config|detection|acknowledge|additional details)`)
	issueURLRE  = regexp.MustCompile(`^https://github\.com/kubernetes/kubernetes/issues/(\d{1,9})$`)
	kubeTagRE   = regexp.MustCompile(`^v?(\d{1,4}\.\d{1,4}\.\d{1,4})([-+].*)?$`)
	preRE       = regexp.MustCompile(`(?i)^-(?:alpha|beta|rc)(?:[^a-z]|$)`)

	ingressRE = regexp.MustCompile(`(?i)ingress[- ]nginx|nginx\.ingress`)
	controlRE = regexp.MustCompile(`(?i)\b(?:kube-)?api-?\s?servers?\b|\bkube-api\b|\b(?:kube-)?controller[- ]managers?\b|\b(?:kube-)?schedulers?\b`)
	nodeRE    = regexp.MustCompile(`(?i)\bkubelets?\b|\bkube-prox(?:y|ies)\b`)
	// cloudRE is a cloud provider's own component.
	cloudRE = regexp.MustCompile(`(?i)\bcloud[- ]controller[- ]managers?\b`)
	oursRE  = regexp.MustCompile(`(?i)\bkubelets?\b|\bkube-|ingress`)
	wordRE  = regexp.MustCompile(`[\pL\pN]`)
	// openRE is "this version and later". sinceRE is too, unless the text
	// also says where it ends.
	openRE  = regexp.MustCompile(`(?i)\d(?:\.x)?\+|\b(?:and|or) (?:(?:all|any) )?(?:later|newer|above|higher|up|onwards?|beyond|after|subsequent)\b|\bonwards?\b|>\s*[vV]?\d|(?:-|–|to|through|until|till)\s*(?:the )?(?:present|latest|current|now|today)\b`)
	sinceRE = regexp.MustCompile(`(?i)\b(?:since|from|starting|introduced|at least|after)\b`)
	untilRE = regexp.MustCompile(`(?i)\b(?:to|through|thru|until|till|before|prior|below|fixed)\b|<`)
	toolRE  = regexp.MustCompile(`(?i)\bkubectl\b|\bclient-go\b`)

	// fillerRE are the words that say nothing about whose versions an entry
	// lists. What is left of its text after these is the name.
	fillerRE = regexp.MustCompile(`(?i)[<>=]+|\b[vV]?\d+(?:\.[\dx]+)+\S*|(?:^|\s)(?:kubernetes|k8s\.io/kubernetes|k8s|clusters?|servers?|master|api|ga|at|nodes?|components?|control[- ]planes?|core|worker|unsupported|unpatched|eol|current|least|starting|introduced|onwards?|first|branch(?:es)?|upstream|versions?|releases?|supported|minor|patch|patches|all|any|every|known|these|the|of|in|on|with|running|and|or|to|through|thru|until|till|up|from|since|between|before|below|under|after|above|prior|than|older|earlier|newer|later|lower|higher|less|greater|equal|inclusive|including|only|also|both|is|are|affected|vulnerable|impacted|windows|linux|x)(?:[\s.:;,/&]+|$)`)
)

// maxNameWords is how long a name of other software may be. Longer text is a
// sentence.
const maxNameWords = 5

// newest is highest for an entry that couldn't be read: nil, for any version,
// if it says "and later".
func newest(entry, component string) *Version {
	if openRE.MatchString(entry) || sinceRE.MatchString(entry) && !untilRE.MatchString(entry) {
		return nil
	}
	return highest(entry, component)
}

// others returns the other software an entry names, "" if it may be about
// Kubernetes or ingress-nginx. An entry is left out only for a name.
func others(entry string) string {
	if mentioned(entry) != "" {
		return ""
	}
	for {
		next := strings.TrimSpace(fillerRE.ReplaceAllString(entry, " "))
		if next == entry {
			if !wordRE.MatchString(entry) {
				return "" // a dash or dots
			}
			return strings.Trim(entry, " .:;,/&-")
		}
		entry = next
	}
}

var kubeNames = map[string]string{
	"kubernetes": componentAny,
	"apiserver":  mesh.ComponentKubernetes, "api server": mesh.ComponentKubernetes, "kube-apiserver": mesh.ComponentKubernetes,
	"kube-controller-manager": mesh.ComponentKubernetes, "kube-scheduler": mesh.ComponentKubernetes,
	"kubelet": mesh.ComponentKubelet, "kube-proxy": mesh.ComponentKubelet, "kubelet/kube-proxy": mesh.ComponentKubelet,
	"ingress-nginx": mesh.ComponentIngressNginx, "ingress nginx": mesh.ComponentIngressNginx, "ingress-nginx controller": mesh.ComponentIngressNginx,
}

// kubeName returns the component a name means. ok is false for other
// software, such as "Kubernetes C# client".
func kubeName(name string) (component string, ok bool) {
	name = strings.ToLower(strings.Trim(name, " :"))
	name = strings.TrimSpace(strings.TrimSuffix(strings.TrimSuffix(name, "versions"), "version"))
	if c, ok := kubeNames[name]; ok {
		return c, true
	}
	c, ok := kubeNames[strings.TrimPrefix(name, "kubernetes ")]
	return c, ok
}

// mentioned returns the one component a text is about, "" if it names none.
func mentioned(s string) string {
	s = cloudRE.ReplaceAllString(s, "")
	control, node := controlRE.MatchString(s), nodeRE.MatchString(s)
	switch {
	case ingressRE.MatchString(s):
		return mesh.ComponentIngressNginx
	case control && node:
		return componentAny
	case control:
		return mesh.ComponentKubernetes
	case node:
		return mesh.ComponentKubelet
	}
	return ""
}

// foreign reports whether a text gives versions, none of which can be one of
// Kubernetes, such as "Linux <= 5.10". Every Kubernetes release is a 1.x.
func foreign(s string) bool {
	return !oursRE.MatchString(s) && highest(s, "") != nil && highest(s, componentAny) == nil
}

// cleanLine takes the Markdown off a line.
func cleanLine(s string) (_ string, bullet bool) {
	s = strings.TrimSpace(s)
	bullet = bulletRE.MatchString(s)
	s = bulletRE.ReplaceAllString(s, "")
	s = linkRE.ReplaceAllString(s, "$1")
	s = strings.NewReplacer("`", "", "*", "", `\`, "").Replace(s)
	return strings.TrimSpace(strings.Join(strings.Fields(s), " ")), bullet
}

// sections returns the lines under the headings for affected and fixed
// versions. found is false if there is no heading for affected ones.
func sections(text string) (affected, fixed []string, found bool) {
	into := (*[]string)(nil)
	for line := range strings.Lines(text) {
		raw := strings.TrimSpace(line)
		head, _ := cleanLine(strings.TrimLeft(raw, "# "))
		isHead := strings.HasPrefix(raw, "#") || strings.HasPrefix(raw, "**") && len(head) < 60
		switch {
		case head == "":
		case affectedRE.MatchString(head) && len(head) < 60 && (isHead || strings.HasSuffix(head, ":")):
			into, found = &affected, true
		case fixedRE.MatchString(head) && len(head) < 60 && (isHead || strings.HasSuffix(head, ":")):
			into = &fixed
		case isHead, otherHeadRE.MatchString(head):
			into = nil
		case into != nil:
			*into = append(*into, raw)
		}
	}
	return affected, fixed, found
}

// upperBound reads the end of a range: 1.12.x and 1.12 mean all of 1.12.
func upperBound(s string) (v Version, ok bool) {
	s = strings.TrimLeft(s, "vV")
	s, any := strings.CutSuffix(s, ".x")
	v, ok = parseVersion(s)
	if any || strings.Count(s, ".") == 1 {
		v.Patch = anyPatch
	}
	return v, ok
}

func lowerBound(s string) (Version, bool) {
	return parseVersion(strings.TrimSuffix(strings.TrimLeft(s, "vV"), ".x"))
}

func after(v Version) Version {
	if v.Patch == anyPatch {
		return Version{v.Major, v.Minor + 1, 0}
	}
	return Version{v.Major, v.Minor, v.Patch + 1}
}

// readEntry reads one entry, such as "kubelet v1.30.0 to v1.30.9" or
// "<= v1.29.12". openEnd is set for ">= v1.8.0".
func readEntry(s string) (name string, r Range, openEnd, ok bool) {
	if m := priorToRE.FindStringSubmatch(s); m != nil {
		next, ok := lowerBound(m[2])
		return strings.TrimSuffix(m[1], " versions"), Range{Next: next, OpenStart: true}, false, ok
	}
	m := entryRE.FindStringSubmatch(s)
	if m == nil {
		return "", r, false, false
	}
	name = m[1]
	from, ok1 := lowerBound(m[3])
	to, ok2 := upperBound(m[3])
	if m[4] != "" {
		if m[2] != "" && m[2] != "=" {
			return name, r, false, false // "< 1.2 - 1.3" makes no sense
		}
		to, ok2 = upperBound(m[4])
		if ok2 && from.compare(to) > 0 {
			return name, r, false, false
		}
	}
	if !ok1 || !ok2 {
		return name, r, false, false
	}
	switch m[2] {
	case "<=", "=<":
		return name, Range{To: to, Next: after(to), OpenStart: true}, false, true
	case "<":
		return name, Range{Next: from, OpenStart: true}, false, true
	case ">=", "=>":
		return name, Range{From: from}, true, true
	}
	return name, Range{From: from, To: to, Next: after(to)}, false, true
}

// splitEntries undoes "kubelet v1.37.0 - v1.37.3, v1.36.0 - v1.36.7": each
// part gets the name the first one has.
func splitEntries(s string) []string {
	parts := strings.Split(s, ",")
	if len(parts) == 1 {
		return parts
	}
	name := ""
	for i, p := range parts {
		p = strings.TrimSpace(p)
		m := entryRE.FindStringSubmatch(p)
		if m == nil {
			return []string{s} // prose
		}
		if m[1] != "" {
			name = m[1]
		} else {
			p = strings.TrimSpace(name + " " + p)
		}
		parts[i] = p
	}
	return parts
}

// highest returns the newest release a text mentions that component can have,
// nil if none. A Kubernetes component is never past 1.x, but its CVE may
// mention Windows 10.0.17763.
func highest(text, component string) *Version {
	var top *Version
	for _, m := range mentionRE.FindAllStringSubmatch(noiseRE.ReplaceAllString(text, " "), -1) {
		if v, ok := upperBound(m[1] + m[2]); ok && (component == "" || component == mesh.ComponentIngressNginx || v.Major == 1) && (top == nil || v.compare(*top) > 0) {
			top = &v
		}
	}
	return top
}

// parseKubeText fills in what a feed entry's text says is affected.
func (c *KubeCVE) parseKubeText(summary, text string) {
	text = strings.ReplaceAll(text, "\r\n", "\n")
	about := mentioned(summary)
	tool := about == "" && toolRE.MatchString(summary)
	affected, fixed, found := sections(text)
	if !found {
		if tool {
			c.Other = true
			return
		}
		e := KubeEntry{Component: about, Text: "The entry has no list of affected versions."}
		if e.Component == "" {
			e.Component = mentioned(text)
		}
		if e.Component == "" && (highest(text, componentAny) != nil || anywhereRE.MatchString(text)) {
			e.Component = componentAny // it gives versions, but not of what
		}
		e.Highest = highest(text, e.Component)
		for line := range strings.Lines(text) {
			if openRE.MatchString(line) && !fixRE.MatchString(line) && highest(line, e.Component) != nil {
				e.Highest = nil
				break
			}
		}
		if highest(text, e.Component) == nil || anywhereRE.MatchString(text) {
			e.Highest = nil
			c.Unclear = append(c.Unclear, e)
		} else {
			c.Unreadable = append(c.Unreadable, e)
		}
		return
	}
	// component returns who an entry with this name is about.
	component := func(name string) (string, bool) {
		if name = strings.ToLower(strings.Trim(name, " :")); name == "" || name == "versions" || name == "version" {
			if about == "" {
				return componentAny, !tool
			}
			return about, true
		}
		comp, ok := kubeName(name)
		return comp, ok && !(comp == componentAny && tool)
	}

	fixes := map[string][]Version{} // by component
	var prose, asides []string      // asides also has the bullets about other software
	other := false
	for _, raw := range affected {
		line, bullet := cleanLine(raw)
		text := shorten(line, maxDescription)
		if notes := strings.Join(parensRE.FindAllString(line, -1), " "); openRE.MatchString(notes) && !fixRE.MatchString(notes) {
			// "v1.35.0 (and later)" is not only 1.35.0.
			c.Unreadable = append(c.Unreadable, unreadable(line, text, about))
			continue
		}
		line = strings.TrimSpace(fixNoteRE.ReplaceAllString(parensRE.ReplaceAllString(line, ""), ""))
		for _, entry := range splitEntries(line) {
			if len(c.Ranges)+len(c.Unclear)+len(c.Unreadable) > maxListed {
				return // parseKubernetes refuses it
			}
			name, r, openEnd, ok := readEntry(entry)
			if ok {
				comp, known := component(name)
				switch {
				case !known && (tool || others(name) != "" || about == "" && !oursRE.MatchString(entry) && max(r.From.Major, r.Next.Major) != 1),
					about == "" && comp == componentAny && max(r.From.Major, r.Next.Major) > 1:
					other = true
				case !known:
					// Versions of something talam may look for, such as
					// "kubelet on Windows v1.37.0".
					c.Unreadable = append(c.Unreadable, unreadable(entry, text, about))
				case !openEnd:
					c.addRange(KubeRange{comp, r, shorten(entry, maxDescription)})
				default:
					// Affected until fixed: the fixed releases say up to where.
					if _, done := fixes[comp]; !done {
						fixes[comp] = fixedIn(fixed, comp, component)
					}
					for _, f := range fixes[comp] {
						c.addRange(KubeRange{comp, Range{Next: f, OpenStart: true}, text})
					}
					if len(fixes[comp]) == 0 {
						c.Unclear = append(c.Unclear, KubeEntry{Component: comp, Text: text})
					}
				}
				continue
			}
			if m := allOfRE.FindStringSubmatch(entry); m != nil {
				if comp, known := kubeName(m[1]); known {
					c.Unclear = append(c.Unclear, KubeEntry{Component: comp, Text: text})
					continue
				}
			}
			first, _, _ := strings.Cut(entry, " ")
			name = others(entry)
			versions := highest(entry, "") != nil
			_, known := component(first)
			switch {
			case tool, about == "" && foreign(entry) && bullet:
				other = true
			case known, name == "" && (bullet || versions), strings.ContainsAny(first, "<>="), mentionRE.MatchString(first):
				c.Unreadable = append(c.Unreadable, unreadable(entry, text, about))
			case bullet && len(strings.Fields(name)) <= maxNameWords:
				other = true
				asides = append(asides, text)
			default:
				prose, asides = append(prose, text), append(asides, text)
			}
		}
	}
	said := strings.Join(prose, " ")
	if len(c.Ranges)+len(c.Unclear)+len(c.Unreadable) > 0 {
		// A sentence beside the list matters if it is about newer releases.
		aside := strings.Join(asides, " ")
		for _, on := range []string{mesh.ComponentKubernetes, mesh.ComponentKubelet, mesh.ComponentIngressNginx} {
			if top := highest(aside, on); top != nil && c.olderThan(on, *top) {
				c.Unreadable = append(c.Unreadable, KubeEntry{Component: on, Text: shorten(aside, maxDescription), Highest: top})
			}
		}
		return
	}
	if tool || other && len(prose) == 0 && about == "" {
		c.Other = true
		return
	}
	// Only sentences, or nothing: a person has to read it.
	e := KubeEntry{Component: about, Text: "The entry has no list of affected versions."}
	if len(prose) > 0 {
		e.Text = shorten(said, maxDescription)
	}
	if e.Component == "" {
		e.Component = mentioned(said)
	}
	if e.Component == "" && highest(said, componentAny) != nil {
		e.Component = componentAny
	}
	if e.Component == "" {
		c.Unclear = append(c.Unclear, e)
		return
	}
	e.Highest = newest(strings.Join(affected, " "), e.Component)
	c.Unreadable = append(c.Unreadable, e)
}

// olderThan reports whether c lists releases of a component, all of them of
// older minor versions than v.
func (c KubeCVE) olderThan(component string, v Version) bool {
	about := false
	for _, r := range c.Ranges {
		if concerns(r.Component, component) {
			about = true
			if r.lastLine().compare(v.line()) >= 0 {
				return false
			}
		}
	}
	return about
}

// unreadable is an entry about a component talam looks for, or about nobody
// it names, in a form talam can't read.
func unreadable(entry, text, about string) KubeEntry {
	e := KubeEntry{Component: mentioned(entry), Text: text}
	if e.Component == "" {
		e.Component = about
	}
	if e.Component == "" {
		e.Component = componentAny
	}
	e.Highest = newest(entry, e.Component)
	return e
}

// addRange leaves out repeats: one issue can cover two CVEs, and list the
// versions of each. It stops after maxListed, which refuses the feed.
func (c *KubeCVE) addRange(r KubeRange) {
	if len(c.Ranges) <= maxListed && !slices.Contains(c.Ranges, r) {
		c.Ranges = append(c.Ranges, r)
	}
}

// fixedIn returns the fixed releases of a component.
func fixedIn(lines []string, comp string, component func(string) (string, bool)) []Version {
	var out []Version
	for _, raw := range lines {
		line, _ := cleanLine(raw)
		line = strings.TrimSpace(fixNoteRE.ReplaceAllString(parensRE.ReplaceAllString(line, ""), ""))
		m := entryRE.FindStringSubmatch(line)
		if m == nil || m[4] != "" {
			continue
		}
		if c, known := component(m[1]); !known || c != comp {
			continue
		}
		if v, ok := lowerBound(m[3]); ok {
			out = append(out, v)
		}
	}
	return out
}

// Match decides how c applies to one release of a component.
func (c KubeCVE) Match(component string, v Version) Match {
	var ranges []KubeRange
	for _, r := range c.Ranges {
		if concerns(r.Component, component) {
			ranges = append(ranges, r)
		}
	}
	if r := rangeOf(ranges, v); r != nil {
		return MatchAffected
	}
	for _, e := range c.Unreadable {
		if concerns(e.Component, component) && (e.Highest == nil || v.line().compare(e.Highest.line()) <= 0) {
			return MatchUnreadable
		}
	}
	if len(ranges) > 0 {
		// Nothing newer than what is listed is affected. Between and below,
		// silence says nothing: the project lists only supported releases.
		newest, listed := Version{}, false
		for _, r := range ranges {
			last := r.lastLine()
			if last.compare(newest) > 0 {
				newest = last
			}
			listed = listed || last == v.line() || !r.OpenStart && v.compare(r.From.line()) >= 0 && v.line().compare(last) <= 0
		}
		if !listed && v.line().compare(newest) < 0 {
			return MatchNotCovered
		}
	}
	for _, e := range c.Unclear {
		if concerns(e.Component, component) {
			return MatchUnclear
		}
	}
	return MatchNotListed
}

// lastLine is the minor version r ends in.
func (r Range) lastLine() Version {
	if r.Next.Patch == 0 && r.Next.Minor > 0 {
		return Version{r.Next.Major, r.Next.Minor - 1, 0}
	}
	return r.Next.line()
}

// rangeOf returns the range v is in, nil if none.
//
// "<= 1.36.4" and "<= 1.35.8" side by side mean 1.36.0 to 1.36.4 and 1.35.0
// to 1.35.8. Only the lowest one also means everything older:
//
//	1.33  1.34  1.35.0 … 1.35.8 │ 1.35.9    1.36.0 … 1.36.4 │ 1.36.5
//	◄───────── affected ────────┤ fixed     ├── affected ───┤ fixed
func rangeOf(ranges []KubeRange, v Version) *KubeRange {
	lowest := -1
	for i, r := range ranges {
		if lowest < 0 || r.lastLine().compare(ranges[lowest].lastLine()) < 0 {
			lowest = i
		}
	}
	for i, r := range ranges {
		switch {
		case r.OpenStart && r.To == (Version{}) && r.Next.Patch == 0 && fixedInLine(ranges, r.lastLine()):
			// "< 1.14.4, < 1.15.0": 1.14.4 has the fix, and 1.15 had it from
			// the start.
		case !r.OpenStart:
			if r.contains(v) {
				return &ranges[i]
			}
		case v.compare(r.Next) < 0 && (v.line() == r.lastLine() || r.lastLine() == ranges[lowest].lastLine()):
			return &ranges[i]
		}
	}
	return nil
}

// fixedInLine reports whether one of the ranges ends inside a minor version.
func fixedInLine(ranges []KubeRange, line Version) bool {
	return slices.ContainsFunc(ranges, func(r KubeRange) bool { return r.Next.Patch > 0 && r.Next.line() == line })
}

// KubeAssessment is how the published CVEs apply to one running version.
type KubeAssessment struct {
	Verdict Verdict
	Reason  string
	Version string
	// CVEs are those that list the version, newest first.
	CVEs           []KubeCVE
	WorstCVSS      *float64
	KnownExploited []string
	UpgradeTo      string
	// Unreadable are the CVEs that may list the version in a form talam
	// can't read.
	Unreadable []string
}

// parseKubeTag returns the release a version or image tag names. build is
// true if someone other than the Kubernetes project built it.
func parseKubeTag(tag string) (v Version, build bool, err error) {
	if tag == "" {
		return v, false, errors.New("the image has no version tag")
	}
	m := kubeTagRE.FindStringSubmatch(tag)
	if m == nil || preRE.MatchString(m[2]) {
		return v, false, errors.New("this isn't a release of the Kubernetes project")
	}
	v, _ = parseVersion(m[1])
	return v, m[2] != "", nil
}

// AssessKubernetes decides how the feed applies to one version of a
// component.
func (st State) AssessKubernetes(component, tag string) KubeAssessment {
	v, build, err := parseKubeTag(tag)
	if err != nil {
		return KubeAssessment{Verdict: VerdictUnknown, Reason: err.Error()}
	}
	a := KubeAssessment{Verdict: VerdictNotListed, Version: v.String()}
	if len(st.Kubernetes) == 0 {
		a.Verdict, a.Reason = VerdictUnknown, "Kubernetes' CVE feed hasn't been read yet"
		return a
	}
	all := st.NewestKubernetes()
	uncovered, unreadable, inWords := 0, st.KubernetesUnread, 0
	for _, c := range all {
		switch c.Match(component, v) {
		case MatchAffected:
			a.CVEs = append(a.CVEs, c)
			if c.CVSS != nil && (a.WorstCVSS == nil || *c.CVSS > *a.WorstCVSS) {
				a.WorstCVSS = c.CVSS
			}
			if _, ok := st.KEV[c.ID]; ok {
				a.KnownExploited = append(a.KnownExploited, c.ID)
			}
		case MatchNotCovered:
			uncovered++
		case MatchUnreadable:
			unreadable++
			a.Unreadable = append(a.Unreadable, c.ID)
		case MatchUnclear:
			inWords++
		}
	}
	switch {
	case build && len(a.CVEs) > 0:
		a.Reason = fmt.Sprintf("this is a provider's build of %s, which may already have the fixes; ask the provider", v)
	case unreadable > 0:
		a.Reason = fmt.Sprintf("%d CVE(s) give their affected versions in a form talam can't read, so they may include this one", unreadable)
	case uncovered > 0:
		a.Reason = "some CVEs list only other minor versions, so they don't say whether this one is affected"
	case inWords > 0:
		a.Reason = fmt.Sprintf("%d CVE(s) describe affected releases in words; check those yourself", inWords)
	}
	switch {
	case build && len(a.CVEs) > 0:
		a.Verdict = VerdictUnknown
	case len(a.CVEs) > 0:
		a.Verdict = VerdictAffected
	case uncovered+unreadable > 0:
		a.Verdict = VerdictUnknown
	}
	if len(a.CVEs)+uncovered > 0 && unreadable == 0 && !build {
		if up, ok := firstUnlistedKube(all, component, v); ok && up != v {
			a.UpgradeTo = up.String()
		}
	}
	return a
}

// firstUnlistedKube is FirstUnlisted for the feed.
func firstUnlistedKube(all []KubeCVE, component string, v Version) (Version, bool) {
	for again, n := true, 0; again; n++ {
		if n > 1000 {
			return v, false
		}
		again = false
		for _, c := range all {
			var ranges []KubeRange
			for _, r := range c.Ranges {
				if concerns(r.Component, component) {
					ranges = append(ranges, r)
				}
			}
			switch c.Match(component, v) {
			case MatchAffected:
				next := rangeOf(ranges, v).Next
				if next.compare(v) <= 0 {
					return v, false
				}
				v, again = next, true
			case MatchNotCovered:
				v, again = Version{v.Major, v.Minor + 1, 0}, true
			case MatchUnreadable:
				return v, false
			}
		}
	}
	return v, true
}

// NewestKubernetes returns the feed's CVEs, newest first.
func (st State) NewestKubernetes() []KubeCVE {
	out := make([]KubeCVE, 0, len(st.Kubernetes))
	for _, c := range st.Kubernetes {
		out = append(out, c)
	}
	slices.SortFunc(out, func(a, b KubeCVE) int {
		if n := strings.Compare(b.Published, a.Published); n != 0 {
			return n
		}
		return strings.Compare(b.ID, a.ID)
	})
	return out
}

// RulesOutKubernetes is RulesOut for Kubernetes software. A CVE that isn't in
// Kubernetes' feed isn't in its software.
func (st State) RulesOutKubernetes(component, tag, cve string) bool {
	if _, listed := st.KEV[cve]; !listed {
		return len(st.KEV) > 0
	}
	c, ok := st.Kubernetes[cve]
	if !ok {
		return true
	}
	v, _, err := parseKubeTag(tag)
	return err == nil && c.Match(component, v) == MatchNotListed
}

// MayRun reports whether a cluster can run a component c is about without
// its agent reporting it: every cluster has an API server and nodes, but the
// agent may not be allowed to read their versions.
func (c KubeCVE) MayRun(reported func(component string) bool) bool {
	for _, component := range []string{mesh.ComponentKubernetes, mesh.ComponentKubelet} {
		about := slices.ContainsFunc(c.Ranges, func(r KubeRange) bool { return concerns(r.Component, component) }) ||
			slices.ContainsFunc(slices.Concat(c.Unclear, c.Unreadable), func(e KubeEntry) bool { return concerns(e.Component, component) })
		if about && !reported(component) {
			return true
		}
	}
	return false
}

const (
	maxKubeCVEs = 5000
	maxKubeText = 256 << 10 // GitHub allows 64 KiB in an issue
)

// parseKubernetes reads the feed. unread is how many entries it couldn't
// identify.
func parseKubernetes(raw []byte) (out map[string]KubeCVE, unread int, _ error) {
	var feed struct {
		Items []struct {
			ID        string `json:"id"`
			URL       string `json:"url"`
			Published string `json:"date_published"`
			Summary   string `json:"summary"`
			Text      string `json:"content_text"`
		} `json:"items"`
	}
	if err := json.Unmarshal(raw, &feed); err != nil {
		return nil, 0, err
	}
	if len(feed.Items) > maxKubeCVEs {
		return nil, 0, fmt.Errorf("it lists more than %d CVEs", maxKubeCVEs)
	}
	out = map[string]KubeCVE{}
	for _, it := range feed.Items {
		id := strings.ToUpper(strings.TrimSpace(it.ID))
		if !cveRE.MatchString(id) {
			unread++
			continue
		}
		if len(it.Text) > maxKubeText {
			return nil, 0, fmt.Errorf("the text of %s is over %d bytes", id, maxKubeText)
		}
		c := KubeCVE{ID: id, Published: dateRE.FindString(it.Published), Summary: shorten(it.Summary, maxDescription), CVSS: cvssOf(it.Text)}
		if m := issueURLRE.FindStringSubmatch(it.URL); m != nil {
			fmt.Sscan(m[1], &c.Issue)
		}
		c.parseKubeText(it.Summary, it.Text)
		if len(c.Ranges)+len(c.Unclear)+len(c.Unreadable) > maxListed {
			return nil, 0, fmt.Errorf("%s lists more than %d releases", id, maxListed)
		}
		out[id] = c
	}
	if len(out) == 0 {
		return nil, 0, errors.New("the feed is empty")
	}
	return out, unread, nil
}
