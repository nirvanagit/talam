package advisories

import (
	"math"
	"regexp"
	"strings"
)

var cvssRE = regexp.MustCompile(`CVSS:3\.[01](?:/[A-Z]{1,3}:[A-Z]){8,}`)

// cvssOf returns the base score of the first CVSS 3 vector in a text, nil if
// there is none. It is worked out from the vector, because the feed's
// authors write the number in many ways, or leave it out.
// https://www.first.org/cvss/v3.1/specification-document (section 7.1)
func cvssOf(text string) *float64 {
	m := map[string]string{}
	for _, f := range strings.Split(cvssRE.FindString(text), "/") {
		k, v, _ := strings.Cut(f, ":")
		m[k] = v
	}
	changed := m["S"] == "C"
	pr := map[string]float64{"N": 0.85, "L": 0.62, "H": 0.27}
	if changed {
		pr = map[string]float64{"N": 0.85, "L": 0.68, "H": 0.5}
	}
	impact := map[string]float64{"H": 0.56, "L": 0.22, "N": 0}
	weights := []struct {
		metric string
		values map[string]float64
	}{
		{"AV", map[string]float64{"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}}, {"AC", map[string]float64{"L": 0.77, "H": 0.44}},
		{"PR", pr}, {"UI", map[string]float64{"N": 0.85, "R": 0.62}}, {"C", impact}, {"I", impact}, {"A", impact},
	}
	w := map[string]float64{}
	for _, x := range weights {
		v, ok := x.values[m[x.metric]]
		if !ok {
			return nil
		}
		w[x.metric] = v
	}
	if !changed && m["S"] != "U" {
		return nil
	}
	iss := 1 - (1-w["C"])*(1-w["I"])*(1-w["A"])
	imp := 6.42 * iss
	if changed {
		imp = 7.52*(iss-0.029) - 3.25*math.Pow(iss-0.02, 15)
	}
	score := 0.0
	if imp > 0 {
		score = imp + 8.22*w["AV"]*w["AC"]*w["PR"]*w["UI"]
		if changed {
			score *= 1.08
		}
		// Round up to one decimal, as the specification does it.
		if n := int(math.Round(min(score, 10) * 100000)); n%10000 == 0 {
			score = float64(n) / 100000
		} else {
			score = float64(n/10000+1) / 10
		}
	}
	return &score
}
