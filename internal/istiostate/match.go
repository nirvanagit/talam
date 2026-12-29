package istiostate

import "sort"

// MatchConditions summarizes a VirtualService route's match list: one entry
// per block, of which any may match, each listing the conditions that must
// all hold. It names the field, the key and the kind of comparison, such as
// "headers[x-canary] exact" or "uri prefix", but never the value compared
// with, which can be a credential or personal data. A block without
// conditions matches everything and is returned as an empty entry.
func MatchConditions(match []any) [][]string {
	var out [][]string
	for _, b := range match {
		block, ok := b.(map[string]any)
		if !ok {
			continue
		}
		conds := []string{}
		for field, v := range block {
			switch field {
			case "name", "statPrefix", "ignoreUriCase":
				// Not conditions.
			case "headers", "withoutHeaders", "queryParams", "sourceLabels":
				m, _ := v.(map[string]any)
				for key, cmp := range m {
					conds = append(conds, field+"["+key+"]"+comparison(cmp, field != "sourceLabels"))
				}
			default:
				conds = append(conds, field+comparison(v, false))
			}
		}
		sort.Strings(conds)
		out = append(out, conds)
	}
	return out
}

// comparison names how a StringMatch compares. An empty one on a header or
// query parameter only checks that it is there.
func comparison(v any, presence bool) string {
	m, _ := v.(map[string]any)
	for _, kind := range []string{"exact", "prefix", "regex"} {
		if _, ok := m[kind]; ok {
			return " " + kind
		}
	}
	if presence {
		return " present"
	}
	return ""
}
