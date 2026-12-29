package istio

import (
	"testing"

	"github.com/nirvanagit/talam/internal/istiostate"
)

// A patch may remove a broken route only if its requests then go somewhere
// that works, and only if no DestinationRule defines the subset.
func TestMissingSubsetFallbackRoute(t *testing.T) {
	const host = "httpbin.demo.svc.cluster.local"
	dest := func(host, subset, route string) istiostate.Destination {
		return istiostate.Destination{Host: host, Subset: subset, Route: route, Path: route + "/route/0"}
	}
	canary := istiostate.Route{Path: "/spec/http/0", Match: [][]string{{"headers[x-canary] exact"}}, Destinations: 1}
	header := istiostate.Route{Path: "/spec/http/1", Match: [][]string{{"headers[x] exact"}}, Destinations: 1}
	all := istiostate.Route{Path: "/spec/http/1", Destinations: 1}

	for name, c := range map[string]struct {
		routes  []istiostate.Route
		dests   []istiostate.Destination
		rules   []istiostate.DestinationRule
		want    string
		defined bool
	}{
		"a working catch-all": {routes: []istiostate.Route{canary, all},
			dests: []istiostate.Destination{dest(host, "", all.Path)}, want: all.Path},
		"no later route": {routes: []istiostate.Route{canary}},
		"a later route with a match": {routes: []istiostate.Route{canary, header},
			dests: []istiostate.Destination{dest(host, "", header.Path)}},
		"the catch-all's subset is missing too": {routes: []istiostate.Route{canary, all},
			dests: []istiostate.Destination{dest(host, "v8", all.Path)}},
		"the catch-all's host doesn't exist": {routes: []istiostate.Route{canary, all},
			dests: []istiostate.Destination{dest("gone.demo.svc.cluster.local", "", all.Path)}},
		"the catch-all is a redirect": {routes: []istiostate.Route{canary, {Path: all.Path}}},
		"the catch-all is for tcp": {routes: []istiostate.Route{canary, {Path: "/spec/tcp/0", Destinations: 1}},
			dests: []istiostate.Destination{dest(host, "", "/spec/tcp/0")}},
		"defined where Istio doesn't look": {routes: []istiostate.Route{canary},
			rules:   []istiostate.DestinationRule{{Namespace: "third", Name: "never", Host: host, Subsets: []istiostate.Subset{{Name: "v9"}}}},
			defined: true},
	} {
		t.Run(name, func(t *testing.T) {
			s := fixture()
			st := stateOf(s)
			st.DestinationRules = c.rules
			st.VirtualServices = []istiostate.VirtualService{{Namespace: "web", Name: "to-httpbin", Hosts: []string{host},
				Destinations: append([]istiostate.Destination{dest(host, "v9", canary.Path)}, c.dests...), Routes: c.routes}}
			ev := run(t, MissingSubset{}, s)[0].RawEvidence
			if got := ev["routes"].([]routeEvidence)[0].Fallback; got != c.want {
				t.Errorf("fallbackRoute = %q, want %q", got, c.want)
			}
			if ev["subsetDefinedElsewhere"] != c.defined {
				t.Errorf("subsetDefinedElsewhere = %v, want %v", ev["subsetDefinedElsewhere"], c.defined)
			}
		})
	}
}
