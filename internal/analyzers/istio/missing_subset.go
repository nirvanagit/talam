package istio

import (
	"context"
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/nirvanagit/talam/internal/istiostate"
	"github.com/nirvanagit/talam/pkg/mesh"
)

// MissingSubset detects VirtualService routes to a subset that the
// DestinationRule in effect for that host doesn't define. Envoy has no
// cluster for the subset, so every request on the route fails with 503 and
// the NC ("cluster_not_found") response flag, while the Service and its pods
// look healthy.
//
// The rule in effect is chosen the way istiod does for each sidecar client
// in the VirtualService's namespace (see drselect.go): rules in the
// client's namespace first, then rules exported to it from the Service's
// namespace, then from the root namespace, honoring exportTo, the most
// specific host (exact, then the longest wildcard), istiod's merging of
// rules within a namespace, and workloadSelector, which makes a rule apply
// only to the clients it selects. So a subset-less rule in the client
// namespace that shadows the real one is caught, and so is one that only
// some clients get. With no sidecar clients in the namespace, it evaluates
// a client that no workloadSelector selects. For a VirtualService bound to
// gateways, the gateway pods its Gateways select are the clients, each in
// its own namespace (usually the root namespace, where istiod looks at the
// root's private rules first); sidecars count only when "mesh" is listed.
// It's the most common cause of Istio 503s after a rollout, typically from
// adding a subset to a route before (or without) adding it to the rule.
type MissingSubset struct{}

func (MissingSubset) ID() string                { return "istio.virtualservice.missing-subset" }
func (MissingSubset) Backend() mesh.MeshBackend { return mesh.BackendIstio }
func (MissingSubset) Trigger() mesh.TriggerKind { return mesh.TriggerOnChange }

func (a MissingSubset) Analyze(_ context.Context, snap *mesh.MeshSnapshot) ([]mesh.Finding, error) {
	st, err := istioState(snap)
	if err != nil {
		return nil, err
	}
	var findings []mesh.Finding
	ignored := ignoredForMesh(st)
	idx := buildDRIndexes(st)
	for i := range st.VirtualServices {
		vs := &st.VirtualServices[i]
		if ignored[vs] {
			continue // Istio doesn't apply it; host-conflict reports that
		}
		clients := vsClients(st, &snap.Core, vs)
		seen, broken, first := map[string]bool{}, map[string]bool{}, len(findings)
		for _, d := range vs.Destinations {
			if d.Subset == "" || seen[d.Host+"/"+d.Subset] {
				continue
			}
			seen[d.Host+"/"+d.Subset] = true
			svcNS := hostNamespace(st, &snap.Core, d.Host, vs.Namespace)
			host := resolvedHost(d.Host, vs.Namespace)
			var affected []string
			var losers []client
			var rules []istiostate.DestinationRule
			seenRule := map[*consolidatedRule]bool{}
			for _, c := range clients {
				rule := ruleFor(idx.rulesFor(c.namespace, svcNS, host), c.namespace, c.labels)
				if rule != nil && rule.subsets[d.Subset] {
					continue
				}
				affected = append(affected, c.name)
				losers = append(losers, c)
				if rule != nil && !seenRule[rule] {
					seenRule[rule] = true
					rules = append(rules, rule.rules...)
				}
			}
			if len(affected) == 0 {
				continue
			}
			broken[d.Host+"/"+d.Subset] = true
			hidden := otherRules(st, idx, rules, losers, svcNS, host, d.Subset)
			routes, others := routesTo(vs, func(x istiostate.Destination) bool { return x.Host == d.Host && x.Subset == d.Subset })
			related := make([]mesh.ResourceRef, 0, len(rules))
			for _, r := range rules {
				related = append(related, mesh.ResourceRef{Kind: "DestinationRule", Namespace: r.Namespace, Name: r.Name})
			}
			defined := slices.ContainsFunc(hidden, func(r map[string]any) bool { return r["definesSubset"].(bool) })
			why := fmt.Sprintf("no DestinationRule for host %q is in effect for these clients", d.Host)
			if len(rules) > 0 {
				why = fmt.Sprintf("the DestinationRule(s) in effect for host %q don't define subset %q", d.Host, d.Subset)
			}
			findings = append(findings, mesh.Finding{
				AnalyzerID:  a.ID(),
				Severity:    mesh.SeverityCritical,
				Resource:    mesh.ResourceRef{Kind: "VirtualService", Namespace: vs.Namespace, Name: vs.Name},
				RelatedRefs: related,
				RawEvidence: map[string]any{
					"host": d.Host, "subset": d.Subset, "reason": why,
					"routes": capped(routes), "routeCount": len(routes), "otherRoutes": others,
					"destinationRules": len(rules), "otherRulesForHost": capped(hidden), "otherRulesForHostCount": len(hidden),
					"subsetDefinedElsewhere": defined,
					"clientsWithThisRoute":   capped(affected), "clientsWithThisRouteCount": len(affected),
					"resourceVersion": vs.ResourceVersion,
				},
				DetectedAt: snap.CollectedAt,
				Cluster:    snap.Cluster,
			})
		}
		works := func(d istiostate.Destination) bool {
			return !broken[d.Host+"/"+d.Subset] && servesPort(&snap.Core, d, vs.Namespace)
		}
		for _, f := range findings[first:] {
			routes := f.RawEvidence["routes"].([]routeEvidence)
			for i := range routes {
				routes[i].Fallback = fallback(vs, routes[i].Path, works)
			}
		}
	}
	return findings, nil
}

// fallback returns the path of the route that takes the requests of the route
// at path if that one is removed: the next one without conditions. A route in
// between may take some of them, and talam doesn't collect match values, so
// "" is returned unless every route up to there works.
func fallback(vs *istiostate.VirtualService, path string, works func(istiostate.Destination) bool) string {
	protocol := path[:strings.LastIndex(path, "/")+1] // "/spec/http/"
	after := false
	for _, r := range vs.Routes {
		if !after || !strings.HasPrefix(r.Path, protocol) {
			after = after || r.Path == path
			continue
		}
		n := 0
		for _, d := range vs.Destinations {
			if d.Route != r.Path {
				continue
			}
			if !works(d) {
				return ""
			}
			n++
		}
		if n == 0 { // a redirect or a fixed response
			return ""
		}
		// An inner list without conditions, from "match: [{}]", takes everything.
		if len(r.Match) == 0 || slices.ContainsFunc(r.Match, func(block []string) bool { return len(block) == 0 }) {
			return r.Path
		}
	}
	return ""
}

// servesPort reports whether d is a Service in the cluster that has d's port.
// It is stricter than dangling-host, because a patch relies on it: Istio expands
// only names without a dot, and a ServiceEntry may not be visible here.
func servesPort(core *mesh.CoreState, d istiostate.Destination, vsNS string) bool {
	if strings.Contains(d.Host, ".") && !strings.HasSuffix(d.Host, ".svc.cluster.local") {
		return false
	}
	name, ns, ok := parseHost(d.Host, vsNS)
	if !ok {
		return false
	}
	svc := findService(core, name, ns)
	if svc == nil || svc.Type == "ExternalName" {
		return false
	}
	return d.Port == 0 || slices.ContainsFunc(svc.Ports, func(p mesh.ServicePort) bool { return int64(p.Port) == d.Port })
}

// routeEvidence says which requests a broken destination concerns, and where
// it is in the VirtualService, which a patch needs.
type routeEvidence struct {
	Path            string     `json:"path"`
	Match           [][]string `json:"match"`
	Destinations    int        `json:"destinationsInRoute"`
	DestinationPath string     `json:"destinationPath"`
	Weight          int64      `json:"weight,omitempty"`
	Fallback        string     `json:"fallbackRoute,omitempty"`
}

// routesTo returns vs's destinations that broken selects,
// each with its route, and how many routes have no such destination.
func routesTo(vs *istiostate.VirtualService, broken func(istiostate.Destination) bool) (hits []routeEvidence, others int) {
	hits = []routeEvidence{}
	for _, r := range vs.Routes {
		hit := false
		for _, d := range vs.Destinations {
			if d.Route != r.Path || !broken(d) {
				continue
			}
			hit = true
			match := r.Match
			if match == nil {
				match = [][]string{}
			}
			hits = append(hits, routeEvidence{Path: r.Path, Match: match, Destinations: r.Destinations, DestinationPath: d.Path, Weight: d.Weight})
		}
		if !hit {
			others++
		}
	}
	return hits, others
}

// hostNamespace returns the namespace that owns host, where Istio looks for
// its rules after the client's own: the Service's, or the ServiceEntry's. Of
// several ServiceEntries that vsNS sees, one with the exact host wins, then
// one in vsNS.
func hostNamespace(st *istiostate.State, core *mesh.CoreState, host, vsNS string) string {
	name, ns, ok := parseHost(host, vsNS)
	if ok && findService(core, name, ns) != nil {
		return ns
	}
	best := 0
	for _, se := range st.ServiceEntries {
		visible := len(se.ExportTo) == 0 || se.Namespace == vsNS
		for _, to := range se.ExportTo {
			visible = visible || to == "*" || to == vsNS
		}
		if !visible {
			continue
		}
		for _, h := range se.Hosts {
			score := 0
			if strings.EqualFold(h, host) {
				score = 3
			} else if strings.HasPrefix(h, "*") && strings.HasSuffix(strings.ToLower(host), strings.ToLower(h[1:])) {
				score = 1
			}
			if score > 0 && se.Namespace == vsNS {
				score++
			}
			if score > best {
				best, ns = score, se.Namespace
			}
		}
	}
	return ns
}

// otherRules returns the DestinationRules that match host but aren't in
// effect, with what limits who uses them. They tell a subset that nobody
// defined from one whose rule these clients don't get, and may include the
// rule that gets in its way.
func otherRules(st *istiostate.State, idx drIndexes, inEffect []istiostate.DestinationRule, clients []client, serviceNS, host, subset string) []map[string]any {
	lookedUp := map[string]bool{serviceNS: true, istiostate.DefaultRootNamespace: true}
	for _, c := range clients {
		lookedUp[c.namespace] = true
	}
	used := map[string]bool{}
	for _, r := range inEffect {
		used[r.Namespace+"/"+r.Name] = true
	}
	out := []map[string]any{}
	for _, dr := range st.DestinationRules {
		h := resolvedHost(dr.Host, dr.Namespace)
		matches := h == host || strings.HasPrefix(h, "*") && strings.HasSuffix(host, h[1:])
		if !matches || used[dr.Namespace+"/"+dr.Name] {
			continue
		}
		defines := false
		for _, s := range dr.Subsets {
			defines = defines || s.Name == subset
		}
		if !defines && !lookedUp[dr.Namespace] {
			continue // it can neither serve these clients nor get in the way
		}
		rule := map[string]any{
			"destinationRule": dr.Namespace + "/" + dr.Name, "host": dr.Host,
			"definesSubset": defines, "namespaceIsLookedUp": lookedUp[dr.Namespace],
			"whyNotUsed": whyNotUsed(idx, dr, clients, serviceNS, host),
		}
		if len(dr.ExportTo) > 0 {
			rule["exportTo"] = dr.ExportTo
		}
		if len(dr.WorkloadSelector) > 0 {
			rule["workloadSelector"] = dr.WorkloadSelector
		}
		out = append(out, rule)
	}
	// If the list is cut, rules that Istio looks at matter most, then those
	// that define the subset.
	rank := func(r map[string]any) (n int) {
		if r["namespaceIsLookedUp"].(bool) {
			n += 2
		}
		if r["definesSubset"].(bool) {
			n++
		}
		return n
	}
	sort.SliceStable(out, func(i, j int) bool { return rank(out[i]) > rank(out[j]) })
	return out
}

// whyNotUsed says why the clients don't get dr, which matches host. The LLM
// guessed this wrong when it had only the settings. If the reason isn't the
// same for all clients, each one names a client it holds for.
func whyNotUsed(idx drIndexes, dr istiostate.DestinationRule, clients []client, serviceNS, host string) []string {
	var reasons, out []string
	for _, c := range clients {
		why := whyNotUsedBy(idx, dr, c, serviceNS, host)
		if len(appendNew(reasons, why)) > len(reasons) {
			reasons = append(reasons, why)
			out = append(out, "for "+c.name+": "+why)
		}
	}
	if len(reasons) == 1 {
		return reasons
	}
	return out
}

func whyNotUsedBy(idx drIndexes, dr istiostate.DestinationRule, c client, serviceNS, host string) string {
	holds := func(r *consolidatedRule) bool {
		for _, x := range r.rules {
			if x.Namespace == dr.Namespace && x.Name == dr.Name {
				return true
			}
		}
		return false
	}
	anyHolds := func(list []*consolidatedRule) bool { return slices.ContainsFunc(list, holds) }
	// step is where in Istio's lookup a rule is found, as in rulesFor.
	const root = istiostate.DefaultRootNamespace
	private := len(dr.WorkloadSelector) > 0 || len(dr.ExportTo) == 1 && (dr.ExportTo[0] == "." || dr.ExportTo[0] == dr.Namespace)
	step := func(ns string, private bool) int {
		switch {
		case ns == c.namespace && (ns != root || private):
			return 0
		case ns == serviceNS:
			return 1
		case ns == root:
			return 2
		}
		return 3
	}

	found := idx.rulesFor(c.namespace, serviceNS, host)
	if anyHolds(found) {
		if used := ruleFor(found, c.namespace, c.labels); used != nil {
			if holds(used) {
				return "it is used, but has no such subset"
			}
			why := ruleNames(used) + " is used instead"
			if !selects(dr.WorkloadSelector, c.labels) {
				why = "its workloadSelector doesn't select the client; " + why
			}
			return why
		}
		return "it applies only to pods that a workloadSelector selects, and the client isn't one, but it still hides rules that Istio would look at later"
	}

	hidden, foundStep := "", 3
	if len(found) > 0 {
		first := found[0].rules[0]
		hidden = ruleNames(found...)
		foundStep = 2
		switch {
		case first.Namespace == c.namespace && (c.namespace != root || idx.rootLocal.lookup(host) != nil):
			foundStep = 0
		case first.Namespace == serviceNS:
			foundStep = 1
		}
	}
	mine := step(dr.Namespace, private)
	exported := len(dr.WorkloadSelector) > 0 && dr.Namespace == c.namespace || len(dr.WorkloadSelector) == 0 && len(dr.ExportTo) == 0
	named := len(dr.ExportTo) == 0 // exported to the client other than by "."
	if len(dr.WorkloadSelector) == 0 {
		for _, to := range dr.ExportTo {
			named = named || to == "*" || to == c.namespace
			exported = exported || to == "*" || to == c.namespace || to == "." && dr.Namespace == c.namespace
		}
	}
	why := ""
	switch {
	case mine == 3:
		return "Istio never looks in its namespace for this client and host"
	case !exported && len(dr.WorkloadSelector) > 0:
		why = "a rule with a workloadSelector only applies in its own namespace"
	case dr.Namespace == root && c.namespace == root && !private && !named && slices.Contains(dr.ExportTo, "."):
		why = "its exportTo has \".\" next to other namespaces, which doesn't make it visible to clients in " + root + "; it must name " + root
	case !exported:
		why = "not exported to the client's namespace " + c.namespace
	default:
		// A more specific host in its own namespace hides it, even if the
		// client doesn't see that rule.
		own := idx.exported[dr.Namespace].lookup(host)
		if mine == 0 {
			own = idx.namespaceLocal[dr.Namespace].lookup(host)
			if dr.Namespace == root {
				own = idx.rootLocal.lookup(host)
			}
		}
		if len(own) > 0 && !anyHolds(own) {
			why = "hidden by " + ruleNames(own...) + ", which has a more specific host"
			if foundStep == mine {
				return why
			}
		}
	}
	switch {
	case hidden == "" || foundStep >= mine:
		if why == "" {
			why = "not found by Istio's lookup"
		}
		return why
	case why == "":
		return "hidden by " + hidden + ", which Istio finds first"
	}
	return why + "; also hidden by " + hidden + ", which Istio finds first"
}

func ruleNames(list ...*consolidatedRule) string {
	var names []string
	for _, r := range list {
		for _, x := range r.rules {
			names = appendNew(names, x.Namespace+"/"+x.Name)
		}
	}
	return strings.Join(names, ", ")
}

type client struct {
	name      string
	namespace string
	labels    map[string]string
}

// vsClients returns the proxies that apply a VirtualService's routes: the
// sidecars in its namespace when it's bound to the mesh (no gateways, or
// "mesh" listed), and the pods selected by each Gateway it names.
func vsClients(st *istiostate.State, core *mesh.CoreState, vs *istiostate.VirtualService) []client {
	var out []client
	sidecars := len(vs.Gateways) == 0
	for _, g := range vs.Gateways {
		if g == "mesh" {
			sidecars = true
			continue
		}
		ns, name, ok := strings.Cut(g, "/")
		if !ok {
			ns, name = vs.Namespace, g
		}
		for _, gw := range st.Gateways {
			if gw.Namespace != ns || gw.Name != name {
				continue
			}
			for _, p := range core.Pods {
				if p.Phase == "Running" && !p.Terminating && labelsMatch(gw.Selector, p.Labels) {
					out = append(out, client{name: p.Namespace + "/" + p.Name, namespace: p.Namespace, labels: p.Labels})
				}
			}
		}
	}
	if sidecars {
		out = append(out, sidecarClients(core, vs.Namespace)...)
	}
	return out
}

// sidecarClients returns the running pods with a sidecar in ns, or, when
// there are none, a stand-in for any client that no workloadSelector
// selects.
func sidecarClients(core *mesh.CoreState, ns string) []client {
	var out []client
	for _, p := range sidecarPods(core, ns) {
		out = append(out, client{name: p.Namespace + "/" + p.Name, namespace: ns, labels: p.Labels})
	}
	if len(out) == 0 {
		out = append(out, client{name: "any sidecar in namespace " + ns, namespace: ns})
	}
	return out
}

// sidecarPods returns the running, non-gateway pods with a sidecar in ns:
// the clients whose outbound config istiod builds for that namespace.
func sidecarPods(core *mesh.CoreState, ns string) []mesh.Pod {
	var out []mesh.Pod
	for _, p := range core.Pods {
		if p.Namespace == ns && p.Phase == "Running" && !p.Terminating && hasProxy(p) && !isGateway(p) {
			out = append(out, p)
		}
	}
	return out
}

// capped keeps evidence lists short: the first ten entries.
func capped[T any](list []T) []T {
	if len(list) > 10 {
		return list[:10]
	}
	return list
}
