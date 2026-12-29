package reach

import (
	"slices"
	"strings"

	"github.com/nirvanagit/talam/internal/istiostate"
	"github.com/nirvanagit/talam/pkg/mesh"
)

// caller is who the receiving proxy sees. Without mutual TLS it sees nobody.
type caller struct {
	namespace, serviceAccount string
	authenticated             bool
}

// match says whether a rule covers a caller's requests: all, some or none.
type match int

const (
	matchNone match = iota
	matchSome
	matchAll
)

// authorize works out what Istio's AuthorizationPolicies let a caller do on
// one port of a workload: CUSTOM, then DENY, then ALLOW, as Envoy evaluates
// them. policies are those that apply to the workload. overTCP is whether
// the port has no HTTP processing.
func authorize(policies []*istiostate.AuthorizationPolicy, c caller, port string, overTCP bool) mesh.Access {
	limited := "" // why only some requests pass
	allow := mesh.Access{Verdict: mesh.AccessBlocked}
	allows := 0
	for _, ap := range policies {
		best, attrs := matchNone, []string(nil)
		for i := range ap.Rules {
			if m, a := matchRule(&ap.Rules[i], ap, c, port, overTCP); m > best {
				best, attrs = m, a
			}
		}
		switch ap.Action {
		case "DENY":
			if best == matchAll {
				return mesh.Access{Verdict: mesh.AccessBlocked, Why: policyName(ap) + " denies it"}
			}
			if best == matchSome && limited == "" {
				limited = policyName(ap) + " denies some requests, by " + strings.Join(attrs, ", ")
			}
		case "CUSTOM":
			if best != matchNone && limited == "" {
				limited = policyName(ap) + " asks an external authorizer"
			}
		case "", "ALLOW":
			allows++
			switch {
			case best == matchAll && allow.Verdict != mesh.AccessOpen:
				allow = mesh.Access{Verdict: mesh.AccessOpen, Why: policyName(ap) + " allows it"}
			case best == matchSome && allow.Verdict == mesh.AccessBlocked:
				allow = mesh.Access{Verdict: mesh.AccessLimited, Why: policyName(ap) + " allows some requests, by " + strings.Join(attrs, ", ")}
			}
		}
	}
	switch {
	case allows == 0:
		allow = mesh.Access{Verdict: mesh.AccessOpen, Why: "no AuthorizationPolicy stops it"}
	case allow.Verdict == mesh.AccessBlocked:
		allow.Why = "no ALLOW policy covers this caller"
	}
	if allow.Verdict == mesh.AccessOpen && limited != "" {
		return mesh.Access{Verdict: mesh.AccessLimited, Why: limited}
	}
	return allow
}

func policyName(ap *istiostate.AuthorizationPolicy) string {
	return "AuthorizationPolicy " + ap.Namespace + "/" + ap.Name
}

// matchRule says how much of the caller's traffic to port a rule covers, and
// for matchSome which attributes decide the rest.
func matchRule(r *istiostate.AuthzRule, ap *istiostate.AuthorizationPolicy, c caller, port string, overTCP bool) (match, []string) {
	var attrs []string
	if len(r.HTTPOnly) > 0 {
		switch {
		case !overTCP:
			attrs = append(attrs, r.HTTPOnly...)
		case ap.Action == "" || ap.Action == "ALLOW":
			return matchNone, nil // istiod skips the rule on a TCP port
		}
		// A DENY rule on a TCP port loses its HTTP attributes instead.
	}
	if !r.WhenPort.Matches(port) {
		return matchNone, nil
	}
	if len(r.To) > 0 && !slices.ContainsFunc(r.To, func(p istiostate.PortCondition) bool { return p.Matches(port) }) {
		return matchNone, nil
	}
	attrs = append(attrs, prefixed("when ", r.WhenTCP)...)
	if len(r.From) > 0 {
		best, by := matchNone, []string(nil)
		for i := range r.From {
			if m, a := matchSource(&r.From[i], ap.Namespace, c); m > best {
				best, by = m, a
			}
		}
		if best == matchNone {
			return matchNone, nil
		}
		attrs = append(attrs, by...)
	}
	if len(attrs) > 0 {
		return matchSome, attrs
	}
	return matchAll, nil
}

func prefixed(p string, list []string) (out []string) {
	for _, s := range list {
		out = append(out, p+s)
	}
	return out
}

// matchSource checks one from[] entry: every field it sets must match.
func matchSource(s *istiostate.AuthzSource, policyNamespace string, c caller) (match, []string) {
	attrs := slices.Clone(s.Other)
	for _, f := range []struct {
		values []string
		not    bool
		match  func(string) match
	}{
		{s.Principals, false, c.principal},
		{s.NotPrincipals, true, c.principal},
		{s.Namespaces, false, c.inNamespace},
		{s.NotNamespaces, true, c.inNamespace},
		{s.ServiceAccounts, false, func(v string) match { return c.isServiceAccount(v, policyNamespace) }},
		{s.NotServiceAccounts, true, func(v string) match { return c.isServiceAccount(v, policyNamespace) }},
	} {
		if len(f.values) == 0 {
			continue
		}
		best := matchNone
		for _, v := range f.values {
			best = max(best, f.match(v))
		}
		if f.not {
			best = matchAll - best
		}
		switch best {
		case matchNone:
			return matchNone, nil
		case matchSome:
			attrs = append(attrs, "a trust domain talam can't check")
		}
	}
	if len(attrs) > 0 {
		return matchSome, attrs
	}
	return matchAll, nil
}

const defaultTrustDomain = "cluster.local"

// principal matches "<trust domain>/ns/<namespace>/sa/<account>". talam
// doesn't know the mesh's trust domain, so a policy naming another one than
// the default may or may not mean this caller.
func (c caller) principal(pattern string) match {
	if !c.authenticated {
		return matchNone
	}
	path := "/ns/" + c.namespace + "/sa/" + c.serviceAccount
	if wildcard(pattern, defaultTrustDomain+path) {
		return matchAll
	}
	if td, _, ok := strings.Cut(pattern, "/ns/"); ok && !strings.HasPrefix(td, "*") && td != defaultTrustDomain && wildcard(pattern, td+path) {
		return matchSome
	}
	return matchNone
}

func (c caller) inNamespace(pattern string) match {
	if c.authenticated && wildcard(pattern, c.namespace) {
		return matchAll
	}
	return matchNone
}

func (c caller) isServiceAccount(v, policyNamespace string) match {
	ns, sa, ok := strings.Cut(v, "/")
	if !ok {
		ns, sa = policyNamespace, v
	}
	if c.authenticated && ns == c.namespace && sa == c.serviceAccount {
		return matchAll
	}
	return matchNone
}

// wildcard matches as Istio does: exact, "prefix*", "*suffix" or "*", which
// needs a value to be there.
func wildcard(pattern, s string) bool {
	switch {
	case pattern == "*":
		return s != ""
	case strings.HasPrefix(pattern, "*"):
		return strings.HasSuffix(s, pattern[1:])
	case strings.HasSuffix(pattern, "*"):
		return strings.HasPrefix(s, pattern[:len(pattern)-1])
	}
	return s == pattern
}
