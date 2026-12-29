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
	if overTCP && len(r.HTTPOnly) > 0 && (ap.Action == "" || ap.Action == "ALLOW") {
		return matchNone, nil // istiod skips the rule on a TCP port
	}
	// A DENY rule on a TCP port loses its HTTP attributes instead.
	http := func(attrs []string) []string {
		if overTCP {
			return nil
		}
		return attrs
	}
	if !r.WhenPort.Matches(port) {
		return matchNone, nil
	}
	attrs := slices.Concat(http(r.WhenHTTPOnly), r.WhenOther)
	for i := range r.WhenSource {
		m, a := matchSource(&r.WhenSource[i], ap.Namespace, c)
		if m == matchNone {
			return matchNone, nil
		}
		attrs = append(attrs, a...)
	}
	// One to[] and one from[] entry must match, so the widest of each decides.
	if len(r.To) > 0 {
		best, by := matchNone, []string(nil)
		for i := range r.To {
			var a []string
			if i < len(r.ToHTTPOnly) {
				a = http(r.ToHTTPOnly[i])
			}
			if m := all(a); r.To[i].Matches(port) && m > best {
				best, by = m, a
			}
		}
		if best == matchNone {
			return matchNone, nil
		}
		attrs = append(attrs, by...)
	}
	if len(r.From) > 0 {
		best, by := matchNone, []string(nil)
		for i := range r.From {
			m, a := matchSource(&r.From[i], ap.Namespace, c)
			if h := http(r.From[i].HTTPOnly); m != matchNone && len(h) > 0 {
				m, a = matchSome, append(a, h...)
			}
			if m > best {
				best, by = m, a
			}
		}
		if best == matchNone {
			return matchNone, nil
		}
		attrs = append(attrs, by...)
	}
	attrs = unique(attrs)
	return all(attrs), attrs
}

// all is matchAll unless attributes of the request decide.
func all(attrs []string) match {
	if len(attrs) > 0 {
		return matchSome
	}
	return matchAll
}

func unique(list []string) (out []string) {
	for _, s := range list {
		if !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	return out
}

// matchSource checks one from[] entry: every field it sets must match.
func matchSource(s *istiostate.AuthzSource, policyNamespace string, c caller) (match, []string) {
	if s.NeedsIdentity && !c.authenticated {
		return matchNone, nil
	}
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
	return all(attrs), attrs
}

const defaultTrustDomain = "cluster.local"

// principal matches "<trust domain>/ns/<namespace>/sa/<account>". In a
// policy, "cluster.local" means the mesh's own trust domain whatever it is
// called. talam doesn't know that name, so a pattern that some other trust
// domain would make true may or may not mean this caller.
func (c caller) principal(pattern string) match {
	if !c.authenticated {
		return matchNone
	}
	path := "/ns/" + c.namespace + "/sa/" + c.serviceAccount
	if pattern == "*" {
		return matchAll
	}
	if suffix, ok := strings.CutPrefix(pattern, "*"); ok {
		if strings.HasSuffix(path, suffix) {
			return matchAll
		}
		if td, ok := strings.CutSuffix(suffix, path); ok && !strings.Contains(td, "/") {
			return matchSome
		}
		return matchNone
	}
	td, rest, slash := strings.Cut(pattern, "/")
	switch {
	case !slash:
		if strings.HasSuffix(td, "*") {
			return matchSome
		}
		return matchNone // no account in it
	case !wildcard("/"+rest, path):
		return matchNone
	case td == defaultTrustDomain:
		return matchAll
	}
	return matchSome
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
