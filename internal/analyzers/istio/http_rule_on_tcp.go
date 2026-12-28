package istio

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"github.com/nirvanagit/talam/internal/istiostate"
	"github.com/nirvanagit/talam/pkg/mesh"
)

// HTTPRuleOnTCP detects AuthorizationPolicy rules written with HTTP-only
// attributes (to.operation paths, methods or hosts; from.source
// requestPrincipals; when keys request.headers[...] and request.auth.*)
// that apply to sidecar workloads serving a port Istio treats as TCP (named
// or appProtocol tcp, tls, https, mongo, redis or mysql). A TCP filter chain
// can't evaluate HTTP attributes, and istiod builds such rules differently
// by action (pilot/pkg/security/authz/model):
//
//   - DENY: the HTTP-only values are dropped. When nothing else in the rule
//     still applies (no TCP-capable source or when condition, and no port
//     restriction that leaves the port out), the rule matches every
//     connection: every TCP connection to that port is refused, though the
//     rule meant to deny only some HTTP requests. Critical. When a source
//     or when condition survives (e.g. notNamespaces: [own namespace],
//     "deny /admin from outside"), every TCP connection matching it is
//     refused, which usually means every real client: Warning, with the
//     surviving conditions in the evidence. Istio's validation warns
//     ("will deny all traffic to TCP ports under its scope"), but only at
//     apply time.
//   - ALLOW: a rule with any HTTP-only attribute is skipped. When no other
//     ALLOW rule for the workload can match TCP on that port, every TCP
//     connection to it is refused. That is how an allow-list behaves, so
//     it may be intended. Warning.
//
// Clients see the connection closed right after it opens: curl reports
// "(52) Empty reply from server" or "(56) Recv failure: Connection reset by
// peer" depending on timing and protocol, and the server sidecar's access
// log shows rbac_access_denied_matched_policy on the TCP connection. HTTP
// ports keep working, which makes it look like an application problem.
//
// Ports Istio sniffs (unnamed or unrecognized names, and pod ports no
// Service declares) aren't reported, although non-HTTP traffic on them
// takes the TCP chain and is refused the same way: talam can't tell which
// protocol a sniffed port carries, and most carry HTTP, which the rule
// handles as intended. Naming the port (tcp-, postgres as tcp-postgres...)
// makes it visible here. Dry-run, AUDIT and CUSTOM policies, gateways and
// policies attached with targetRef are skipped.
type HTTPRuleOnTCP struct{}

func (HTTPRuleOnTCP) ID() string                { return "istio.authz.http-rule-on-tcp" }
func (HTTPRuleOnTCP) Backend() mesh.MeshBackend { return mesh.BackendIstio }
func (HTTPRuleOnTCP) Trigger() mesh.TriggerKind { return mesh.TriggerOnChange }

func (a HTTPRuleOnTCP) Analyze(_ context.Context, snap *mesh.MeshSnapshot) ([]mesh.Finding, error) {
	st, err := istioState(snap)
	if err != nil {
		return nil, err
	}
	var findings []mesh.Finding
	for _, ap := range st.AuthorizationPolicies {
		deny := ap.Action == "DENY"
		if !(deny || isAllow(ap)) || ap.DryRun || unresolvableScope(ap) {
			continue
		}
		rules := map[int]bool{}
		attrs := map[string]bool{}
		remaining := map[string]bool{}
		total := false
		ports := map[string]bool{}
		services := map[string]bool{}
		var pods []string
		for _, p := range snap.Core.Pods {
			if p.Phase != "Running" || p.Terminating || !hasProxy(p) || isGateway(p) || !covers(ap, p) {
				continue
			}
			hit := false
			for _, tp := range tcpPorts(&snap.Core, p) {
				for i, r := range ap.Rules {
					if len(r.HTTPOnly) == 0 || !permitsPort(r, tp.port) {
						continue
					}
					if !deny && tcpAllowed(st, p, tp.port) {
						continue // another ALLOW rule can still let TCP in
					}
					if deny {
						if left := surviving(r); len(left) > 0 {
							for _, c := range left {
								remaining[c] = true
							}
						} else {
							total = true
						}
					}
					hit = true
					rules[i] = true
					for _, at := range r.HTTPOnly {
						attrs[at] = true
					}
					for _, l := range tp.via {
						ports[l] = true
						services[strings.SplitN(l, " ", 2)[0]] = true
					}
				}
			}
			if hit {
				pods = append(pods, p.Namespace+"/"+p.Name)
			}
		}
		if len(pods) == 0 {
			continue
		}
		sev, effect, fix := mesh.SeverityCritical, "denies every TCP connection to these ports",
			"limit the rule to the HTTP ports with to.operation.ports, or put the TCP ports' conditions in a rule without HTTP-only attributes"
		if deny && !total {
			sev, effect = mesh.SeverityWarning, "denies every TCP connection to these ports that matches the rule's remaining conditions (remainingConditions)"
		}
		if !deny {
			sev, effect, fix = mesh.SeverityWarning, "allows no TCP connection to these ports (no ALLOW rule without HTTP-only attributes matches them)",
				"if TCP clients should get in, add an ALLOW rule without HTTP-only attributes for them (e.g. from.source.namespaces with to.operation.ports)"
		}
		ruleIdx := make([]int, 0, len(rules))
		for i := range rules {
			ruleIdx = append(ruleIdx, i)
		}
		sort.Ints(ruleIdx)
		related := []mesh.ResourceRef{}
		for _, s := range sortedKeys(services) {
			ns, name, _ := strings.Cut(s, "/")
			related = append(related, mesh.ResourceRef{Kind: "Service", Namespace: ns, Name: name})
		}
		findings = append(findings, mesh.Finding{
			AnalyzerID:  a.ID(),
			Severity:    sev,
			Resource:    mesh.ResourceRef{Kind: "AuthorizationPolicy", Namespace: ap.Namespace, Name: ap.Name},
			RelatedRefs: related,
			RawEvidence: map[string]any{
				"action": strings.ToUpper(orDefault(ap.Action, "ALLOW")), "effect": effect,
				"rules": ruleIdx, "httpOnlyAttributes": sortedKeys(attrs),
				"tcpPorts": sortedKeys(ports), "affectedPods": capped(pods), "affectedPodCount": len(pods),
				"remainingConditions": sortedKeys(remaining),
				"fix":                 fix, "resourceVersion": ap.ResourceVersion,
			},
			DetectedAt: snap.CollectedAt,
			Cluster:    snap.Cluster,
		})
	}
	return findings, nil
}

type tcpPort struct {
	port string
	via  []string // "ns/svc port->targetPort (PROTOCOL)"
}

// tcpPorts returns the pod ports that the Services selecting the pod
// declare with a protocol Istio serves over its TCP chain only. A pod port
// that any Service declares as HTTP, or leaves to sniffing, is left out.
func tcpPorts(core *mesh.CoreState, p mesh.Pod) []tcpPort {
	byPort := map[string]*tcpPort{}
	excluded := map[string]bool{}
	var order []string
	for _, svc := range core.Services {
		if svc.Namespace != p.Namespace || !labelsMatch(svc.Selector, p.Labels) {
			continue
		}
		for _, sp := range svc.Ports {
			port, ok := podPort(p, sp)
			if !ok || port == "" {
				continue
			}
			if !servedOverTCP(sp) {
				excluded[port] = true
				continue
			}
			if byPort[port] == nil {
				byPort[port] = &tcpPort{port: port}
				order = append(order, port)
			}
			byPort[port].via = append(byPort[port].via,
				fmt.Sprintf("%s/%s %d->%s (%s)", svc.Namespace, svc.Name, sp.Port, sp.TargetPort, istioProtocol(sp)))
		}
	}
	var out []tcpPort
	for _, port := range order {
		if !excluded[port] {
			out = append(out, *byPort[port])
		}
	}
	return out
}

// permitsPort reports whether the rule's TCP-capable port conditions let
// a connection to port through: when destination.port, and at least one
// to[] entry (or none at all).
func permitsPort(r istiostate.AuthzRule, port string) bool {
	if !r.WhenPort.Matches(port) {
		return false
	}
	if len(r.To) == 0 {
		return true
	}
	for _, t := range r.To {
		if t.Matches(port) {
			return true
		}
	}
	return false
}

// surviving returns the conditions a DENY rule still has on a TCP chain
// once its HTTP-only values are dropped, other than ports: the when keys
// that apply to TCP, and the source attributes when every from[] entry
// keeps some (one entry left with none matches every peer). Empty means
// the rule matches every connection.
func surviving(r istiostate.AuthzRule) []string {
	out := append([]string(nil), r.WhenTCP...)
	for i := range out {
		out[i] = "when " + out[i]
	}
	unconstrained := len(r.FromTCP) == 0
	for _, attrs := range r.FromTCP {
		unconstrained = unconstrained || len(attrs) == 0
	}
	if !unconstrained {
		for _, attrs := range r.FromTCP {
			out = append(out, attrs...)
		}
	}
	return out
}

// tcpAllowed reports whether some enforced ALLOW rule covering the pod
// survives on the TCP chain (has no HTTP-only attribute) and can match
// port.
func tcpAllowed(st *istiostate.State, p mesh.Pod, port string) bool {
	for _, ap := range st.AuthorizationPolicies {
		if !isAllow(ap) || ap.DryRun || unresolvableScope(ap) || !covers(ap, p) {
			continue
		}
		for _, r := range ap.Rules {
			if len(r.HTTPOnly) == 0 && permitsPort(r, port) {
				return true
			}
		}
	}
	return false
}

func isAllow(ap istiostate.AuthorizationPolicy) bool {
	return ap.Action == "" || strings.EqualFold(ap.Action, "ALLOW")
}

func orDefault(s, d string) string {
	if s == "" {
		return d
	}
	return s
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
