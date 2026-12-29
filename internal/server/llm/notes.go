package llm

import (
	"strings"

	"github.com/nirvanagit/talam/pkg/api"
)

// notes states, per analyzer, how Istio behaves for what it reports and how
// to read its evidence. They go into the system prompt, not the evidence:
// they are talam's own words and may be relied on, while the evidence is
// data from a cluster. An analyzer whose findings a model could misread gets
// an entry here; check a change with cmd/talam-eval.
var notes = map[string]string{
	"istio.virtualservice.missing-subset": `Envoy has no cluster for a subset that the DestinationRule in effect doesn't
define. A request sent to it fails at once with 503 and the response flag NC
(cluster_not_found) and never reaches a pod. That is not "no healthy upstream"
(UH), which means that a cluster exists but has no ready pod.
Only requests that take one of "routes" fail. In "match", any one inner list
must hold in full; an empty "match" takes every request that no earlier route
took. If a route has several destinations, only the share sent to this one
fails. This finding doesn't affect "otherRoutes".
"clientsWithThisRoute" are proxies that have this route in their config. It
isn't evidence that they sent a request that takes it.
"otherRulesForHost" are DestinationRules for the host that these clients don't
get. Istio looks for rules in the client's namespace first, then in the
Service's, then in the root namespace, and stops at the first one that has any
for the host. A rule there hides the others, even if its workloadSelector doesn't
select the client. "exportTo" limits which namespaces see a rule ("." is its
own). If a rule with "definesSubset" true is listed, the VirtualService is
right and the fix is in a DestinationRule: export the rule to these clients, or
change the rule that hides it. A patch to the VirtualService would only hide the
problem.
To take a broken destination out, remove its route ("path") if it is the only
destination there. Never leave a VirtualService without routes.`,

	"istio.virtualservice.dangling-host": `The destination host is in neither the Service nor the ServiceEntry registry, so
requests sent to it fail with 503. Only requests that take one of "routes" fail.
In "match", any one inner list must hold in full; an empty "match" takes every
request that no earlier route took. This finding doesn't affect "otherRoutes".`,

	"istio.virtualservice.host-conflict": `For traffic from sidecars, Istio applies one VirtualService per host here: the one
in "appliedVirtualService". It ignores the reported one for that host, without
an error, so its routes, faults, retries and timeouts have no effect. Requests
don't fail because of this; they follow the applied VirtualService.`,

	"istio.authz.deny-all-shadow": `Istio checks DENY policies before ALLOW policies. A request that matches a DENY
rule is refused, and no ALLOW policy can change that, however narrow it is:
AuthorizationPolicies have no priority. HTTP requests get 403 "RBAC: access
denied"; TCP connections are closed.
A rule without conditions, written {}, matches every request. That is not the
same as a DENY policy with no rules, which matches nothing.
"rulesWithoutConditions" are the indexes of such rules in spec.rules. While one
is there, every request to every pod in the policy's scope is refused. Without a
selector the scope is the policy's namespace, or the whole mesh if "meshWide".`,

	"istio.authz.http-rule-on-tcp": `Istio can't check HTTP attributes on a port it treats as TCP. It drops them from a
DENY rule, which then matches more than intended, and skips an ALLOW rule that
has any. Clients see the TCP connection close right after it opens, not a 403.
HTTP ports of the same workload behave as the rule intends.`,

	"istio.peerauth.mtls-mismatch": `A sidecar in STRICT mode accepts only Istio mTLS. A client that this
DestinationRule makes send anything else has its connection reset and sees 503
"upstream connect error or disconnect/reset before headers". Only clients that
use this DestinationRule are affected. Istio picks mTLS by itself when a rule
sets no TLS mode, so removing the setting works as well as ISTIO_MUTUAL.`,

	"istio.destinationrule.orphaned-subset": `The subset is defined but selects no pod. A request routed to it gets 503 "no
healthy upstream" (UH). The evidence doesn't say whether any VirtualService
routes to it; if none does, no traffic is affected.`,

	"istio.service.no-ready-endpoints": `The pods exist but none is ready, so Envoy has no healthy endpoint and requests
get 503 "no healthy upstream" (UH). If "subsets" is given, only requests routed to
those subsets fail. The Istio config is not the cause. The evidence doesn't say
why the pods aren't ready; that needs the pods' events, logs and probes.`,

	"istio.gateway.unbound-selector": `No pod matches the Gateway's selector, so no proxy serves its ports and hosts.
Other Gateways aren't affected.`,

	"istio.sidecar.injection-skew": `Istio adds a sidecar only when a pod is created, so labeling a namespace changes
nothing for pods that already run. They work, but outside the mesh: they don't
enforce AuthorizationPolicies or mTLS, and STRICT workloads refuse their
requests. The evidence doesn't show that any request is failing now.`,
}

// notesFor returns the notes for an incident's analyzers as a section of the
// system prompt, or "".
func notesFor(inc api.Incident) string {
	var b strings.Builder
	done := map[string]bool{}
	for _, f := range inc.Findings {
		note := notes[f.AnalyzerID]
		if note == "" || done[f.AnalyzerID] {
			continue
		}
		done[f.AnalyzerID] = true
		b.WriteString("\n\nHow Istio behaves here, from talam itself. This is reliable; don't contradict it:\n" + note)
	}
	return b.String()
}
