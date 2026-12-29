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
define. An HTTP request sent to it fails at once with 503 and the response flag
NC (cluster_not_found) and never reaches a pod. That is not "no healthy upstream"
(UH), which means that a cluster exists but has no ready pod.
` + routeNotes + `
"clientsWithThisRoute" are proxies that have this route in their config, up to
ten of them. It isn't evidence that they sent a request that takes it.
"otherRulesForHost" are DestinationRules for the host that these clients don't
get ("otherRulesForHostCount" in total). "whyNotUsed" is the reason, worked out from
Istio's lookup: name it, and don't suggest a fix for another reason. Istio looks in
the client's namespace first, then in the namespace of the Service or ServiceEntry,
then in the root namespace, and stops at the first one with a rule for the host that
the client may see. (For a client in the root namespace, such as an ingress gateway,
only private rules of that namespace come first.) Within a namespace, an exact host
hides a wildcard. A rule with neither "exportTo" nor a workloadSelector is exported to
every namespace, so exporting it changes nothing.
If a rule that applies to these clients hides the one with the subset, the subset
can be added to it. If its workloadSelector leaves them out, adding the subset to it
doesn't help. Removing its selector helps only if it has "definesSubset" true. If it
hasn't, delete that rule, or add a rule without a selector, with the subset, in the
client's namespace. In the root namespace, that rule's "exportTo" must name the
namespace; in no case may it be only ".", because Istio then merges it into the other
rule.
If "subsetDefinedElsewhere" is true, the subset exists and the fault is in a
DestinationRule. A patch to the VirtualService would only hide it. Unless that
DestinationRule is one of "allowedTargets", there is no patch; name the rule and its
fix. If the rule that defines the subset has "namespaceIsLookedUp" false, the subset
must be defined in a namespace that Istio looks in.
If "subsetDefinedElsewhere" is false, no DestinationRule for this host defines the
subset. Either define it, which needs pod labels that the evidence doesn't have, or
take the broken destination out of the VirtualService. The second is a complete fix
and is the patch to propose. If all destinations of a route are broken, remove the
whole route ("path"), but only if it has a "fallbackRoute": the later route without
conditions, which then takes these requests unless a working route in between does.
Without one, talam knows of no working route for them, so there is no patch. There is
none either if "routeCount" is higher than the number of entries, or if
"subsetDefinedElsewhere" is missing. Remove higher indexes first.`,

	"istio.virtualservice.dangling-host": `The destination host is in neither the Service nor the ServiceEntry registry, so
HTTP requests sent to it fail with 503.
` + routeNotes,

	"istio.virtualservice.host-conflict": `For traffic from sidecars, Istio applies one VirtualService per host here: the one
in "appliedVirtualService". It ignores the reported one for that host, without
an error, so its routes, faults, retries and timeouts have no effect on that
traffic. Requests don't fail because of this; they follow the applied
VirtualService. If the ignored one is also bound to a gateway, it still applies
there.`,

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
DestinationRule makes send anything else has its connection reset; an HTTP client
sees 503 "upstream connect error or disconnect/reset before headers". Only clients
that use this DestinationRule are affected.
The fix for one named host is mode ISTIO_MUTUAL in "setting". For a wildcard host,
that would also force mTLS on matching Services without a sidecar and break them.
There, the setting has to go, because Istio then picks mTLS by itself: the whole
"tls" object, as an empty one still means DISABLE. If "tls" is the only field of its
"trafficPolicy", the whole "trafficPolicy" has to go, because Istio refuses an empty
one. The evidence doesn't show whether it is, so propose no patch for a wildcard host.
Without a subset's own setting, the rule's applies. A
"portLevelSettings" entry never inherits: without "tls", Istio picks mTLS by itself
for that port.`,

	"istio.destinationrule.orphaned-subset": `The subset is defined but selects no pod. An HTTP request routed to it gets 503 "no
healthy upstream" (UH), or cluster_not_found (NC) if "serviceResolved" is false,
because the Service itself doesn't exist. The evidence doesn't say whether any
VirtualService routes to the subset; if none does, no traffic is affected.`,

	"istio.service.no-ready-endpoints": `The pods exist but none is ready, so Envoy has no healthy endpoint and HTTP requests
get 503 "no healthy upstream" (UH). If "subsets" is given, only requests routed to
those subsets fail. The routing to these pods is not the cause. The evidence
doesn't say why the pods aren't ready; that needs their events, logs and probes.
Taking the route away would only hide the problem.`,

	"istio.gateway.unbound-selector": `No pod matches the Gateway's selector, so no proxy serves its ports and hosts.
Other Gateways aren't affected.`,

	"istio.sidecar.injection-skew": `Istio adds a sidecar only when a pod is created, so labeling a namespace changes
nothing for pods that already run. They work, but outside the mesh: they don't
enforce AuthorizationPolicies or mTLS, and STRICT workloads refuse their
requests. The evidence doesn't show that any request is failing now. If
"revisionFound" is false, restarting the pods alone may inject nothing.`,
}

// routeNotes explains the "routes" evidence of the VirtualService analyzers.
const routeNotes = `Only traffic that takes one of "routes" is affected. Each entry is one broken
destination, so a route can be listed more than once. In "match", any one inner
list must hold in full; an empty "match" takes everything that no earlier route
took. If a route has several destinations, only the share sent to this one ("weight")
fails. If "routeCount" is higher than the number of entries, there are more.
This finding doesn't affect "otherRoutes". On a route under /spec/tcp or /spec/tls,
clients see a closed connection instead of a 503.`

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
