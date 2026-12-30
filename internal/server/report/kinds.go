package report

// kind is what talam can say about every incident of one analyzer. These are
// talam's own words, so they may be relied on. What istioctl analyze notices
// was tried with Istio 1.30.1 on deploy/scenarios.
type kind struct {
	title      string
	effect     string // what clients notice
	prevention []string
}

var kinds = map[string]kind{
	"istio.virtualservice.missing-subset": {
		"A route sends requests to a subset that Istio can't find",
		"HTTP requests that are sent to this subset fail at once with 503 and never reach a pod. On TCP and TLS routes, the connection closes. If a route splits its traffic, only the share for this subset fails. Other routes aren't affected.",
		[]string{
			"Apply the DestinationRule that defines a subset before the VirtualService that uses it, and delete them in the opposite order.",
			"Run istioctl analyze on the configuration before it is applied. It reports a subset that no DestinationRule defines, but not a DestinationRule that exists and doesn't apply to the client.",
		},
	},
	"istio.virtualservice.dangling-host": {
		"A route sends requests to a host that doesn't exist",
		"HTTP requests that are sent to this host fail with 503. On TCP and TLS routes, the connection closes. If a route splits its traffic, only the share for this host fails. Other routes aren't affected.",
		[]string{
			"When a Service is removed or renamed, change the routes to it first.",
			"If the host is outside the cluster, add a ServiceEntry for it before the route.",
		},
	},
	"istio.virtualservice.host-conflict": {
		"Two VirtualServices claim the same host, and Istio ignores one of them",
		"Requests don't fail because of this. But for calls to this host inside the mesh, the routes, retries and timeouts of the ignored VirtualService have no effect.",
		[]string{
			"Keep all routes for one host in one VirtualService, or split them with delegation.",
			"Run istioctl analyze on the configuration before it is applied. It reports this conflict.",
		},
	},
	"istio.peerauth.mtls-mismatch": {
		"Clients are told not to use the encryption that the server requires",
		"Connections to the ports below are reset if the client uses this setting. HTTP clients see a 503.",
		[]string{
			"Leave tls settings out of DestinationRules for workloads in the mesh. Istio then uses mutual TLS by itself.",
			"Before you require mutual TLS (STRICT) for a workload, look for DestinationRules with a tls mode for its host, in other teams' namespaces too.",
		},
	},
	"istio.destinationrule.orphaned-subset": {
		"A subset selects no pod",
		"HTTP requests that are routed to this subset fail with 503. If no route uses the subset, no traffic is affected. This check doesn't say which is the case.",
		[]string{
			"Change the labels of the pods and those of the subset together.",
			"To retire a version, take it out of the routes first, then remove the subset, and the Deployment last.",
		},
	},
	"istio.service.no-ready-endpoints": {
		"None of the pods that should answer is ready",
		"HTTP requests to them fail with 503 \"no healthy upstream\". The mesh's routing is not the cause.",
		[]string{
			"Find out why the pods weren't ready, from their events, logs and readiness probe. That is the cause to prevent, and this check doesn't know it.",
			"If a rollout caused it, keep maxUnavailable of the Deployment below 100%, so that Kubernetes keeps old pods until new ones are ready.",
		},
	},
	"istio.gateway.unbound-selector": {
		"A Gateway selects no ingress proxy",
		"No proxy serves the ports and hosts of this Gateway. Other Gateways aren't affected.",
		[]string{"When the labels of the ingress pods change, for example with a new version of their chart, change the selectors of the Gateways too."},
	},
	"istio.authz.http-rule-on-tcp": {
		"An authorization rule written for HTTP applies to a TCP port",
		"Istio can't check paths, methods or other HTTP attributes on these ports, so it refuses connections that the rule wasn't meant to refuse. Clients see the connection close right after it opens. On HTTP ports the rule works as intended.",
		[]string{
			"In a DENY rule that uses HTTP attributes, name the HTTP ports it is for. If ALLOW rules cover the workload, give its TCP ports an ALLOW rule of their own, without HTTP attributes.",
			"Run istioctl analyze on the configuration before it is applied. It warns about a DENY rule like this, but not about an ALLOW rule.",
		},
	},
	"istio.authz.deny-all-shadow": {
		"A DENY policy refuses every request",
		"Every request to the pods that this policy covers is refused: HTTP clients get 403 \"RBAC: access denied\", and TCP connections close. No ALLOW policy can change that.",
		[]string{"To refuse everything that isn't allowed, use an ALLOW policy without rules. A DENY policy with an empty rule also refuses what other policies allow."},
	},
	"istio.sidecar.injection-skew": {
		"Pods run without the mesh's proxy",
		"The pods work, but outside the mesh: they don't enforce mutual TLS or authorization policies, and workloads that require mutual TLS refuse their requests.",
		[]string{
			"After you label a namespace for injection, restart the workloads in it. Istio adds the proxy only to new pods.",
			"A TalamPolicy with the check istio.workload.in-mesh reports every pod outside the mesh.",
		},
	},
}
