// Package istiostate defines the lightweight typed views of Istio API objects
// that the Istio collector populates and Istio analyzers read. These are
// deliberately minimal projections — only the fields analyzers need — parsed
// from unstructured objects so talam does not depend on istio/client-go.
package istiostate

// State is the Istio-specific portion of a MeshSnapshot, carried in
// MeshSnapshot.BackendState.
type State struct {
	DestinationRules []DestinationRule `json:"destinationRules"`
	VirtualServices  []VirtualService  `json:"virtualServices"`
	Gateways         []Gateway         `json:"gateways"`
	ServiceEntries   []ServiceEntry    `json:"serviceEntries"`

	PeerAuthentications   []PeerAuthentication  `json:"peerAuthentications"`
	AuthorizationPolicies []AuthorizationPolicy `json:"authorizationPolicies"`
}

// DestinationRule is a minimal view of networking.istio.io/v1 DestinationRule.
type DestinationRule struct {
	Namespace string   `json:"namespace"`
	Name      string   `json:"name"`
	Host      string   `json:"host"`
	Subsets   []Subset `json:"subsets,omitempty"`
	// TLSMode is spec.trafficPolicy.tls.mode: how clients of this host
	// originate TLS (ISTIO_MUTUAL, DISABLE, SIMPLE, MUTUAL), or "" if unset.
	TLSMode string `json:"tlsMode,omitempty"`
	// PortTLSModes is trafficPolicy.portLevelSettings[].tls.mode by port
	// number (the first entry for a port, as istiod uses). An entry for a
	// port replaces TLSMode there even when it sets no TLS: istiod doesn't
	// inherit rule-level settings into port-level ones, so "" means "auto".
	PortTLSModes map[string]string `json:"portTlsModes,omitempty"`
	// ExportTo is spec.exportTo as written; empty means exported everywhere.
	ExportTo []string `json:"exportTo,omitempty"`
	// WorkloadSelector is spec.workloadSelector.matchLabels: the rule then
	// applies only to those client workloads in its own namespace.
	WorkloadSelector map[string]string `json:"workloadSelector,omitempty"`
	// CreatedAt is metadata.creationTimestamp (RFC 3339): istiod merges
	// rules for one host in creation order.
	CreatedAt string `json:"createdAt,omitempty"`
	// ResourceVersion is carried into evidence so a remediation proposal can
	// be gated on it at apply time: if the live object has moved on since the
	// proposal was generated, the applier refuses to apply an index-based
	// patch against what may now be a different array element.
	ResourceVersion string `json:"resourceVersion"`
}

// Subset is one subset entry of a DestinationRule.
type Subset struct {
	Name   string            `json:"name"`
	Labels map[string]string `json:"labels,omitempty"`
	// TLSMode is the subset's own trafficPolicy.tls.mode, overriding the
	// rule's for traffic routed to this subset.
	TLSMode string `json:"tlsMode,omitempty"`
	// PortTLSModes is the subset's own trafficPolicy.portLevelSettings,
	// with the same meaning as DestinationRule.PortTLSModes; for its port
	// it overrides everything else.
	PortTLSModes map[string]string `json:"portTlsModes,omitempty"`
}

// VirtualService is a minimal view of networking.istio.io/v1 VirtualService.
type VirtualService struct {
	Namespace string `json:"namespace"`
	Name      string `json:"name"`
	// CreatedAt is metadata.creationTimestamp (RFC 3339). When several
	// VirtualServices claim one host for in-mesh traffic, Istio uses one,
	// in practice the oldest, and ignores the others.
	CreatedAt string   `json:"createdAt,omitempty"`
	Hosts     []string `json:"hosts,omitempty"`
	Gateways  []string `json:"gateways,omitempty"`
	// ExportTo is spec.exportTo as written; empty means exported everywhere
	// (unless meshConfig changes the default).
	ExportTo         []string `json:"exportTo,omitempty"`
	DestinationHosts []string `json:"destinationHosts,omitempty"`
	// Destinations are the route destinations across http, tcp and tls
	// routes, with the subset and port each one names.
	Destinations []Destination `json:"destinations,omitempty"`
	// Routes are the http, tcp and tls routes, in spec order.
	Routes          []Route `json:"routes,omitempty"`
	ResourceVersion string  `json:"resourceVersion"`
}

// Destination is one route destination of a VirtualService.
type Destination struct {
	Host   string `json:"host"`
	Subset string `json:"subset,omitempty"`
	Port   int64  `json:"port,omitempty"`
	// Weight is the share of the route's traffic this destination gets, as
	// written; 0 when unset.
	Weight int64 `json:"weight,omitempty"`
	// Route is the Path of the route it belongs to, and Path its own JSON
	// pointer, e.g. "/spec/http/0/route/1".
	Route string `json:"route,omitempty"`
	Path  string `json:"path,omitempty"`
}

// Route is one http, tcp or tls route of a VirtualService.
type Route struct {
	// Path is the route's JSON pointer, e.g. "/spec/http/0". A patch needs
	// it, and it is valid only for the VirtualService's ResourceVersion.
	Path string `json:"path"`
	// Match is what MatchConditions returns; empty when the route takes
	// everything that no earlier route took.
	Match [][]string `json:"match,omitempty"`
	// Destinations is len(route).
	Destinations int `json:"destinations"`
}

// Gateway is a minimal view of networking.istio.io/v1 Gateway.
type Gateway struct {
	Namespace       string            `json:"namespace"`
	Name            string            `json:"name"`
	Selector        map[string]string `json:"selector,omitempty"`
	ResourceVersion string            `json:"resourceVersion"`
}

// ServiceEntry is a minimal view of networking.istio.io/v1 ServiceEntry.
type ServiceEntry struct {
	Namespace       string   `json:"namespace"`
	Name            string   `json:"name"`
	Hosts           []string `json:"hosts,omitempty"`
	ExportTo        []string `json:"exportTo,omitempty"`
	ResourceVersion string   `json:"resourceVersion"`
}

// PeerAuthentication is a minimal view of security.istio.io/v1
// PeerAuthentication: which workloads it selects and which mTLS mode it sets.
type PeerAuthentication struct {
	Namespace string `json:"namespace"`
	Name      string `json:"name"`
	// Selector is spec.selector.matchLabels. Empty means the policy applies
	// to the whole namespace (or the whole mesh, in the root namespace).
	Selector map[string]string `json:"selector,omitempty"`
	// Mode is spec.mtls.mode: STRICT, PERMISSIVE, DISABLE, UNSET, or "" when
	// spec.mtls is absent (which Istio treats like UNSET: inherit).
	Mode string `json:"mode,omitempty"`
	// PortModes is spec.portLevelMtls, keyed by port number. Istio honors it
	// only on policies with a selector.
	PortModes       map[string]string `json:"portModes,omitempty"`
	CreatedAt       string            `json:"createdAt,omitempty"`
	ResourceVersion string            `json:"resourceVersion"`
}

// AuthorizationPolicy is a minimal view of security.istio.io/v1
// AuthorizationPolicy: enough to tell an allow-nothing policy from the rest.
type AuthorizationPolicy struct {
	Namespace string `json:"namespace"`
	Name      string `json:"name"`
	// Selector is selector.matchLabels; empty means the whole namespace
	// (unless a targetRef is set, see Targeted).
	Selector map[string]string `json:"selector,omitempty"`
	// MatchesAll is true when some rule has no from, to or when: that rule
	// matches every request in the policy's scope.
	MatchesAll bool `json:"matchesAll,omitempty"`
	// Targeted is true when spec.selector.matchLabels is non-empty or
	// spec.targetRef(s) is set, i.e. the policy does not apply to the whole
	// namespace.
	Targeted bool `json:"targeted,omitempty"`
	// TargetRef is true when spec.targetRef(s) is set: the policy is for a
	// gateway or waypoint, and sidecars ignore it.
	TargetRef bool `json:"targetRef,omitempty"`
	// DryRun is the istio.io/dry-run annotation: Istio evaluates and logs
	// the policy but does not enforce it.
	DryRun bool `json:"dryRun,omitempty"`
	// Action is spec.action; "" means ALLOW.
	Action string `json:"action,omitempty"`
	// RuleCount is len(spec.rules). An ALLOW policy with no rules matches
	// nothing, so it denies every request it applies to ("allow-nothing").
	RuleCount int `json:"ruleCount"`
	// Rules summarizes each spec.rules entry by what still applies to TCP
	// traffic, where Istio can't evaluate HTTP attributes.
	Rules           []AuthzRule `json:"rules,omitempty"`
	ResourceVersion string      `json:"resourceVersion"`
}

// AuthzRule is one AuthorizationPolicy rule, reduced to what decides how
// istiod builds it for a TCP filter chain: the HTTP-only attributes it
// uses, and its conditions that also apply to TCP. Values aren't kept,
// except ports.
type AuthzRule struct {
	// Unconditional is true when the rule has no from, to or when, so it
	// matches every request.
	Unconditional bool `json:"unconditional,omitempty"`
	// HTTPOnly lists the HTTP-only attributes the rule sets, values or
	// notValues (e.g. "to.operation.paths", "when request.headers[x-user]").
	// On a TCP filter chain istiod drops them from a DENY or AUDIT rule
	// and skips an ALLOW rule that has any.
	HTTPOnly []string `json:"httpOnly,omitempty"`
	// FromTCP has one entry per from[]: the attributes of that source that
	// apply to TCP (e.g. "from.source.notNamespaces"); empty when it sets
	// none, i.e. on TCP it matches every peer.
	FromTCP [][]string `json:"fromTcp,omitempty"`
	// To has one entry per to[]: its operation's ports and notPorts, the
	// only operation fields that apply to TCP.
	To []PortCondition `json:"to,omitempty"`
	// WhenTCP lists the when keys, other than destination.port, that
	// apply to TCP (e.g. source.namespace, destination.ip).
	WhenTCP []string `json:"whenTcp,omitempty"`
	// WhenPort is the when condition on destination.port, if any.
	WhenPort PortCondition `json:"whenPort,omitempty"`

	// The rest is for working out which callers a rule covers (ADR-0014),
	// and isn't put in evidence.

	// From has one entry per from[]: which callers it names.
	From []AuthzSource `json:"-"`
	// ToHTTPOnly has one entry per to[]: its HTTP-only attributes.
	ToHTTPOnly [][]string `json:"-"`
	// WhenHTTPOnly lists the HTTP-only when conditions, WhenSource has those
	// on the caller's identity, and WhenOther lists the other ones in
	// WhenTCP. All must hold.
	WhenHTTPOnly []string      `json:"-"`
	WhenSource   []AuthzSource `json:"-"`
	WhenOther    []string      `json:"-"`
}

// AuthzSource is one from[] entry of an AuthorizationPolicy rule, reduced to
// the caller identities it names.
type AuthzSource struct {
	Principals, NotPrincipals           []string
	Namespaces, NotNamespaces           []string
	ServiceAccounts, NotServiceAccounts []string
	// Other lists the attributes it also sets that don't depend on the
	// caller's identity alone, such as "from.source.ipBlocks". Their values
	// aren't kept.
	Other []string
	// HTTPOnly lists the attributes it sets that don't exist on TCP.
	HTTPOnly []string
	// NeedsIdentity is whether it sets one, such as trustDomains, that a
	// caller without an identity never matches.
	NeedsIdentity bool
}

// PortCondition is a ports / notPorts pair; empty matches every port.
type PortCondition struct {
	Ports    []string `json:"ports,omitempty"`
	NotPorts []string `json:"notPorts,omitempty"`
}

// Matches reports whether a request to port passes the condition.
func (c PortCondition) Matches(port string) bool {
	if len(c.Ports) > 0 && !contains(c.Ports, port) {
		return false
	}
	return !contains(c.NotPorts, port)
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}
