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
}

// VirtualService is a minimal view of networking.istio.io/v1 VirtualService.
type VirtualService struct {
	Namespace        string   `json:"namespace"`
	Name             string   `json:"name"`
	Hosts            []string `json:"hosts,omitempty"`
	Gateways         []string `json:"gateways,omitempty"`
	DestinationHosts []string `json:"destinationHosts,omitempty"`
	ResourceVersion  string   `json:"resourceVersion"`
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
	// Targeted is true when spec.selector.matchLabels is non-empty or
	// spec.targetRef(s) is set, i.e. the policy does not apply to the whole
	// namespace.
	Targeted bool `json:"targeted,omitempty"`
	// DryRun is the istio.io/dry-run annotation: Istio evaluates and logs
	// the policy but does not enforce it.
	DryRun bool `json:"dryRun,omitempty"`
	// Action is spec.action; "" means ALLOW.
	Action string `json:"action,omitempty"`
	// RuleCount is len(spec.rules). An ALLOW policy with no rules matches
	// nothing, so it denies every request it applies to ("allow-nothing").
	RuleCount       int    `json:"ruleCount"`
	ResourceVersion string `json:"resourceVersion"`
}
