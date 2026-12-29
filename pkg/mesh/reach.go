package mesh

// How far a workload gets (ADR-0014). They are ordered: a later one is worse.
const (
	AccessBlocked = "Blocked"
	// AccessUnknown: talam can't work it out. Never counted as blocked.
	AccessUnknown = "Unknown"
	// AccessLimited: only some requests, addresses or ports.
	AccessLimited = "Limited"
	AccessOpen    = "Open"
)

// Access is whether the configuration lets a workload reach something, and
// what decides it.
type Access struct {
	Verdict string `json:"verdict"`
	Why     string `json:"why"`
}

// WorkloadReach is what one workload could reach if it were taken over,
// according to the cluster's configuration (ADR-0014).
type WorkloadReach struct {
	Namespace      string `json:"namespace"`
	Kind           string `json:"kind"`
	Name           string `json:"name"`
	Pods           int    `json:"pods"`
	ServiceAccount string `json:"serviceAccount"`
	// InMesh is whether every pod has a proxy or is covered by ambient mode.
	InMesh bool `json:"inMesh"`
	// ExposedBy is what makes it reachable from outside the cluster:
	// VirtualServices on a gateway, and NodePort or LoadBalancer Services.
	ExposedBy []string `json:"exposedBy,omitempty"`
	Internet  Access   `json:"internet"`
	Metadata  Access   `json:"metadata"`
	KubeAPI   Access   `json:"kubeApi"`
	// APIToken is whether a token for the Kubernetes API is mounted.
	APIToken bool `json:"apiToken"`
	// Open, Limited, Unknown and Blocked count the other workloads by how
	// this one reaches them. Targets names those that aren't blocked, the
	// worst first, and may be cut short.
	Open    int           `json:"open"`
	Limited int           `json:"limited"`
	Unknown int           `json:"unknown"`
	Blocked int           `json:"blocked"`
	Targets []ReachTarget `json:"targets,omitempty"`
}

// ReachTarget is another workload that can be reached.
type ReachTarget struct {
	Namespace string `json:"namespace"`
	Name      string `json:"name"`
	Ports     string `json:"ports"` // comma-separated, those with this verdict
	Access
}
