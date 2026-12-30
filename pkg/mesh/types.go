// Package mesh defines talam's mesh-agnostic core: the Analyzer interface,
// the MeshSnapshot it reads, and the Finding it produces. Per ADR-0004 this
// package must never import mesh-backend-specific types; backend state rides
// in MeshSnapshot.BackendState and is type-asserted by backend analyzers.
package mesh

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/netip"
	"strings"
	"time"

	networkingv1 "k8s.io/api/networking/v1"
)

// MeshBackend tags which mesh implementation an analyzer or snapshot targets.
type MeshBackend string

const (
	BackendIstio MeshBackend = "istio"
)

// TriggerKind distinguishes cheap watch-driven checks from expensive periodic ones.
type TriggerKind string

const (
	TriggerOnChange TriggerKind = "OnChange"
	TriggerInterval TriggerKind = "Interval"
)

// Severity of a Finding.
type Severity string

const (
	SeverityCritical Severity = "Critical"
	SeverityWarning  Severity = "Warning"
	SeverityInfo     Severity = "Info"
)

// ResourceRef identifies a Kubernetes resource a finding is about.
type ResourceRef struct {
	// Group is the API group, set where a kind is ambiguous without it: a
	// Gateway API Gateway must set it. Istio's Gateway leaves it empty, so
	// incidents opened before this field existed keep their identity.
	Group     string `json:"group,omitempty"`
	Kind      string `json:"kind"`
	Namespace string `json:"namespace"`
	Name      string `json:"name"`
}

// String is the reference's identity, used in finding fingerprints. The
// group is included only when set, so existing fingerprints don't change.
func (r ResourceRef) String() string {
	if r.Group != "" {
		return fmt.Sprintf("%s.%s/%s/%s", r.Kind, r.Group, r.Namespace, r.Name)
	}
	return fmt.Sprintf("%s/%s/%s", r.Kind, r.Namespace, r.Name)
}

// Finding is the output of one Analyzer run. RawEvidence is structured facts,
// never prose — the plain-language explanation is the server-side LLM
// gateway's job (ADR-0002).
type Finding struct {
	AnalyzerID  string         `json:"analyzerId"`
	Severity    Severity       `json:"severity"`
	Resource    ResourceRef    `json:"resource"`
	RelatedRefs []ResourceRef  `json:"relatedRefs,omitempty"`
	RawEvidence map[string]any `json:"rawEvidence"`
	DetectedAt  time.Time      `json:"detectedAt"`
	Cluster     string         `json:"cluster"`
}

// Fingerprint identifies "the same problem" across scan ticks so the server
// can deduplicate: same analyzer, same resource, same cluster.
func (f Finding) Fingerprint() string {
	h := sha256.Sum256([]byte(f.Cluster + "|" + f.AnalyzerID + "|" + f.Resource.String()))
	return hex.EncodeToString(h[:8])
}

// CoreState is the mesh-agnostic slice of cluster state every backend collector
// populates: namespaces, services, and pods.
type CoreState struct {
	Namespaces []Namespace `json:"namespaces"`
	Services   []Service   `json:"services"`
	Pods       []Pod       `json:"pods"`
	// NetworkPolicies are the cluster's Kubernetes NetworkPolicies.
	NetworkPolicies []networkingv1.NetworkPolicy `json:"networkPolicies,omitempty"`
	// APIServers are the addresses behind the "kubernetes" Service.
	APIServers []netip.AddrPort `json:"apiServers,omitempty"`
	// APIService are the addresses of the "kubernetes" Service itself.
	APIService []netip.AddrPort `json:"apiService,omitempty"`
}

// Namespace is a minimal view of a Kubernetes Namespace. Labels are what mesh
// enrollment (e.g. sidecar injection) and policy scoping key off.
type Namespace struct {
	Name   string            `json:"name"`
	Labels map[string]string `json:"labels,omitempty"`
}

// Service is a minimal view of a Kubernetes Service.
type Service struct {
	Namespace string            `json:"namespace"`
	Name      string            `json:"name"`
	Selector  map[string]string `json:"selector,omitempty"`
	Ports     []ServicePort     `json:"ports,omitempty"`
	// Type is spec.type: ClusterIP, NodePort, LoadBalancer or ExternalName.
	Type string `json:"type,omitempty"`
}

// ServicePort is one Service port and the pod port it forwards to.
// TargetPort is the number as a string, or the container port's name when
// the Service names it (e.g. "http"); it defaults to Port, as in Kubernetes.
type ServicePort struct {
	Port       int32  `json:"port"`
	TargetPort string `json:"targetPort"`
	// Name and AppProtocol are what Istio derives the port's protocol from
	// (appProtocol first, then the name's prefix, e.g. "tcp-db" or "http").
	Name        string `json:"name,omitempty"`
	AppProtocol string `json:"appProtocol,omitempty"`
	// Protocol is the L4 protocol, "" meaning TCP (the Kubernetes default).
	Protocol string `json:"protocol,omitempty"`
}

// Pod is a minimal view of a Pod.
type Pod struct {
	Namespace string            `json:"namespace"`
	Name      string            `json:"name"`
	Labels    map[string]string `json:"labels,omitempty"`
	Ready     bool              `json:"ready"`
	// Phase is status.phase: Pending, Running, Succeeded, Failed or Unknown.
	Phase string `json:"phase,omitempty"`
	// Containers lists the names of the pod's containers and init containers
	// (including native sidecars), never their images, env or args
	// (mesh image tags are in MeshSnapshot.Components). Mesh enrollment
	// checks look for a proxy container by name.
	Containers []string `json:"containers,omitempty"`
	// InjectAnnotation is the pod's sidecar.istio.io/inject annotation, ""
	// when absent. It and CaptureAnnotations are the only annotations
	// collected.
	InjectAnnotation string `json:"injectAnnotation,omitempty"`
	// CaptureAnnotations are the annotations that say which traffic goes
	// through the mesh's proxies, keyed without "traffic.sidecar.istio.io/".
	CaptureAnnotations map[string]string `json:"captureAnnotations,omitempty"`
	// ServiceAccount is the identity the pod runs as.
	ServiceAccount string `json:"serviceAccount,omitempty"`
	// APIToken is whether Kubernetes' API token for the ServiceAccount is
	// mounted at its default path in a container other than the proxy.
	APIToken bool `json:"apiToken,omitempty"`
	// OwnerKind and OwnerName are what created the pod: the Deployment
	// rather than its ReplicaSet, or the pod itself if nothing did.
	OwnerKind string `json:"ownerKind,omitempty"`
	OwnerName string `json:"ownerName,omitempty"`
	// IPs are status.podIPs, to match NetworkPolicies written with addresses.
	IPs []netip.Addr `json:"ips,omitempty"`
	// HostNetwork pods are never injected.
	HostNetwork bool `json:"hostNetwork,omitempty"`
	// NamedPorts maps the pod's named container ports to their numbers, to
	// resolve a Service targetPort given by name, as Kubernetes does per pod.
	NamedPorts map[string]int32 `json:"namedPorts,omitempty"`
	// CreatedAt is metadata.creationTimestamp and StartedAt status.startTime
	// (RFC 3339, "" when unknown).
	CreatedAt string `json:"createdAt,omitempty"`
	StartedAt string `json:"startedAt,omitempty"`
	// ReadyChangedAt is the Ready condition's lastTransitionTime: with Ready
	// false, how long the pod has been continuously not ready.
	ReadyChangedAt string `json:"readyChangedAt,omitempty"`
	// Terminating is true once the pod has a deletionTimestamp.
	Terminating bool `json:"terminating,omitempty"`
}

// Kinds of mesh software a cluster runs.
const (
	ComponentControlPlane = "control-plane"
	ComponentSidecar      = "sidecar"
	ComponentGateway      = "gateway" // a proxy with no application next to it
	ComponentZtunnel      = "ztunnel"
)

// Kinds of Kubernetes software a cluster runs. They are reported next to the
// mesh's, in the same MeshComponent.
const (
	// ComponentKubernetes has the API server's version. The controller
	// manager and the scheduler are taken to have it too: a managed cluster
	// doesn't show theirs.
	ComponentKubernetes = "kubernetes"
	// ComponentKubelet has a node's version, and Pods counts nodes.
	ComponentKubelet      = "kubelet"
	ComponentIngressNginx = "ingress-nginx"
)

// IsKubernetes reports whether a component is Kubernetes software rather
// than the mesh's.
func IsKubernetes(component string) bool {
	return component == ComponentKubernetes || component == ComponentKubelet || component == ComponentIngressNginx
}

// MeshComponent is one workload's pods running one version of one piece of
// mesh software. Pods of one workload can run different versions: a pod keeps
// the proxy it was created with until it is replaced.
type MeshComponent struct {
	Component string `json:"component"`
	// ImageTag is the image's tag, never its registry or name. Empty when
	// the pod names the image by digest only.
	ImageTag  string `json:"imageTag"`
	Namespace string `json:"namespace"`
	Workload  string `json:"workload"`
	Pods      int    `json:"pods"`
}

// Proxy is one pod's Envoy.
type Proxy struct {
	Namespace string `json:"namespace"`
	Pod       string `json:"pod"`
	UID       string `json:"uid"`
	// Workload is what created the pod, as in MeshComponent.
	Workload string `json:"workload"`
	IP       string `json:"ip"`
	// Gateway is true for a proxy with no application next to it.
	Gateway bool `json:"gateway"`
	// StartedAt is status.startTime.
	StartedAt time.Time `json:"startedAt"`
}

// Encryption of a call, as the proxy that counted it saw it.
type Encryption string

const (
	EncryptionUnknown   Encryption = "unknown" // counted by the caller's proxy, which can't tell
	EncryptionMutualTLS Encryption = "mutual_tls"
	EncryptionNone      Encryption = "none"
)

// TrafficPair is who calls what (ADR-0015).
type TrafficPair struct {
	// The caller; empty if the proxy doesn't know it.
	SourceNamespace string `json:"sourceNamespace,omitempty"`
	SourceWorkload  string `json:"sourceWorkload,omitempty"`
	// SourcePrincipal is the identity in the caller's certificate. Without
	// it, the names above are only what the caller claimed.
	SourcePrincipal      string `json:"sourcePrincipal,omitempty"`
	DestinationNamespace string `json:"destinationNamespace,omitempty"`
	DestinationWorkload  string `json:"destinationWorkload,omitempty"`
	// Outside is set instead of a destination workload for calls to
	// something that isn't a known workload: a host, an address or "unknown".
	// Behind it can be the address it went to: see OutsideAt.
	Outside    string     `json:"outside,omitempty"`
	Encryption Encryption `json:"encryption"`
}

// OutsideAt is an Outside with the address the call went to, for example
// "unknown (203.0.113.7:443)". Istio counts that address only if someone
// asks it to (ADR-0018).
func OutsideAt(host, address string) string { return host + " (" + address + ")" }

// SplitOutside undoes OutsideAt. address is "" if there is none.
func SplitOutside(outside string) (host, address string) {
	if host, rest, ok := strings.Cut(outside, " ("); ok && strings.HasSuffix(rest, ")") {
		return host, strings.TrimSuffix(rest, ")")
	}
	return outside, ""
}

// Reporter is the workload whose proxy counted the pair, as namespace/name:
// the destination's if it has one, else the caller's. What a pair says is
// only as good as that proxy.
func (p TrafficPair) Reporter() string {
	if p.Outside != "" || (p.Encryption == EncryptionUnknown && p.SourceWorkload != "") {
		return p.SourceNamespace + "/" + p.SourceWorkload
	}
	return p.DestinationNamespace + "/" + p.DestinationWorkload
}

// TrafficCounts only grow while the agent runs.
type TrafficCounts struct {
	Requests    uint64 `json:"requests"`    // HTTP and gRPC
	Denied      uint64 `json:"denied"`      // answered 401 or 403
	NotFound    uint64 `json:"notFound"`    // answered 404
	Connections uint64 `json:"connections"` // TCP
	// How many of Denied and NotFound came in bursts.
	DeniedInBursts   uint64 `json:"deniedInBursts,omitempty"`
	NotFoundInBursts uint64 `json:"notFoundInBursts,omitempty"`
}

// Since returns what was counted after last. Counts that went down started
// again from zero, so all of them are new.
func (c TrafficCounts) Since(last TrafficCounts) TrafficCounts {
	if c.Requests < last.Requests || c.Denied < last.Denied || c.NotFound < last.NotFound || c.Connections < last.Connections ||
		c.DeniedInBursts < last.DeniedInBursts || c.NotFoundInBursts < last.NotFoundInBursts {
		return c
	}
	return TrafficCounts{
		Requests: c.Requests - last.Requests, Denied: c.Denied - last.Denied,
		NotFound: c.NotFound - last.NotFound, Connections: c.Connections - last.Connections,
		DeniedInBursts: c.DeniedInBursts - last.DeniedInBursts, NotFoundInBursts: c.NotFoundInBursts - last.NotFoundInBursts,
	}
}

// TrafficEdge is a pair and its counts.
type TrafficEdge struct {
	TrafficPair
	TrafficCounts
}

// MeshSnapshot is a point-in-time view of collected mesh state, built once per
// scan tick and handed to every registered analyzer for its backend.
// BackendState holds the backend-specific portion (e.g. *istio.State); the
// engine never inspects it.
type MeshSnapshot struct {
	Backend      MeshBackend `json:"backend"`
	Cluster      string      `json:"cluster"`
	CollectedAt  time.Time   `json:"collectedAt"`
	Core         CoreState   `json:"core"`
	BackendState any         `json:"-"`
	// Components is which mesh software the cluster runs, by workload and
	// version (ADR-0013).
	Components []MeshComponent `json:"components,omitempty"`
	// Proxies is the running Envoy proxies the agent can read traffic counts
	// from (ADR-0015).
	Proxies []Proxy `json:"proxies,omitempty"`
	// Unavailable lists resources (by plural name, e.g. "namespaces") the
	// collector couldn't list this tick, with the error. Only resources the
	// analyzers don't depend on may be missing; whatever reads them must
	// report that it couldn't look rather than treat them as empty.
	Unavailable map[string]string `json:"unavailable,omitempty"`
}

// Analyzer is the unit of detection. Every check in talam implements this.
// Analyze must be pure detection logic: no network calls, no LLM calls
// (ADR-0002), which is what keeps it unit-testable against fixture snapshots.
type Analyzer interface {
	// ID is a unique, stable id — e.g. "istio.destinationrule.orphaned-subset".
	ID() string

	// Backend declares which mesh backend this analyzer needs.
	Backend() MeshBackend

	// Trigger distinguishes cheap watch-driven checks from expensive periodic ones.
	Trigger() TriggerKind

	// Analyze runs against a point-in-time snapshot of collected mesh state.
	Analyze(ctx context.Context, snap *MeshSnapshot) ([]Finding, error)
}

// MarshalEvidence is a helper for analyzers to build RawEvidence maps from
// typed structs without hand-writing map literals.
func MarshalEvidence(v any) map[string]any {
	b, err := json.Marshal(v)
	if err != nil {
		return map[string]any{"marshalError": err.Error()}
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		return map[string]any{"unmarshalError": err.Error()}
	}
	return m
}
