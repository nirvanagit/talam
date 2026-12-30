// Package diagnose works out which of the problems talam found could explain
// an alert that another monitoring system raised (ADR-0020). It is plain
// comparison of names: no LLM, no network.
package diagnose

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/nirvanagit/talam/internal/istiostate"
	"github.com/nirvanagit/talam/pkg/mesh"
)

// Payload is what Alertmanager's webhook sends (version 4). Grafana sends the
// same fields and more. Fields that talam doesn't use are ignored.
type Payload struct {
	Alerts []Alert `json:"alerts"`
}

// Alert is one alert of a Payload.
type Alert struct {
	Status      string            `json:"status"` // "firing" or "resolved"
	Labels      map[string]string `json:"labels"`
	Annotations map[string]string `json:"annotations"`
	StartsAt    time.Time         `json:"startsAt"`
}

// Bounds on what is kept of an alert: it is stored, shown and put in a prompt.
const (
	maxLabels      = 40
	maxAnnotations = 10
	maxNameBytes   = 128
	maxLabelBytes  = 256
	maxNoteBytes   = 1024
)

// Bounded returns a with everything over the bounds cut off. ID is taken from
// the whole alert, so take it first.
func (a Alert) Bounded() Alert {
	a.Labels = bound(a.Labels, maxLabels, maxLabelBytes)
	a.Annotations = bound(a.Annotations, maxAnnotations, maxNoteBytes)
	return a
}

func bound(m map[string]string, n, size int) map[string]string {
	keys := make([]string, 0, len(m))
	for k := range m {
		if len(k) <= maxNameBytes {
			keys = append(keys, k)
		}
	}
	// What the alert is about must not be what gets cut.
	slices.SortFunc(keys, func(a, b string) int {
		if ka, kb := known[a], known[b]; ka != kb {
			if ka {
				return -1
			}
			return 1
		}
		return strings.Compare(a, b)
	})
	out := map[string]string{}
	for _, k := range keys[:min(n, len(keys))] {
		v := m[k]
		if len(v) > size {
			v = strings.ToValidUTF8(v[:size], "") + "…"
		}
		out[k] = v
	}
	return out
}

// ID is the same each time the same alert is sent for the same cluster. It
// comes from the labels, which are what identifies an alert in Prometheus.
func (a Alert) ID(cluster string) string {
	raw, _ := json.Marshal([]any{cluster, a.Labels}) // map keys are sorted
	sum := sha256.Sum256(raw)
	return "dx-" + hex.EncodeToString(sum[:8])
}

// Name is the alert's name, or "" if it has none.
func (a Alert) Name() string { return a.Labels["alertname"] }

var (
	namespaceLabels = []string{
		"namespace", "exported_namespace", "kubernetes_namespace",
		"destination_service_namespace", "destination_workload_namespace", "source_workload_namespace",
	}
	nameLabels = []string{
		"service", "exported_service", "service_name", "app", "workload", "deployment", "statefulset", "daemonset",
		"destination_service_name", "destination_workload", "destination_app", "destination_canonical_service",
		"source_workload", "source_app", "source_canonical_service",
		"destination_service", "host",
	}
	podLabels = []string{"pod", "exported_pod", "kubernetes_pod_name", "pod_name"}
	known     = knownLabels()
)

func knownLabels() map[string]bool {
	out := map[string]bool{"alertname": true, "cluster": true, "severity": true}
	for _, l := range slices.Concat(namespaceLabels, nameLabels, podLabels) {
		out[l] = true
	}
	return out
}

// Target is what an alert is about, as far as its labels say.
type Target struct {
	Namespaces []string
	Names      []string // of workloads and Services
}

// TargetOf reads the labels that Kubernetes and Istio metrics carry.
func TargetOf(labels map[string]string) Target {
	var t Target
	add := func(list *[]string, v string) {
		if v != "" && v != "unknown" && !slices.Contains(*list, v) { // Istio's metrics say "unknown"
			*list = append(*list, v)
		}
	}
	for _, l := range namespaceLabels {
		add(&t.Namespaces, labels[l])
	}
	for _, l := range nameLabels {
		// For a request it can't route, Istio puts the address that was called
		// here: api.shop:8000.
		host, _, _ := strings.Cut(labels[l], ":")
		if name, ns, ok := splitHost(host); ok {
			add(&t.Names, name)
			add(&t.Namespaces, ns)
		} else {
			add(&t.Names, host)
		}
	}
	for _, l := range podLabels {
		for _, n := range podOwners(labels[l]) {
			add(&t.Names, n)
		}
	}
	return t
}

// splitHost reads name.namespace, alone or followed by .svc and the cluster's
// domain. Any other host is one from outside the cluster.
func splitHost(host string) (name, namespace string, ok bool) {
	parts := strings.Split(host, ".")
	if len(parts) == 2 || len(parts) > 2 && parts[2] == "svc" {
		return parts[0], parts[1], parts[0] != "" && parts[1] != ""
	}
	return "", "", false
}

// podName splits the names Kubernetes makes up: <deployment>-<hash>-<id>,
// <daemonset>-<id> and <statefulset>-<number>.
var (
	deploymentPod = regexp.MustCompile(`^(.+)-[a-z0-9]{6,10}-[a-z0-9]{5}$`)
	otherPod      = regexp.MustCompile(`^(.+)-([a-z0-9]{5}|[0-9]+)$`)
)

// podOwners returns the pod's name and the one its owner probably has.
func podOwners(pod string) []string {
	for _, re := range []*regexp.Regexp{deploymentPod, otherPod} {
		if m := re.FindStringSubmatch(pod); m != nil {
			return []string{pod, m[1]}
		}
	}
	return []string{pod}
}

// How closely a problem fits an alert, best first.
type How string

const (
	// HowNamed: the problem is about something the alert names.
	HowNamed How = "named"
	// HowNamespace: it is in the alert's namespace, but about something else.
	HowNamespace How = "namespace"
	// HowMeshWide: it is in Istio's root namespace, whose configuration can
	// apply to every workload.
	HowMeshWide How = "mesh-wide"
)

// Rank orders matches: lower fits better.
func (h How) Rank() int { return slices.Index([]How{HowNamed, HowNamespace, HowMeshWide}, h) }

// Match says whether a finding could explain an alert about t.
func (t Target) Match(f mesh.Finding) (How, bool) {
	refs := append([]mesh.ResourceRef{f.Resource}, f.RelatedRefs...)
	for _, r := range refs {
		if slices.Contains(t.Names, r.Name) && t.in(r.Namespace) {
			return HowNamed, true
		}
	}
	inNamespace := slices.ContainsFunc(refs, func(r mesh.ResourceRef) bool { return slices.Contains(t.Namespaces, r.Namespace) })
	if t.inEvidence(f.RawEvidence, inNamespace) {
		return HowNamed, true
	}
	if f.Severity == mesh.SeverityInfo {
		return "", false
	}
	if inNamespace {
		return HowNamespace, true
	}
	if len(t.Namespaces) > 0 && f.Resource.Namespace == istiostate.DefaultRootNamespace {
		return HowMeshWide, true
	}
	return "", false
}

// in reports whether ns is one of the alert's. An alert without a namespace
// fits any: its names still have to match.
func (t Target) in(ns string) bool {
	return len(t.Namespaces) == 0 || slices.Contains(t.Namespaces, ns)
}

// inEvidence looks for one of the alert's names as a host in the evidence,
// such as the destination of a route: reviews.shop.svc.cluster.local, or just
// reviews if the finding is in the alert's namespace.
func (t Target) inEvidence(v any, inNamespace bool) bool {
	switch v := v.(type) {
	case string:
		for _, name := range t.Names {
			if inNamespace && v == name {
				return true
			}
			for _, ns := range t.Namespaces {
				if v == name+"."+ns || strings.HasPrefix(v, name+"."+ns+".svc") {
					return true
				}
			}
		}
	case map[string]any:
		for _, x := range v {
			if t.inEvidence(x, inNamespace) {
				return true
			}
		}
	case []any:
		return slices.ContainsFunc(v, func(x any) bool { return t.inEvidence(x, inNamespace) })
	}
	return false
}
