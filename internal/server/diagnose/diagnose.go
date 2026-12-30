// Package diagnose works out which of the problems talam found could explain
// an alert that another monitoring system raised (ADR-0020). It is plain
// comparison of names: no LLM, no network.
package diagnose

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"maps"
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

// side is a group of labels that belong together: a request's destination
// service is in the destination's namespace, not in the caller's.
type side struct{ namespaces, names []string }

var (
	sides = []side{
		{
			[]string{"namespace", "exported_namespace", "kubernetes_namespace"},
			[]string{"service", "exported_service", "service_name", "app", "workload", "deployment", "statefulset", "daemonset", "host"},
		},
		{
			[]string{"destination_service_namespace", "destination_workload_namespace"},
			[]string{"destination_service_name", "destination_workload", "destination_app", "destination_canonical_service", "destination_service"},
		},
		{
			[]string{"source_workload_namespace"},
			[]string{"source_workload", "source_app", "source_canonical_service"},
		},
	}
	podLabels = []string{"pod", "exported_pod", "kubernetes_pod_name", "pod_name"}
	known     = knownLabels()
)

func knownLabels() map[string]bool {
	out := map[string]bool{"alertname": true, "cluster": true, "severity": true}
	for _, s := range sides {
		for _, l := range slices.Concat(s.namespaces, s.names) {
			out[l] = true
		}
	}
	for _, l := range podLabels {
		out[l] = true
	}
	return out
}

// Named is a workload or Service that an alert names.
type Named struct {
	Name       string
	Namespaces []string // it is in one of these; empty if the alert doesn't say
}

// Target is what an alert is about, as far as its labels say.
type Target struct {
	Namespaces []string
	Names      []Named
	Hosts      []string // as written, perhaps outside the cluster
}

// Empty reports whether the labels say nothing about where the trouble is.
func (t Target) Empty() bool { return len(t.Namespaces) == 0 && len(t.Names) == 0 }

// perPod are labels that differ between the pods of one workload. On an alert
// that names no pod they can be what it is about, such as a node. For an exporter's pod the answer may
// have been written about another node; asking for each pod costs too much.
var perPod = []string{"instance", "node", "nodename", "pod_ip", "host_ip", "uid", "id", "container_id"}

// Subject identifies an alert by its labels, with each pod's owner in place of
// the pod. Ten pods of one Deployment that raise the same alert have the same
// subject; alerts that differ in anything else, such as the response code,
// don't.
func Subject(labels map[string]string) string {
	out := maps.Clone(labels)
	for _, l := range podLabels {
		if owner := podOwner(labels[l]); owner != "" {
			out[l] = owner
			for _, x := range perPod {
				delete(out, x)
			}
		}
	}
	b, _ := json.Marshal(out) // sorts the keys
	return string(b)
}

// TargetOf reads the labels that Kubernetes and Istio metrics carry.
func TargetOf(labels map[string]string) Target {
	var t Target
	value := func(l string) string {
		if labels[l] == "unknown" { // as Istio's metrics say
			return ""
		}
		return labels[l]
	}
	addTo := func(list *[]string, v string) {
		if v != "" && !slices.Contains(*list, v) {
			*list = append(*list, v)
		}
	}
	namespaces := make([][]string, len(sides))
	for i, s := range sides {
		for _, l := range s.namespaces {
			addTo(&namespaces[i], value(l))
			addTo(&t.Namespaces, value(l))
		}
	}
	all := slices.Clone(t.Namespaces)
	add := func(name string, in []string) {
		if len(in) == 0 {
			in = all
		}
		if name != "" && !slices.ContainsFunc(t.Names, func(n Named) bool { return n.Name == name && slices.Equal(n.Namespaces, in) }) {
			t.Names = append(t.Names, Named{name, in})
		}
	}
	for i, s := range sides {
		for _, l := range s.names {
			// For a request it can't route, Istio puts the address that was
			// called here: api.shop:8000.
			host, _, _ := strings.Cut(value(l), ":")
			if strings.Contains(host, ".") {
				addTo(&t.Hosts, host)
			}
			if name, ns, ok := splitHost(host); ok {
				add(name, []string{ns})
				addTo(&t.Namespaces, ns)
			} else {
				add(host, namespaces[i])
			}
		}
	}
	for _, l := range podLabels {
		add(value(l), namespaces[0])
		add(podOwner(value(l)), namespaces[0])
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
// <daemonset>-<id> and <statefulset>-<number>. The made-up parts have no
// vowels, among others, so a name such as payment-redis isn't split.
var podName = regexp.MustCompile(`^(.+?)(-[bcdfghjklmnpqrstvwxz2456789]{6,10}-[bcdfghjklmnpqrstvwxz2456789]{5}|-[bcdfghjklmnpqrstvwxz2456789]{5}|-[0-9]+)$`)

// podOwner returns the name that the pod's owner probably has, or "".
func podOwner(pod string) string {
	if m := podName.FindStringSubmatch(pod); m != nil {
		return m[1]
	}
	return ""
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
	for _, n := range t.Names {
		if slices.ContainsFunc(refs, func(r mesh.ResourceRef) bool { return n.Name == r.Name && n.in(r.Namespace) }) ||
			n.inEvidence(f.RawEvidence, slices.ContainsFunc(refs, func(r mesh.ResourceRef) bool { return slices.Contains(n.Namespaces, r.Namespace) })) {
			return HowNamed, true
		}
	}
	if anyString(f.RawEvidence, func(v string) bool { return slices.Contains(t.Hosts, v) }) {
		return HowNamed, true
	}
	if f.Severity == mesh.SeverityInfo {
		return "", false
	}
	if slices.ContainsFunc(refs, func(r mesh.ResourceRef) bool { return slices.Contains(t.Namespaces, r.Namespace) }) {
		return HowNamespace, true
	}
	if f.Resource.Namespace == istiostate.DefaultRootNamespace {
		return HowMeshWide, true
	}
	return "", false
}

// in reports whether n can be in ns. Without a namespace in the alert it can
// be in any: its name still has to match.
func (n Named) in(ns string) bool {
	return len(n.Namespaces) == 0 || slices.Contains(n.Namespaces, ns)
}

// inEvidence looks for n as a host in the evidence, such as the destination
// of a route: reviews.shop.svc.cluster.local, or just reviews if the finding
// is in n's namespace.
func (n Named) inEvidence(evidence any, inNamespace bool) bool {
	return anyString(evidence, func(v string) bool {
		if inNamespace && v == n.Name {
			return true
		}
		rest, ok := strings.CutPrefix(v, n.Name+".")
		if !ok {
			return false
		}
		ns, after, _ := strings.Cut(rest, ".")
		if len(n.Namespaces) == 0 { // reviews.com is no Service
			return after == "svc" || strings.HasPrefix(after, "svc.")
		}
		return slices.Contains(n.Namespaces, ns) && (after == "" || after == "svc" || strings.HasPrefix(after, "svc."))
	})
}

func anyString(v any, ok func(string) bool) bool {
	switch v := v.(type) {
	case string:
		return ok(v)
	case map[string]any:
		for _, x := range v {
			if anyString(x, ok) {
				return true
			}
		}
	case []any:
		return slices.ContainsFunc(v, func(x any) bool { return anyString(x, ok) })
	}
	return false
}
