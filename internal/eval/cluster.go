// Package eval measures how accurate talam's LLM explanations and proposals
// are, on the misconfigurations of the scenario lab (deploy/scenarios). It
// needs no cluster: it loads the same YAML files into a fake API server and
// runs the real collector, analyzers and LLM gateway on it. Only the LLM is
// remote. cmd/talam-eval runs it.
//
// What it doesn't cover: the read-only tool calls that talam-server makes
// before explaining, incidents that were reopened, and anything that needs
// real Envoy proxies.
package eval

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"time"

	jsonpatch "gopkg.in/evanphx/json-patch.v4"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/util/yaml"
	"k8s.io/client-go/dynamic"
	dynamicfake "k8s.io/client-go/dynamic/fake"

	analyzers "github.com/nirvanagit/talam/internal/analyzers/istio"
	collect "github.com/nirvanagit/talam/internal/collect/istio"
	"github.com/nirvanagit/talam/pkg/api"
	"github.com/nirvanagit/talam/pkg/mesh"
)

func gvr(group, resource string) schema.GroupVersionResource {
	return schema.GroupVersionResource{Group: group, Version: "v1", Resource: resource}
}

const (
	networking = "networking.istio.io"
	security   = "security.istio.io"
)

var resources = map[string]schema.GroupVersionResource{
	"Namespace": gvr("", "namespaces"), "Service": gvr("", "services"), "Pod": gvr("", "pods"), "Node": gvr("", "nodes"),
	"DestinationRule": gvr(networking, "destinationrules"), "VirtualService": gvr(networking, "virtualservices"),
	"Gateway": gvr(networking, "gateways"), "ServiceEntry": gvr(networking, "serviceentries"),
	"PeerAuthentication": gvr(security, "peerauthentications"), "AuthorizationPolicy": gvr(security, "authorizationpolicies"),
	"NetworkPolicy": gvr("networking.k8s.io", "networkpolicies"), "EndpointSlice": gvr("discovery.k8s.io", "endpointslices"),
}

// Cluster is a fake cluster that holds one scenario.
type Cluster struct {
	client  dynamic.Interface
	started time.Time
	version int
}

// Load builds the cluster of a case: the healthy baseline, the case's own
// files on top, and the pods that its Deployments would run.
func Load(dir string, c Case) (*Cluster, error) {
	kinds := map[schema.GroupVersionResource]string{}
	for kind, r := range resources {
		kinds[r] = kind + "List"
	}
	cl := &Cluster{
		client:  dynamicfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), kinds),
		started: time.Now().Add(-2 * time.Hour).UTC().Truncate(time.Second),
	}
	gateway := pod("istio-system", "istio-ingressgateway-6d8f7c9b4-x2k9p", map[string]any{"istio": "ingressgateway"}, []any{map[string]any{"name": "istio-proxy"}}, true, cl.started)
	if err := cl.apply(gateway); err != nil {
		return nil, err
	}
	injected := map[string]bool{}
	for _, file := range []string{"00-healthy.yaml", c.File} {
		objects, err := read(filepath.Join(dir, file))
		if err != nil {
			return nil, err
		}
		for _, o := range objects {
			switch o.GetKind() {
			case "Namespace":
				injected[o.GetName()] = o.GetLabels()["istio-injection"] == "enabled"
				if c.LabeledLater == o.GetName() {
					o.SetLabels(map[string]string{"istio-injection": "enabled"})
				}
			case "Deployment":
				o = podOf(o, injected[o.GetNamespace()], o.GetName() != c.NotReady, cl.started)
			}
			if err := cl.apply(o); err != nil {
				return nil, fmt.Errorf("%s: %w", file, err)
			}
		}
	}
	return cl, nil
}

func read(path string) ([]*unstructured.Unstructured, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var out []*unstructured.Unstructured
	for dec := yaml.NewYAMLOrJSONDecoder(bytes.NewReader(b), 4096); ; {
		u := &unstructured.Unstructured{}
		if err := dec.Decode(&u.Object); errors.Is(err, io.EOF) {
			return out, nil
		} else if err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		if len(u.Object) > 0 {
			// Through JSON, so that numbers have the types the API server's
			// objects have.
			raw, err := json.Marshal(u.Object)
			if err != nil {
				return nil, err
			}
			if err := u.UnmarshalJSON(raw); err != nil {
				return nil, fmt.Errorf("%s: %w", path, err)
			}
			out = append(out, u)
		}
	}
}

// podOf is the one pod a Deployment of the lab runs.
func podOf(d *unstructured.Unstructured, injected, ready bool, created time.Time) *unstructured.Unstructured {
	labels, _, _ := unstructured.NestedMap(d.Object, "spec", "template", "metadata", "labels")
	containers, _, _ := unstructured.NestedSlice(d.Object, "spec", "template", "spec", "containers")
	if injected {
		containers = append(containers, map[string]any{"name": "istio-proxy"})
	}
	return pod(d.GetNamespace(), d.GetName()+"-7c5d8f6b9-q4wzt", labels, containers, ready, created)
}

func pod(ns, name string, labels map[string]any, containers []any, ready bool, created time.Time) *unstructured.Unstructured {
	status := "True"
	if !ready {
		status = "False"
	}
	at := created.Format(time.RFC3339)
	return &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "v1", "kind": "Pod",
		"metadata": map[string]any{"namespace": ns, "name": name, "labels": labels},
		"spec":     map[string]any{"containers": containers},
		"status": map[string]any{"phase": "Running", "startTime": at,
			"conditions": []any{map[string]any{"type": "Ready", "status": status, "lastTransitionTime": at}}},
	}}
}

// apply creates or replaces an object, like kubectl apply does for files
// that hold whole objects.
func (cl *Cluster) apply(o *unstructured.Unstructured) error {
	r, ok := resources[o.GetKind()]
	if !ok {
		return fmt.Errorf("kind %s isn't supported by the test cluster", o.GetKind())
	}
	ctx := context.Background()
	cl.version++
	o.SetResourceVersion(strconv.Itoa(1000 + cl.version))
	o.SetCreationTimestamp(metav1.NewTime(cl.started.Add(time.Duration(cl.version) * time.Second)))
	client := cl.client.Resource(r).Namespace(o.GetNamespace())
	old, err := client.Get(ctx, o.GetName(), metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		_, err = client.Create(ctx, o, metav1.CreateOptions{})
		return err
	} else if err != nil {
		return err
	}
	o.SetCreationTimestamp(old.GetCreationTimestamp())
	_, err = client.Update(ctx, o, metav1.UpdateOptions{})
	return err
}

// Findings runs talam's collector and every analyzer.
func (cl *Cluster) Findings() ([]mesh.Finding, error) {
	ctx := context.Background()
	snap, err := collect.NewCollector(cl.client, "eval").Snapshot(ctx)
	if err != nil {
		return nil, err
	}
	if len(snap.Unavailable) > 0 {
		return nil, fmt.Errorf("not collected: %v", snap.Unavailable)
	}
	var out []mesh.Finding
	for _, a := range analyzers.All() {
		f, err := a.Analyze(ctx, snap)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", a.ID(), err)
		}
		out = append(out, f...)
	}
	return out, nil
}

// Get returns a resource as it is now.
func (cl *Cluster) Get(ref mesh.ResourceRef) (*unstructured.Unstructured, error) {
	r, ok := resources[ref.Kind]
	if !ok {
		return nil, fmt.Errorf("the test cluster has no kind %s", ref.Kind)
	}
	return cl.client.Resource(r).Namespace(ref.Namespace).Get(context.Background(), ref.Name, metav1.GetOptions{})
}

// Apply applies a proposal's patch as it is, including its test of the
// resource version, and refuses a result that Istio's validation would.
func (cl *Cluster) Apply(p *api.RemediationProposal) error {
	live, err := cl.Get(p.Target)
	if err != nil {
		return err
	}
	doc, err := live.MarshalJSON()
	if err != nil {
		return err
	}
	raw, err := json.Marshal(p.Patch)
	if err != nil {
		return err
	}
	patch, err := jsonpatch.DecodePatch(raw)
	if err != nil {
		return err
	}
	if doc, err = patch.Apply(doc); err != nil {
		return err
	}
	patched := &unstructured.Unstructured{}
	if err := patched.UnmarshalJSON(doc); err != nil {
		return err
	}
	if err := valid(patched); err != nil {
		return err
	}
	return cl.apply(patched)
}

// valid checks the parts of Istio's validation that a patch which removes
// something can break.
func valid(o *unstructured.Unstructured) error {
	if o.GetKind() == "DestinationRule" {
		if p, found, _ := unstructured.NestedFieldNoCopy(o.Object, "spec", "trafficPolicy"); found {
			if m, _ := p.(map[string]any); len(m) == 0 {
				return errors.New("invalid: traffic policy must have at least one field")
			}
		}
	}
	if o.GetKind() != "VirtualService" {
		return nil
	}
	total := 0
	for _, proto := range []string{"http", "tcp", "tls"} {
		routes, _, _ := unstructured.NestedSlice(o.Object, "spec", proto)
		total += len(routes)
		for i, r := range routes {
			m, _ := r.(map[string]any)
			dests, _ := m["route"].([]any)
			if len(dests) == 0 && m["redirect"] == nil && m["directResponse"] == nil && m["delegate"] == nil {
				return fmt.Errorf("invalid: spec.%s[%d] has no destination", proto, i)
			}
			for _, d := range dests {
				dm, _ := d.(map[string]any)
				if host, _, _ := unstructured.NestedString(dm, "destination", "host"); host == "" {
					return fmt.Errorf("invalid: spec.%s[%d] has a destination without a host", proto, i)
				}
			}
		}
	}
	if total == 0 {
		return errors.New("invalid: the VirtualService has no routes left")
	}
	return nil
}

// fingerprints lists the distinct problems among findings.
func fingerprints(fs []mesh.Finding) []string {
	var out []string
	for _, f := range fs {
		if id := f.AnalyzerID + " on " + f.Resource.String(); !slices.Contains(out, id) {
			out = append(out, id)
		}
	}
	return out
}
