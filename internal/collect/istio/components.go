package istio

import (
	"cmp"
	"slices"
	"strings"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	"github.com/nirvanagit/talam/pkg/mesh"
)

// meshComponent says which Istio software a pod runs and its version, with
// Pods left at 0 (ADR-0013). ok is false for a pod that runs none, or that
// has finished. Only the image's tag is kept: its registry and name, and
// every other container's image, stay in the cluster.
func meshComponent(u *unstructured.Unstructured) (c mesh.MeshComponent, ok bool) {
	if phase := podPhase(u); phase == "Succeeded" || phase == "Failed" {
		return c, false
	}
	app := u.GetLabels()["app"]
	apps := 0 // containers that aren't the proxy
	for _, field := range []string{"initContainers", "containers"} {
		list, _, _ := unstructured.NestedSlice(u.Object, "spec", field)
		for _, item := range list {
			cm, isMap := item.(map[string]any)
			if !isMap {
				continue
			}
			name, _, _ := unstructured.NestedString(cm, "name")
			image, _, _ := unstructured.NestedString(cm, "image")
			base, tag := splitImage(image)
			switch {
			case name == "discovery" && (app == "istiod" || strings.HasPrefix(base, "pilot")):
				c.Component, c.ImageTag = mesh.ComponentControlPlane, tag
			case name == "istio-proxy" && (app == "ztunnel" || strings.HasPrefix(base, "ztunnel")):
				c.Component, c.ImageTag = mesh.ComponentZtunnel, tag
			case name == "istio-proxy":
				c.Component, c.ImageTag = mesh.ComponentGateway, tag
			case field == "containers":
				apps++
			}
		}
	}
	if c.Component == "" {
		return c, false
	}
	if c.Component == mesh.ComponentGateway && apps > 0 {
		c.Component = mesh.ComponentSidecar
	}
	c.Namespace, c.Workload = u.GetNamespace(), workloadName(u)
	return c, true
}

// splitImage returns an image reference's last path element and its tag, ""
// if it has none (a reference by digest only, or the implicit "latest").
func splitImage(image string) (base, tag string) {
	image, _, _ = strings.Cut(image, "@")
	image = image[strings.LastIndex(image, "/")+1:]
	base, tag, _ = strings.Cut(image, ":")
	return base, tag
}

// workloadName is the name of what created the pod: the Deployment rather
// than its ReplicaSet. A pod nothing owns is its own workload.
func workloadName(u *unstructured.Unstructured) string {
	for _, o := range u.GetOwnerReferences() {
		if o.Controller == nil || !*o.Controller {
			continue
		}
		if hash := u.GetLabels()["pod-template-hash"]; o.Kind == "ReplicaSet" && hash != "" {
			return strings.TrimSuffix(o.Name, "-"+hash)
		}
		return o.Name
	}
	return u.GetName()
}

// sortedComponents turns the counts into a stable list.
func sortedComponents(counts map[mesh.MeshComponent]int) []mesh.MeshComponent {
	out := make([]mesh.MeshComponent, 0, len(counts))
	for c, n := range counts {
		c.Pods = n
		out = append(out, c)
	}
	slices.SortFunc(out, func(a, b mesh.MeshComponent) int {
		return cmp.Or(cmp.Compare(a.Component, b.Component), cmp.Compare(a.ImageTag, b.ImageTag),
			cmp.Compare(a.Namespace, b.Namespace), cmp.Compare(a.Workload, b.Workload))
	})
	return out
}
