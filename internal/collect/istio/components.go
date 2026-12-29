package istio

import (
	"cmp"
	"slices"
	"strings"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	"github.com/nirvanagit/talam/pkg/mesh"
)

// maxImageTag is the longest tag an image reference can have. Kubernetes
// doesn't check it, so a pod can name a longer one; it can't be pulled.
const maxImageTag = 128

// maxName is the longest name a Kubernetes object can have.
const maxName = 253

// meshComponents says which Istio software a pod runs and its versions, with
// Pods left at 0 (ADR-0013). It is empty for a pod that runs none, or that
// has finished. Only the image's tag is kept: its registry and name, and
// every other container's image, stay in the cluster.
func meshComponents(u *unstructured.Unstructured) (out []mesh.MeshComponent) {
	if phase := podPhase(u); phase == "Succeeded" || phase == "Failed" {
		return nil
	}
	add := func(kind, tag string) {
		out = append(out, mesh.MeshComponent{Component: kind, ImageTag: tag, Namespace: u.GetNamespace(), Workload: workloadName(u)})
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
				add(mesh.ComponentControlPlane, tag)
				apps++
			case name == "istio-proxy" && (app == "ztunnel" || strings.HasPrefix(base, "ztunnel")):
				add(mesh.ComponentZtunnel, tag)
			case name == "istio-proxy":
				add(mesh.ComponentGateway, tag)
			case field == "containers":
				apps++
			}
		}
	}
	for i := range out {
		if out[i].Component == mesh.ComponentGateway && apps > 0 {
			out[i].Component = mesh.ComponentSidecar
		}
	}
	return out
}

// splitImage returns an image reference's last path element and its tag, ""
// if it has none (a reference by digest only, or the implicit "latest").
func splitImage(image string) (base, tag string) {
	image, _, _ = strings.Cut(image, "@")
	image = image[strings.LastIndex(image, "/")+1:]
	base, tag, _ = strings.Cut(image, ":")
	if len(tag) > maxImageTag {
		tag = "(invalid tag)" // one bad pod mustn't get the whole report refused
	}
	return base, tag
}

// workloadName is the name of what created the pod.
func workloadName(u *unstructured.Unstructured) string {
	_, name := workload(u)
	return name
}

// workload is the kind and name of what created the pod: the Deployment
// rather than its ReplicaSet. A pod nothing owns is its own workload.
func workload(u *unstructured.Unstructured) (kind, name string) {
	for _, o := range u.GetOwnerReferences() {
		if o.Controller == nil || !*o.Controller {
			continue
		}
		if len(o.Name) > maxName || len(o.Kind) > maxName {
			break // Kubernetes doesn't check them; no real object has these
		}
		if hash := u.GetLabels()["pod-template-hash"]; o.Kind == "ReplicaSet" && hash != "" {
			if name, ok := strings.CutSuffix(o.Name, "-"+hash); ok {
				return "Deployment", name
			}
		}
		return o.Kind, o.Name
	}
	return "Pod", u.GetName()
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
