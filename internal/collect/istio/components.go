package istio

import (
	"cmp"
	"regexp"
	"slices"
	"strings"
	"time"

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
	if tag, ok := ingressNginx(u); ok {
		add(mesh.ComponentIngressNginx, tag)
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

// ingressNginx returns the version of the ingress-nginx controller a pod
// runs, if it runs one. The Kubernetes project publishes it, and its
// vulnerabilities are in Kubernetes' CVE feed.
func ingressNginx(u *unstructured.Unstructured) (tag string, ok bool) {
	labelled := u.GetLabels()["app.kubernetes.io/name"] == "ingress-nginx"
	list, _, _ := unstructured.NestedSlice(u.Object, "spec", "containers")
	for _, item := range list {
		cm, isMap := item.(map[string]any)
		if !isMap {
			continue
		}
		name, _, _ := unstructured.NestedString(cm, "name")
		image, _, _ := unstructured.NestedString(cm, "image")
		base, tag := splitImage(image)
		if labelled && name == "controller" || strings.Contains(image, "ingress-nginx/controller") || strings.HasPrefix(base, "nginx-ingress-controller") {
			return tag, true
		}
	}
	return "", false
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

// versionTag bounds a version Kubernetes reports as splitImage does a tag.
func versionTag(v string) string {
	if len(v) > maxImageTag {
		return "(invalid version)"
	}
	return v
}

var cronJobRun = regexp.MustCompile(`-\d{8,10}$`)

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
		switch o.Kind {
		case "ReplicaSet": // of a Deployment, or of an Argo Rollout
			for label, kind := range map[string]string{"pod-template-hash": "Deployment", "rollouts-pod-template-hash": "Rollout"} {
				if hash := u.GetLabels()[label]; hash != "" {
					if name, ok := strings.CutSuffix(o.Name, "-"+hash); ok {
						return kind, name
					}
				}
			}
		case "Job": // of a CronJob, which adds the time of the run
			if name := cronJobRun.ReplaceAllString(o.Name, ""); name != o.Name {
				return "CronJob", name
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

// proxy returns the pod's Envoy if traffic counts can be read from it. A
// pod on the host's network has the node's address, so what answers there
// may not be its proxy.
func proxy(u *unstructured.Unstructured, comps []mesh.MeshComponent) (mesh.Proxy, bool) {
	ip := nestedString(u, "status", "podIP")
	if podPhase(u) != "Running" || ip == "" || hostNetwork(u) {
		return mesh.Proxy{}, false
	}
	for _, c := range comps {
		if c.Component != mesh.ComponentSidecar && c.Component != mesh.ComponentGateway {
			continue
		}
		started, _ := time.Parse(time.RFC3339, nestedString(u, "status", "startTime"))
		return mesh.Proxy{Namespace: u.GetNamespace(), Pod: u.GetName(), UID: string(u.GetUID()), Workload: c.Workload,
			IP: ip, Gateway: c.Component == mesh.ComponentGateway, StartedAt: started}, true
	}
	return mesh.Proxy{}, false
}
