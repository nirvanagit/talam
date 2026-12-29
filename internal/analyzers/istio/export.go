package istio

import "github.com/nirvanagit/talam/pkg/mesh"

// How Istio and Kubernetes read Services, for the blast-radius report
// (internal/reach).

// ServedOverTCP is servedOverTCP.
func ServedOverTCP(sp mesh.ServicePort) bool { return servedOverTCP(sp) }

// PodPort is podPort.
func PodPort(p mesh.Pod, sp mesh.ServicePort) (string, bool) { return podPort(p, sp) }

// ParseHost is parseHost.
func ParseHost(host, defaultNamespace string) (svc, ns string, ok bool) {
	return parseHost(host, defaultNamespace)
}
