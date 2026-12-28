package istio

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/nirvanagit/talam/pkg/mesh"
)

// istioProtocol returns the protocol Istio gives a Service port, as istiod's
// kube.ConvertProtocol does: UDP from the L4 protocol, then appProtocol
// (including Kubernetes' standard names), then the name's prefix before
// the first "-", case-insensitive. Unnamed ports on a few well-known
// numbers are TCP. "" means Istio doesn't know and sniffs the protocol.
func istioProtocol(sp mesh.ServicePort) string {
	if strings.EqualFold(sp.Protocol, "UDP") {
		return "UDP"
	}
	name := sp.Name
	if sp.AppProtocol != "" {
		name = sp.AppProtocol
		switch name {
		case "kubernetes.io/h2c":
			return "HTTP2"
		case "kubernetes.io/ws":
			return "HTTP"
		case "kubernetes.io/wss":
			return "HTTPS"
		}
	}
	if len(name) >= len("grpc-web") && strings.EqualFold(name[:len("grpc-web")], "grpc-web") {
		return "GRPC-Web"
	}
	if i := strings.IndexByte(name, '-'); i >= 0 {
		name = name[:i]
	}
	switch strings.ToLower(name) {
	case "tcp":
		return "TCP"
	case "udp":
		return "UDP"
	case "grpc":
		return "GRPC"
	case "http":
		return "HTTP"
	case "http_proxy":
		return "HTTP_PROXY"
	case "http2":
		return "HTTP2"
	case "https":
		return "HTTPS"
	case "tls":
		return "TLS"
	case "mongo":
		return "Mongo"
	case "redis":
		return "Redis"
	case "mysql":
		return "MySQL"
	}
	switch sp.Port {
	case 25, 53, 3306, 27017: // SMTP, DNS, MySQL, MongoDB
		return "TCP"
	}
	return ""
}

// servedOverTCP reports whether a sidecar serves the port through its TCP
// filter chain only, with no HTTP processing (protocol.IsTCP in istiod).
// Unknown protocols are sniffed and get both chains, so they're excluded.
func servedOverTCP(sp mesh.ServicePort) bool {
	if sp.Protocol != "" && !strings.EqualFold(sp.Protocol, "TCP") {
		return false // UDP or SCTP: the sidecar doesn't proxy it
	}
	switch istioProtocol(sp) {
	case "TCP", "HTTPS", "TLS", "Mongo", "Redis", "MySQL":
		return true
	}
	return false
}

// podPort resolves a Service port's targetPort on one pod: a number as is,
// a name through the pod's named container ports, as Kubernetes does per
// pod. ok is false when the pod has no port of that name, in which case
// Kubernetes sends it no traffic for this Service port. An empty
// targetPort resolves to "".
func podPort(p mesh.Pod, sp mesh.ServicePort) (string, bool) {
	if sp.TargetPort == "" {
		return "", true
	}
	if _, err := strconv.Atoi(sp.TargetPort); err == nil {
		return sp.TargetPort, true
	}
	if n, ok := p.NamedPorts[sp.TargetPort]; ok {
		return fmt.Sprint(n), true
	}
	return "", false
}
