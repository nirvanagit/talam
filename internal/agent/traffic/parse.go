// Package traffic reads Envoy's own request counters from the mesh's proxies
// and adds them up into who calls whom (ADR-0015). It only reads: nothing in
// the mesh is configured, and no request is seen, only counts.
package traffic

import (
	"bufio"
	"fmt"
	"io"
	"math"
	"net/netip"
	"strconv"
	"strings"

	"github.com/nirvanagit/talam/pkg/mesh"
)

const (
	requestsMetric    = "istio_requests_total"
	connectionsMetric = "istio_tcp_connections_opened_total"
	maxLine           = 64 << 10
	maxName           = 253

	// addressLabel is a label the mesh's owner can have Istio add: the
	// address of a call to something the mesh doesn't know (ADR-0018).
	addressLabel = "talam_outside_address"
)

// key is a pair and which of its two proxies counted it.
type key struct {
	mesh.TrafficPair
	bySource bool
}

// maxPerProxy bounds how many pairs one proxy can add, so that a pod with a
// made-up proxy can't push out what the others say.
const maxPerProxy = 500

// maxAddresses is how many of them can be kept apart only by their outside
// address, so a pod that calls the whole internet still has room for the
// rest. Beyond that, calls count without their address.
const maxAddresses = 300

// parse adds up the counters in a proxy's Prometheus output by pair. A pair
// that isn't in last is left out, and cut is true, once there are
// maxPerProxy; any pair is once there are twice as many.
//
// What a proxy says about its own pod is taken from Kubernetes (p), not from
// the output, so a pod can't report calls to another workload. It can still
// make up who called it.
func parse(r io.Reader, p mesh.Proxy, last map[key]mesh.TrafficCounts) (out map[key]mesh.TrafficCounts, cut bool, err error) {
	out = map[key]mesh.TrafficCounts{}
	// Those known are counted first, so that new ones listed before them
	// can't take their places and push out the proxy's other calls.
	addresses := 0
	for k := range last {
		if _, address := mesh.SplitOutside(k.Outside); address != "" {
			addresses++
		}
	}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 4096), maxLine)
	for sc.Scan() {
		line := sc.Text()
		isRequests := strings.HasPrefix(line, requestsMetric+"{")
		if !isRequests && !strings.HasPrefix(line, connectionsMetric+"{") {
			continue
		}
		labels, n, err := parseSample(line)
		if err != nil {
			return nil, false, err
		}
		k, ok := keyFrom(labels, p)
		if !ok {
			continue
		}
		c, have := out[k]
		if host, address := mesh.SplitOutside(k.Outside); address != "" && !have {
			// One that was counted before keeps its place, or its whole
			// history would look like new calls to "unknown".
			if _, before := last[k]; !before && addresses >= maxAddresses {
				cut = true
				k.Outside = host
				c, have = out[k]
			} else if !before {
				addresses++
			}
		}
		if _, before := last[k]; !have && (len(out) >= 2*maxPerProxy || !before && len(out) >= maxPerProxy) {
			cut = true
			continue
		}
		if isRequests {
			c.Requests += n
			switch labels["response_code"] {
			case "401", "403":
				c.Denied += n
			case "404":
				c.NotFound += n
			}
		} else {
			c.Connections += n
		}
		out[k] = c
	}
	return out, cut, sc.Err()
}

// keyFrom says which pair a sample counts. Most calls are counted twice:
//
//	        caller's proxy          destination's proxy
//	web ──▶ reporter="source" ────▶ reporter="destination" ──▶ api
//
// The destination's proxy knows more: whether the call was encrypted, and
// the caller's certificate. Reader uses the caller's count only for
// destinations that have no proxy.
func keyFrom(l map[string]string, p mesh.Proxy) (key, bool) {
	switch l["reporter"] {
	case "destination":
		// Istio says "none" for anything but mutual TLS. So does this for any
		// other value: EncryptionUnknown means the caller's side counted
		// (see TrafficPair.Reporter).
		pair := mesh.TrafficPair{
			SourceNamespace: known(l["source_workload_namespace"]), SourceWorkload: known(l["source_workload"]),
			DestinationNamespace: p.Namespace, DestinationWorkload: p.Workload, Encryption: mesh.EncryptionNone,
		}
		if l["connection_security_policy"] == "mutual_tls" {
			pair.Encryption = mesh.EncryptionMutualTLS
			pair.SourcePrincipal = known(l["source_principal"])
			// The certificate proves the namespace; the label is a claim.
			if ns := principalNamespace(pair.SourcePrincipal); ns != "" {
				pair.SourceNamespace = ns
			}
		}
		return key{TrafficPair: pair}, true
	case "source":
		pair := mesh.TrafficPair{SourceNamespace: p.Namespace, SourceWorkload: p.Workload, Encryption: mesh.EncryptionUnknown}
		if wl := known(l["destination_workload"]); wl != "" {
			pair.DestinationNamespace, pair.DestinationWorkload = known(l["destination_workload_namespace"]), wl
			return key{pair, true}, true
		}
		host, name, ns := known(l["destination_service"]), known(l["destination_service_name"]), known(l["destination_service_namespace"])
		inCluster := ns != "" && strings.HasPrefix(host, name+"."+ns+".svc")
		switch code := l["response_code"]; {
		case p.Gateway && (name == "" || inCluster && (code == "401" || code == "403" || code == "404")):
			// The gateway answered by itself: it refused the call, or has no
			// route for it. The caller is outside the mesh.
			return key{TrafficPair: mesh.TrafficPair{DestinationNamespace: p.Namespace, DestinationWorkload: p.Workload, Encryption: mesh.EncryptionUnknown}}, true
		case inCluster && (l["response_flags"] != "-" || code == "503"):
			return key{}, false // the service had no pod to take the call
		case inCluster:
			// A Service whose pods Istio knows nothing about.
			pair.DestinationNamespace, pair.DestinationWorkload = ns, name
			return key{pair, true}, true
		}
		// The host the caller asked for: a ServiceEntry's, or anything else
		// if the mesh lets unknown hosts through.
		// A made-up host must not look like one with an address.
		host, _, _ = strings.Cut(host, " ")
		if pair.Outside = host; host == "" {
			pair.Outside = "unknown"
		}
		if a, err := netip.ParseAddrPort(l[addressLabel]); err == nil && a.Addr().Zone() == "" { // a zone can be any text
			pair.Outside = mesh.OutsideAt(pair.Outside, a.String())
		}
		return key{pair, true}, true
	}
	return key{}, false // waypoints: not supported yet
}

// known maps Istio's "unknown" to "", and cuts what can't be a real name.
func known(s string) string {
	if s == "unknown" {
		return ""
	}
	if len(s) > maxName {
		s = strings.ToValidUTF8(s[:maxName], "")
	}
	return s
}

// principalNamespace returns the namespace in spiffe://<domain>/ns/<ns>/sa/<sa>.
func principalNamespace(principal string) string {
	parts := strings.Split(strings.TrimPrefix(principal, "spiffe://"), "/")
	if len(parts) == 5 && parts[1] == "ns" && parts[3] == "sa" {
		return parts[2]
	}
	return ""
}

// parseSample reads one line of the Prometheus text format:
// name{label="value",...} 12
func parseSample(line string) (labels map[string]string, value uint64, err error) {
	bad := fmt.Errorf("not a Prometheus sample")
	i := strings.IndexByte(line, '{')
	if i < 0 {
		return nil, 0, bad
	}
	rest := line[i+1:]
	labels = make(map[string]string, 28)
	for {
		rest = strings.TrimLeft(rest, ", ")
		if after, ok := strings.CutPrefix(rest, "}"); ok {
			rest = after
			break
		}
		name, after, ok := strings.Cut(rest, `="`)
		if !ok {
			return nil, 0, bad
		}
		var b strings.Builder
		closed := false
		for j := 0; j < len(after); j++ {
			switch after[j] {
			case '\\':
				if j++; j < len(after) {
					if after[j] == 'n' {
						b.WriteByte('\n')
					} else {
						b.WriteByte(after[j])
					}
				}
				continue
			case '"':
				rest, closed = after[j+1:], true
			default:
				b.WriteByte(after[j])
				continue
			}
			break
		}
		if !closed {
			return nil, 0, bad
		}
		labels[name] = strings.ToValidUTF8(b.String(), "")
	}
	fields := strings.Fields(rest)
	if len(fields) == 0 {
		return nil, 0, bad
	}
	v, err := strconv.ParseFloat(fields[0], 64)
	if err != nil || math.IsNaN(v) || v < 0 || v > 1<<62 {
		return nil, 0, bad
	}
	return labels, uint64(v), nil
}
