// Package traffic reads Envoy's own request counters from the mesh's proxies
// and adds them up into who calls whom (ADR-0015). It only reads: nothing in
// the mesh is configured, and no request is seen, only counts.
package traffic

import (
	"bufio"
	"fmt"
	"io"
	"math"
	"strconv"
	"strings"

	"github.com/nirvanagit/talam/pkg/mesh"
)

const (
	requestsMetric    = "istio_requests_total"
	connectionsMetric = "istio_tcp_connections_opened_total"
	maxLine           = 64 << 10
	maxName           = 253
)

// parse adds up the counters in a proxy's Prometheus output by pair.
// proxied says whether a workload has a proxy of its own.
//
// What a proxy says about its own pod is taken from Kubernetes (p), not from
// the output, so one pod can't report calls as if another had received them.
func parse(r io.Reader, p mesh.Proxy, proxied func(namespace, workload string) bool) (map[mesh.TrafficPair]mesh.TrafficCounts, error) {
	out := map[mesh.TrafficPair]mesh.TrafficCounts{}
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
			return nil, err
		}
		pair, ok := pairFrom(labels, p, proxied)
		if !ok {
			continue
		}
		c := out[pair]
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
		out[pair] = c
	}
	return out, sc.Err()
}

// pairFrom says which pair a sample counts, or ok false if another proxy
// counts the same calls.
//
//	        caller's proxy          destination's proxy
//	web ──▶ reporter="source" ────▶ reporter="destination" ──▶ api
//
// The destination's proxy knows more: whether the call was encrypted, and
// the caller's certificate. The caller's is used only for destinations that
// have no proxy.
func pairFrom(l map[string]string, p mesh.Proxy, proxied func(namespace, workload string) bool) (mesh.TrafficPair, bool) {
	switch l["reporter"] {
	case "destination":
		pair := mesh.TrafficPair{
			SourceNamespace: known(l["source_workload_namespace"]), SourceWorkload: known(l["source_workload"]),
			DestinationNamespace: p.Namespace, DestinationWorkload: p.Workload, Encryption: mesh.EncryptionUnknown,
		}
		switch l["connection_security_policy"] {
		case "mutual_tls":
			pair.Encryption = mesh.EncryptionMutualTLS
			pair.SourcePrincipal = known(l["source_principal"])
			// The certificate proves the namespace; the label is a claim.
			if ns := principalNamespace(pair.SourcePrincipal); ns != "" {
				pair.SourceNamespace = ns
			}
		case "none":
			pair.Encryption = mesh.EncryptionNone
		}
		return pair, true
	case "source":
		pair := mesh.TrafficPair{SourceNamespace: p.Namespace, SourceWorkload: p.Workload, Encryption: mesh.EncryptionUnknown}
		ns, wl := known(l["destination_workload_namespace"]), known(l["destination_workload"])
		if wl != "" {
			if proxied(ns, wl) {
				return pair, false
			}
			pair.DestinationNamespace, pair.DestinationWorkload = ns, wl
			return pair, true
		}
		// The service is the host the caller asked for. Its name is a
		// catch-all cluster when Istio doesn't know the host.
		host, name := known(l["destination_service"]), known(l["destination_service_name"])
		if name == "" && p.Gateway {
			// A gateway that sent the call nowhere: it refused it, or has no
			// route for it. The caller is outside the mesh.
			return mesh.TrafficPair{DestinationNamespace: p.Namespace, DestinationWorkload: p.Workload, Encryption: mesh.EncryptionUnknown}, true
		}
		if pair.Outside = host; host == "" {
			pair.Outside = "unknown"
		}
		return pair, true
	}
	return mesh.TrafficPair{}, false // waypoints: not supported yet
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
