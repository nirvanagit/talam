package telltale

import (
	"cmp"
	"errors"
	"fmt"
	"maps"
	"slices"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	pb "github.com/nirvanagit/talam/api/telltale/v1"
	"github.com/nirvanagit/talam/pkg/mesh"
)

// maxTrafficString bounds each string of a traffic report. A SPIFFE identity
// is the longest: two Kubernetes names and a trust domain.
const maxTrafficString = 1024

var encryptions = map[mesh.Encryption]pb.Encryption{
	mesh.EncryptionUnknown:   pb.Encryption_ENCRYPTION_UNSPECIFIED,
	mesh.EncryptionMutualTLS: pb.Encryption_ENCRYPTION_MUTUAL_TLS,
	mesh.EncryptionNone:      pb.Encryption_ENCRYPTION_NONE,
}

// Traffic is a traffic report's content (ADR-0015).
type Traffic struct {
	ObservedAt           time.Time
	Epoch                string
	Edges                []mesh.TrafficEdge
	Proxies, Unreachable int
	Truncated            bool
}

// NewTrafficReport builds a report. Edges must be in a stable order.
func NewTrafficReport(t Traffic) *pb.TrafficReport {
	r := &pb.TrafficReport{Epoch: t.Epoch, Proxies: uint32(t.Proxies), Unreachable: uint32(t.Unreachable), Truncated: t.Truncated}
	for _, e := range t.Edges {
		r.Edges = append(r.Edges, &pb.TrafficEdge{
			SourceNamespace: e.SourceNamespace, SourceWorkload: e.SourceWorkload, SourcePrincipal: e.SourcePrincipal,
			DestinationNamespace: e.DestinationNamespace, DestinationWorkload: e.DestinationWorkload, Outside: e.Outside,
			Encryption: encryptions[e.Encryption],
			Requests:   e.Requests, Denied: e.Denied, NotFound: e.NotFound, Connections: e.Connections,
			DeniedInBursts: e.DeniedInBursts, NotFoundInBursts: e.NotFoundInBursts,
		})
	}
	r.Version = contentVersion(r)
	r.ObservedAt = timestamppb.New(t.ObservedAt)
	return r
}

// TrafficFromProto validates a traffic report and converts it. An error
// means it is NACKed.
func TrafficFromProto(r *pb.TrafficReport) (Traffic, error) {
	t := Traffic{Epoch: r.GetEpoch(), Proxies: int(r.GetProxies()), Unreachable: int(r.GetUnreachable()), Truncated: r.GetTruncated()}
	if r.GetVersion() == "" || r.GetNonce() == "" || t.Epoch == "" || len(t.Epoch) > maxTrafficString {
		return t, errors.New("version, nonce and epoch are required")
	}
	if err := r.GetObservedAt().CheckValid(); err != nil {
		return t, fmt.Errorf("observed_at: %w", err)
	}
	t.ObservedAt = r.GetObservedAt().AsTime()
	seen := make(map[mesh.TrafficPair]bool, len(r.GetEdges()))
	for i, e := range r.GetEdges() {
		p := pairFromProto(e)
		for _, s := range []string{p.SourceNamespace, p.SourceWorkload, p.SourcePrincipal, p.DestinationNamespace, p.DestinationWorkload, p.Outside} {
			if len(s) > maxTrafficString {
				return t, fmt.Errorf("edge %d has a value over %d bytes", i, maxTrafficString)
			}
		}
		if (p.DestinationWorkload == "") == (p.Outside == "") {
			return t, fmt.Errorf("edge %d must have either a destination workload or an outside destination", i)
		}
		if p.Encryption == "" {
			return t, fmt.Errorf("edge %d has an unknown encryption", i)
		}
		if seen[p] {
			return t, fmt.Errorf("edge %d is listed twice", i)
		}
		seen[p] = true
		t.Edges = append(t.Edges, mesh.TrafficEdge{TrafficPair: p, TrafficCounts: mesh.TrafficCounts{
			Requests: e.GetRequests(), Denied: e.GetDenied(), NotFound: e.GetNotFound(), Connections: e.GetConnections(),
			DeniedInBursts: e.GetDeniedInBursts(), NotFoundInBursts: e.GetNotFoundInBursts(),
		}})
	}
	return t, nil
}

// pairFromProto leaves Encryption empty if the value is unknown.
func pairFromProto(e *pb.TrafficEdge) mesh.TrafficPair {
	p := mesh.TrafficPair{
		SourceNamespace: e.GetSourceNamespace(), SourceWorkload: e.GetSourceWorkload(), SourcePrincipal: e.GetSourcePrincipal(),
		DestinationNamespace: e.GetDestinationNamespace(), DestinationWorkload: e.GetDestinationWorkload(), Outside: e.GetOutside(),
	}
	for name, v := range encryptions {
		if v == e.GetEncryption() {
			p.Encryption = name
		}
	}
	return p
}

// TrimTrafficReport makes r fit in max bytes and marks it truncated. It
// drops from the workload whose proxy takes up the most room, so that one
// that makes things up can't push out what others report: first the edges
// with the fewest refused or not-found calls, then the fewest calls. It
// reports whether it had to.
func TrimTrafficReport(r *pb.TrafficReport, max int) bool {
	size := proto.Size(r)
	if size <= max {
		return false
	}
	r.Truncated = true
	type group struct {
		edges []*pb.TrafficEdge
		size  int
	}
	groups := map[string]*group{}
	edgeSize := func(e *pb.TrafficEdge) int { return proto.Size(e) + 4 } // with its tag and length
	size = proto.Size(&pb.TrafficReport{Version: r.Version, Nonce: r.Nonce, ObservedAt: r.ObservedAt, Epoch: r.Epoch,
		Proxies: r.Proxies, Unreachable: r.Unreachable, Truncated: true})
	for _, e := range r.Edges {
		rep := pairFromProto(e).Reporter()
		if groups[rep] == nil {
			groups[rep] = &group{}
		}
		groups[rep].edges = append(groups[rep].edges, e)
		groups[rep].size += edgeSize(e)
		size += edgeSize(e)
	}
	for _, g := range groups {
		slices.SortStableFunc(g.edges, func(a, b *pb.TrafficEdge) int {
			return cmp.Or(cmp.Compare(b.Denied+b.NotFound, a.Denied+a.NotFound), cmp.Compare(b.Requests+b.Connections, a.Requests+a.Connections))
		})
	}
	for size > max {
		var most *group
		for _, g := range groups {
			if most == nil || g.size > most.size {
				most = g
			}
		}
		if most == nil || len(most.edges) == 0 {
			break
		}
		keep := len(most.edges) * 9 / 10
		for _, e := range most.edges[keep:] {
			most.size -= edgeSize(e)
			size -= edgeSize(e)
		}
		most.edges = most.edges[:keep]
	}
	r.Edges = nil
	for _, rep := range slices.Sorted(maps.Keys(groups)) {
		r.Edges = append(r.Edges, groups[rep].edges...)
	}
	return true
}
