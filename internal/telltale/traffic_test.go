package telltale

import (
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	pb "github.com/nirvanagit/talam/api/telltale/v1"
	"github.com/nirvanagit/talam/pkg/mesh"
)

func testTraffic() Traffic {
	return Traffic{ObservedAt: time.Now().UTC(), Epoch: "e", Proxies: 3, Unreachable: 1, Truncated: true, Edges: []mesh.TrafficEdge{
		{TrafficPair: mesh.TrafficPair{SourceNamespace: "shop", SourceWorkload: "web", SourcePrincipal: "spiffe://x", DestinationNamespace: "shop", DestinationWorkload: "api", Encryption: mesh.EncryptionMutualTLS},
			TrafficCounts: mesh.TrafficCounts{Requests: 4, Denied: 1, NotFound: 2, Connections: 3}},
		{TrafficPair: mesh.TrafficPair{SourceNamespace: "shop", SourceWorkload: "web", Outside: "example.com", Encryption: mesh.EncryptionUnknown}},
		{TrafficPair: mesh.TrafficPair{DestinationNamespace: "shop", DestinationWorkload: "api", Encryption: mesh.EncryptionNone}},
	}}
}

func TestTrafficRoundTrip(t *testing.T) {
	in := testTraffic()
	r := NewTrafficReport(in)
	r.Nonce = NewNonce()
	out, err := TrafficFromProto(r)
	if err != nil || !reflect.DeepEqual(in, out) {
		t.Errorf("got %+v, %v", out, err)
	}
	in.ObservedAt = in.ObservedAt.Add(time.Hour)
	if NewTrafficReport(in).Version != r.Version {
		t.Error("the version depends on the time")
	}
}

func TestMalformedTrafficIsRefused(t *testing.T) {
	for name, change := range map[string]func(*pb.TrafficReport){
		"no nonce":           func(r *pb.TrafficReport) { r.Nonce = "" },
		"no epoch":           func(r *pb.TrafficReport) { r.Epoch = "" },
		"no time":            func(r *pb.TrafficReport) { r.ObservedAt = nil },
		"no destination":     func(r *pb.TrafficReport) { r.Edges[0].DestinationWorkload = "" },
		"two destinations":   func(r *pb.TrafficReport) { r.Edges[0].Outside = "x" },
		"unknown encryption": func(r *pb.TrafficReport) { r.Edges[0].Encryption = 9 },
		"long name":          func(r *pb.TrafficReport) { r.Edges[1].Outside = strings.Repeat("x", maxTrafficString+1) },
		"listed twice":       func(r *pb.TrafficReport) { r.Edges = append(r.Edges, r.Edges[0]) },
	} {
		r := NewTrafficReport(testTraffic())
		r.Nonce = "n"
		change(r)
		if _, err := TrafficFromProto(r); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestOversizedTrafficKeepsWhatWasRefused(t *testing.T) {
	var in Traffic
	for i := range 1000 {
		e := mesh.TrafficEdge{TrafficPair: mesh.TrafficPair{SourceWorkload: "w", Outside: fmt.Sprint("host-", i), Encryption: mesh.EncryptionUnknown}}
		e.Requests = 1000
		if i == 777 {
			e.Requests, e.Denied = 1, 1
		}
		in.Edges = append(in.Edges, e)
	}
	r := NewTrafficReport(in)
	if !TrimTrafficReport(r, 4096) || proto.Size(r) > 4096 || !r.Truncated {
		t.Fatalf("%d bytes, truncated %t", proto.Size(r), r.Truncated)
	}
	if r.Edges[0].Outside != "host-777" {
		t.Errorf("first kept = %v", r.Edges[0])
	}
}

func TestTrimmingCantHideOtherWorkloads(t *testing.T) {
	r := &pb.TrafficReport{}
	for i := range 2000 { // one proxy, huge counts and long names
		r.Edges = append(r.Edges, &pb.TrafficEdge{SourceNamespace: "x", SourceWorkload: strings.Repeat("n", 200) + fmt.Sprint(i),
			DestinationNamespace: "shop", DestinationWorkload: "evil", Encryption: pb.Encryption_ENCRYPTION_NONE, Requests: 1 << 40, Denied: 1 << 40})
	}
	r.Edges = append(r.Edges, &pb.TrafficEdge{SourceNamespace: "shop", SourceWorkload: "web",
		DestinationNamespace: "shop", DestinationWorkload: "payments", Encryption: pb.Encryption_ENCRYPTION_MUTUAL_TLS, Requests: 1})
	if !TrimTrafficReport(r, 100_000) || proto.Size(r) > 100_000 || len(r.Edges) < 100 {
		t.Fatalf("%d edges, %d bytes", len(r.Edges), proto.Size(r))
	}
	if !slices.ContainsFunc(r.Edges, func(e *pb.TrafficEdge) bool { return e.DestinationWorkload == "payments" }) {
		t.Error("the other workload's edge is gone")
	}
}
