package telltale

import (
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	pb "github.com/nirvanagit/talam/api/telltale/v1"
	"github.com/nirvanagit/talam/pkg/mesh"
)

func TestInventoryRoundTrip(t *testing.T) {
	in := []mesh.MeshComponent{{Component: mesh.ComponentSidecar, ImageTag: "1.30.3", Namespace: "shop", Workload: "web", Pods: 2}}
	r := NewInventoryReport(time.Now(), in)
	if later := NewInventoryReport(time.Now().Add(time.Hour), in); later.Version != r.Version {
		t.Error("the version depends on the scan time")
	}
	if NewInventoryReport(time.Now(), nil).Version == r.Version {
		t.Error("the version doesn't depend on the content")
	}
	r.Nonce = NewNonce()
	out, err := InventoryFromProto(r)
	if err != nil || !reflect.DeepEqual(in, out) {
		t.Errorf("got %+v, %v", out, err)
	}
}

func TestMalformedInventoriesAreRefused(t *testing.T) {
	ok := &pb.MeshComponent{Component: "sidecar", ImageTag: "1.30.3", Pods: 1}
	for name, r := range map[string]*pb.InventoryReport{
		"no nonce":   {Version: "v", Components: []*pb.MeshComponent{ok}},
		"no version": {Nonce: "n", Components: []*pb.MeshComponent{ok}},
		"no kind":    {Version: "v", Nonce: "n", Components: []*pb.MeshComponent{{Pods: 1}}},
		"no pods":    {Version: "v", Nonce: "n", Components: []*pb.MeshComponent{{Component: "sidecar"}}},
		"long tag":   {Version: "v", Nonce: "n", Components: []*pb.MeshComponent{{Component: "sidecar", Pods: 1, ImageTag: strings.Repeat("x", 254)}}},
	} {
		if _, err := InventoryFromProto(r); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestOversizedInventoryKeepsEveryVersion(t *testing.T) {
	var in []mesh.MeshComponent
	for i := range 1000 {
		in = append(in, mesh.MeshComponent{Component: mesh.ComponentSidecar, ImageTag: fmt.Sprintf("1.30.%d", i%2), Namespace: "n", Workload: fmt.Sprint("w", i), Pods: 3})
	}
	r := NewInventoryReport(time.Now(), in)
	if TrimInventoryReport(proto.Clone(r).(*pb.InventoryReport), 1<<20) {
		t.Error("trimmed a report that fits")
	}
	if !TrimInventoryReport(r, 4096) || proto.Size(r) > 4096 {
		t.Fatalf("still %d bytes", proto.Size(r))
	}
	if len(r.Components) != 2 || r.Components[0].Pods != 1500 || r.Components[1].Pods != 1500 || r.Components[0].Workload != "" {
		t.Errorf("got %v", r.Components)
	}
}

func TestTooManyKubernetesVersionsAreRefused(t *testing.T) {
	report := func(component string, n int) *pb.InventoryReport {
		var c []mesh.MeshComponent
		for i := range n {
			c = append(c, mesh.MeshComponent{Component: component, ImageTag: fmt.Sprintf("v1.0.%d", i), Pods: 1})
		}
		r := NewInventoryReport(time.Now(), c)
		r.Nonce = "n"
		return r
	}
	if _, err := InventoryFromProto(report(mesh.ComponentKubelet, maxKubernetesVersions+1)); err == nil {
		t.Error("accepted")
	}
	for component, n := range map[string]int{mesh.ComponentKubelet: maxKubernetesVersions, mesh.ComponentSidecar: maxKubernetesVersions + 1} {
		if _, err := InventoryFromProto(report(component, n)); err != nil {
			t.Errorf("%s: %v", component, err)
		}
	}
}
