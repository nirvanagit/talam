package telltale

import (
	"errors"
	"fmt"
	"slices"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	pb "github.com/nirvanagit/talam/api/telltale/v1"
	"github.com/nirvanagit/talam/pkg/mesh"
)

// maxInventoryString bounds each string of an inventory: an image tag is at
// most 128 bytes and a Kubernetes name 253.
const maxInventoryString = 253

// maxKubernetesVersions bounds how many versions of Kubernetes software one
// cluster may report. Each is compared with every CVE; real clusters run a few.
const maxKubernetesVersions = 1000

// NewInventoryReport builds a report of which mesh versions a cluster runs
// (ADR-0013). components must be in a stable order. Version is a hash of the
// content without the time, so an unchanged cluster has an unchanged version.
func NewInventoryReport(scannedAt time.Time, components []mesh.MeshComponent) *pb.InventoryReport {
	r := &pb.InventoryReport{}
	for _, c := range components {
		r.Components = append(r.Components, &pb.MeshComponent{
			Component: c.Component, ImageTag: c.ImageTag, Namespace: c.Namespace, Workload: c.Workload, Pods: uint32(c.Pods),
		})
	}
	r.Version = contentVersion(r)
	r.ScannedAt = timestamppb.New(scannedAt)
	return r
}

// InventoryFromProto validates an inventory report and converts it. An error
// means it is NACKed.
func InventoryFromProto(r *pb.InventoryReport) ([]mesh.MeshComponent, error) {
	if r.GetVersion() == "" || r.GetNonce() == "" {
		return nil, errors.New("version and nonce are required")
	}
	if err := r.GetScannedAt().CheckValid(); err != nil {
		return nil, fmt.Errorf("scanned_at: %w", err)
	}
	kube := map[[2]string]bool{}
	out := make([]mesh.MeshComponent, 0, len(r.GetComponents()))
	for i, c := range r.GetComponents() {
		if c.GetComponent() == "" || c.GetPods() == 0 {
			return nil, fmt.Errorf("component %d has no kind or no pods", i)
		}
		for _, s := range []string{c.GetComponent(), c.GetImageTag(), c.GetNamespace(), c.GetWorkload()} {
			if len(s) > maxInventoryString {
				return nil, fmt.Errorf("component %d has a value over %d bytes", i, maxInventoryString)
			}
		}
		if mesh.IsKubernetes(c.GetComponent()) {
			if kube[[2]string{c.GetComponent(), c.GetImageTag()}] = true; len(kube) > maxKubernetesVersions {
				return nil, fmt.Errorf("more than %d versions of Kubernetes software", maxKubernetesVersions)
			}
		}
		out = append(out, mesh.MeshComponent{
			Component: c.GetComponent(), ImageTag: c.GetImageTag(), Namespace: c.GetNamespace(), Workload: c.GetWorkload(), Pods: int(c.GetPods()),
		})
	}
	return out, nil
}

// DropKubernetes takes the versions of Kubernetes software out of r, for a
// server that knows only the mesh's.
func DropKubernetes(r *pb.InventoryReport) {
	r.Components = slices.DeleteFunc(r.Components, func(c *pb.MeshComponent) bool { return mesh.IsKubernetes(c.GetComponent()) })
}

// TrimInventoryReport makes r fit in max bytes by adding up the workloads of
// each component and version. Every version that runs is still reported; only
// where it runs is lost. It reports whether it had to.
func TrimInventoryReport(r *pb.InventoryReport, max int) bool {
	if proto.Size(r) <= max {
		return false
	}
	type key struct{ component, tag string }
	totals := map[key]*pb.MeshComponent{}
	var kept []*pb.MeshComponent
	for _, c := range r.Components {
		k := key{c.Component, c.ImageTag}
		if t, ok := totals[k]; ok {
			t.Pods += c.Pods
			continue
		}
		t := &pb.MeshComponent{Component: c.Component, ImageTag: c.ImageTag, Pods: c.Pods}
		totals[k] = t
		kept = append(kept, t)
	}
	r.Components = kept
	return true
}
