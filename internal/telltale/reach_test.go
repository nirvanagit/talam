package telltale

import (
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/nirvanagit/talam/pkg/mesh"
)

func testReach() mesh.WorkloadReach {
	open := mesh.Access{Verdict: mesh.AccessOpen, Why: "nothing stops it"}
	return mesh.WorkloadReach{Namespace: "shop", Kind: "Deployment", Name: "web", Pods: 2, ServiceAccount: "web", InMesh: true,
		ExposedBy: []string{"VirtualService shop/web"}, Internet: open, Metadata: open, KubeAPI: open, APIToken: true,
		Open: 1, Blocked: 3, Targets: []mesh.ReachTarget{{Namespace: "shop", Name: "cart", Ports: "80", Access: open}}}
}

func TestReachRoundTrip(t *testing.T) {
	want := []mesh.WorkloadReach{testReach()}
	r := NewReachReport(time.Now(), want)
	r.Nonce = "n"
	got, err := ReachFromProto(r)
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("%v\ngot  %+v\nwant %+v", err, got, want)
	}
	if later := NewReachReport(time.Now().Add(time.Hour), want); later.Version != r.Version {
		t.Error("the version depends on the time")
	}
}

func TestReachRefusesBadReports(t *testing.T) {
	for name, change := range map[string]func(*mesh.WorkloadReach){
		"no name":         func(w *mesh.WorkloadReach) { w.Name = "" },
		"no pods":         func(w *mesh.WorkloadReach) { w.Pods = 0 },
		"unknown verdict": func(w *mesh.WorkloadReach) { w.Internet.Verdict = "Fine" },
		"target verdict":  func(w *mesh.WorkloadReach) { w.Targets[0].Verdict = "" },
		"long name":       func(w *mesh.WorkloadReach) { w.Name = strings.Repeat("x", 1025) },
	} {
		w := testReach()
		change(&w)
		r := NewReachReport(time.Now(), []mesh.WorkloadReach{w})
		r.Nonce = "n"
		if _, err := ReachFromProto(r); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// Text that comes from the cluster is shortened, so one long value
	// doesn't get the whole report refused.
	w := testReach()
	w.Internet.Why = strings.Repeat("é", 2000) + "\xff"
	r := NewReachReport(time.Now(), []mesh.WorkloadReach{w})
	r.Nonce = "n"
	if _, err := ReachFromProto(r); err != nil {
		t.Error(err)
	}
}

func TestTrimReachReport(t *testing.T) {
	var list []mesh.WorkloadReach
	for i := range 200 {
		w := testReach()
		w.Name = fmt.Sprintf("w%d", i)
		if i != 150 {
			w.ExposedBy = nil
		}
		for range 50 {
			w.Targets = append(w.Targets, w.Targets[0])
		}
		list = append(list, w)
	}
	r := NewReachReport(time.Now(), list)
	if TrimReachReport(r, proto.Size(r)) {
		t.Error("trimmed a report that fits")
	}
	if !TrimReachReport(r, 60_000) || proto.Size(r) > 60_000 || len(r.Workloads) != 200 {
		t.Errorf("%d bytes, %d workloads", proto.Size(r), len(r.Workloads))
	}
	if !TrimReachReport(r, 5_000) || proto.Size(r) > 5_000 || len(r.Workloads) == 0 || r.Workloads[0].Name != "w150" || r.WorkloadsTotal != 200 {
		t.Errorf("%d bytes, %d workloads", proto.Size(r), len(r.Workloads))
	}
}
