package telltale

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	pb "github.com/nirvanagit/talam/api/telltale/v1"
	"github.com/nirvanagit/talam/pkg/mesh"
)

// maxReachString bounds each string of a blast-radius report.
const maxReachString = 1024

var verdicts = []string{mesh.AccessBlocked, mesh.AccessUnknown, mesh.AccessLimited, mesh.AccessOpen}

// NewReachReport builds a report of what each workload could reach
// (ADR-0014). workloads must be in a stable order. Version is a hash of the
// content without the time.
func NewReachReport(scannedAt time.Time, workloads []mesh.WorkloadReach) *pb.ReachReport {
	r := &pb.ReachReport{WorkloadsTotal: uint32(len(workloads))}
	for _, w := range workloads {
		pw := &pb.WorkloadReach{
			Namespace: w.Namespace, Kind: w.Kind, Name: w.Name, Pods: uint32(w.Pods), ServiceAccount: w.ServiceAccount,
			InMesh: w.InMesh, Internet: accessProto(w.Internet), Metadata: accessProto(w.Metadata),
			KubeApi: accessProto(w.KubeAPI), ApiToken: w.APIToken,
			Open: uint32(w.Open), Limited: uint32(w.Limited), Unknown: uint32(w.Unknown), Blocked: uint32(w.Blocked),
		}
		for _, e := range w.ExposedBy {
			pw.ExposedBy = append(pw.ExposedBy, clip(e))
		}
		for _, t := range w.Targets {
			pw.Targets = append(pw.Targets, &pb.ReachTarget{Namespace: t.Namespace, Name: t.Name, Ports: t.Ports, Access: accessProto(t.Access)})
		}
		r.Workloads = append(r.Workloads, pw)
	}
	r.Version = contentVersion(r)
	r.ScannedAt = timestamppb.New(scannedAt)
	return r
}

func accessProto(a mesh.Access) *pb.Access { return &pb.Access{Verdict: a.Verdict, Why: clip(a.Why)} }

// clip shortens s to what the server accepts, as valid UTF-8.
func clip(s string) string {
	s = strings.ToValidUTF8(s, "?")
	if len(s) <= maxReachString {
		return s
	}
	n := maxReachString - len("…")
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n] + "…"
}

// ReachFromProto validates a blast-radius report and converts it. An error
// means it is NACKed.
func ReachFromProto(r *pb.ReachReport) ([]mesh.WorkloadReach, error) {
	if r.GetVersion() == "" || r.GetNonce() == "" {
		return nil, errors.New("version and nonce are required")
	}
	if err := r.GetScannedAt().CheckValid(); err != nil {
		return nil, fmt.Errorf("scanned_at: %w", err)
	}
	if int(r.GetWorkloadsTotal()) < len(r.GetWorkloads()) {
		return nil, errors.New("workloads_total is lower than the number of workloads")
	}
	out := make([]mesh.WorkloadReach, 0, len(r.GetWorkloads()))
	for i, w := range r.GetWorkloads() {
		if w.GetNamespace() == "" || w.GetName() == "" || w.GetPods() == 0 {
			return nil, fmt.Errorf("workload %d has no namespace, name or pods", i)
		}
		texts := append([]string{w.GetNamespace(), w.GetKind(), w.GetName(), w.GetServiceAccount()}, w.GetExposedBy()...)
		access := []*pb.Access{w.GetInternet(), w.GetMetadata(), w.GetKubeApi()}
		mw := mesh.WorkloadReach{
			Namespace: w.GetNamespace(), Kind: w.GetKind(), Name: w.GetName(), Pods: int(w.GetPods()), ServiceAccount: w.GetServiceAccount(),
			InMesh: w.GetInMesh(), ExposedBy: w.GetExposedBy(), Internet: accessFrom(w.GetInternet()), Metadata: accessFrom(w.GetMetadata()),
			KubeAPI: accessFrom(w.GetKubeApi()), APIToken: w.GetApiToken(),
			Open: int(w.GetOpen()), Limited: int(w.GetLimited()), Unknown: int(w.GetUnknown()), Blocked: int(w.GetBlocked()),
		}
		for _, t := range w.GetTargets() {
			texts = append(texts, t.GetNamespace(), t.GetName(), t.GetPorts())
			access = append(access, t.GetAccess())
			mw.Targets = append(mw.Targets, mesh.ReachTarget{Namespace: t.GetNamespace(), Name: t.GetName(), Ports: t.GetPorts(), Access: accessFrom(t.GetAccess())})
		}
		for _, a := range access {
			if !slices.Contains(verdicts, a.GetVerdict()) {
				return nil, fmt.Errorf("workload %d has the unknown verdict %.40q", i, a.GetVerdict())
			}
			texts = append(texts, a.GetWhy())
		}
		for _, s := range texts {
			if len(s) > maxReachString {
				return nil, fmt.Errorf("workload %d has a value over %d bytes", i, maxReachString)
			}
		}
		out = append(out, mw)
	}
	return out, nil
}

func accessFrom(a *pb.Access) mesh.Access {
	return mesh.Access{Verdict: a.GetVerdict(), Why: a.GetWhy()}
}

// TrimReachReport makes r fit in max bytes: it first names fewer targets per
// workload, whose counts stay complete, and then leaves out the workloads
// that reach least. It reports whether it had to.
func TrimReachReport(r *pb.ReachReport, max int) bool {
	if proto.Size(r) <= max {
		return false
	}
	for _, keep := range []int{50, 20, 5, 0} {
		for _, w := range r.Workloads {
			if len(w.Targets) > keep {
				w.Targets = w.Targets[:keep]
			}
		}
		if proto.Size(r) <= max {
			return true
		}
	}
	slices.SortStableFunc(r.Workloads, func(a, b *pb.WorkloadReach) int { return rank(b) - rank(a) })
	for len(r.Workloads) > 0 && proto.Size(r) > max {
		r.Workloads = r.Workloads[:len(r.Workloads)*3/4]
	}
	return true
}

// rank orders workloads by how much depends on them: those reachable from
// outside, then those that can connect to the internet, then by targets.
func rank(w *pb.WorkloadReach) int {
	n := int(w.Open) + int(w.Limited)
	if w.GetInternet().GetVerdict() == mesh.AccessOpen {
		n += 1 << 24
	}
	if len(w.ExposedBy) > 0 {
		n += 1 << 25
	}
	return n
}
