package telltale

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/structpb"
	"google.golang.org/protobuf/types/known/timestamppb"

	pb "github.com/nirvanagit/talam/api/telltale/v1"
	"github.com/nirvanagit/talam/pkg/mesh"
	"github.com/nirvanagit/talam/pkg/policy"
)

// PolicyAnalyzerPrefix marks findings derived from policy violations. Only
// the server creates those, from compliance reports (ADR-0011); a findings
// report that contains one is refused.
const PolicyAnalyzerPrefix = "policy/"

// NewNonce returns a random nonce, unique per send.
func NewNonce() string {
	b := make([]byte, 12)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// --- Severity and status enums ---------------------------------------------

func severityToProto(s mesh.Severity) pb.Severity {
	switch s {
	case mesh.SeverityCritical:
		return pb.Severity_SEVERITY_CRITICAL
	case mesh.SeverityWarning:
		return pb.Severity_SEVERITY_WARNING
	case mesh.SeverityInfo:
		return pb.Severity_SEVERITY_INFO
	}
	return pb.Severity_SEVERITY_UNSPECIFIED
}

func severityFromProto(s pb.Severity) (mesh.Severity, error) {
	switch s {
	case pb.Severity_SEVERITY_CRITICAL:
		return mesh.SeverityCritical, nil
	case pb.Severity_SEVERITY_WARNING:
		return mesh.SeverityWarning, nil
	case pb.Severity_SEVERITY_INFO:
		return mesh.SeverityInfo, nil
	}
	return "", fmt.Errorf("severity %v is not Critical, Warning or Info", s)
}

var statusToProto = map[policy.Status]pb.ComplianceStatus{
	policy.StatusCompliant:     pb.ComplianceStatus_COMPLIANCE_STATUS_COMPLIANT,
	policy.StatusNonCompliant:  pb.ComplianceStatus_COMPLIANCE_STATUS_NON_COMPLIANT,
	policy.StatusExempt:        pb.ComplianceStatus_COMPLIANCE_STATUS_EXEMPT,
	policy.StatusNotApplicable: pb.ComplianceStatus_COMPLIANCE_STATUS_NOT_APPLICABLE,
	policy.StatusError:         pb.ComplianceStatus_COMPLIANCE_STATUS_ERROR,
}

func statusFromProto(s pb.ComplianceStatus) (policy.Status, error) {
	for k, v := range statusToProto {
		if v == s {
			return k, nil
		}
	}
	return "", fmt.Errorf("compliance status %v is not valid", s)
}

// --- Structured data ---------------------------------------------------------

// toStruct converts evidence or params to a Struct. Values go through JSON
// first, so typed slices and structs that analyzers put in maps become the
// plain JSON values Struct accepts, exactly as the v0.1 JSON transport did.
func toStruct(m map[string]any) (*structpb.Struct, error) {
	if m == nil {
		return nil, nil
	}
	raw, err := json.Marshal(m)
	if err != nil {
		return nil, err
	}
	var plain map[string]any
	if err := json.Unmarshal(raw, &plain); err != nil {
		return nil, err
	}
	return structpb.NewStruct(plain)
}

func fromStruct(s *structpb.Struct) map[string]any {
	if s == nil {
		return nil
	}
	return s.AsMap()
}

func refToProto(r mesh.ResourceRef) *pb.ResourceRef {
	return &pb.ResourceRef{Group: r.Group, Kind: r.Kind, Namespace: r.Namespace, Name: r.Name}
}

func refFromProto(r *pb.ResourceRef) mesh.ResourceRef {
	if r == nil {
		return mesh.ResourceRef{}
	}
	return mesh.ResourceRef{Group: r.GetGroup(), Kind: r.GetKind(), Namespace: r.GetNamespace(), Name: r.GetName()}
}

func tsFromProto(t *timestamppb.Timestamp) time.Time {
	if t == nil {
		return time.Time{}
	}
	return t.AsTime()
}

// contentVersion hashes a message with its times and nonce cleared, so the
// same content has the same version across scans and agent restarts.
func contentVersion(m proto.Message) string {
	raw, err := proto.MarshalOptions{Deterministic: true}.Marshal(m)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:12])
}

// --- Findings ----------------------------------------------------------------

// NewFindingsReport builds a report from one scan: every current finding of
// the analyzers that ran, and each analyzer's status. Order is normalized and
// Version is a hash of the content without times, so an unchanged scan has
// an unchanged version. The nonce is set when the report is sent.
func NewFindingsReport(scannedAt time.Time, findings []mesh.Finding, analyzers []*pb.AnalyzerStatus) (*pb.FindingsReport, error) {
	r := &pb.FindingsReport{ScannedAt: timestamppb.New(scannedAt)}
	for _, f := range findings {
		ev, err := toStruct(f.RawEvidence)
		if err != nil {
			return nil, fmt.Errorf("finding %s on %s: evidence: %w", f.AnalyzerID, f.Resource, err)
		}
		pf := &pb.Finding{
			AnalyzerId:  f.AnalyzerID,
			Severity:    severityToProto(f.Severity),
			Resource:    refToProto(f.Resource),
			RawEvidence: ev,
			DetectedAt:  timestamppb.New(f.DetectedAt),
		}
		for _, rr := range f.RelatedRefs {
			pf.RelatedRefs = append(pf.RelatedRefs, refToProto(rr))
		}
		r.Findings = append(r.Findings, pf)
	}
	sort.SliceStable(r.Findings, func(i, j int) bool {
		a, b := r.Findings[i], r.Findings[j]
		if a.AnalyzerId != b.AnalyzerId {
			return a.AnalyzerId < b.AnalyzerId
		}
		return refFromProto(a.Resource).String() < refFromProto(b.Resource).String()
	})
	r.Analyzers = append(r.Analyzers, analyzers...)
	sort.SliceStable(r.Analyzers, func(i, j int) bool { return r.Analyzers[i].Id < r.Analyzers[j].Id })

	versioned := proto.Clone(r).(*pb.FindingsReport)
	versioned.ScannedAt = nil
	for _, f := range versioned.Findings {
		f.DetectedAt = nil
	}
	r.Version = contentVersion(versioned)
	return r, nil
}

// AnalyzerStates maps analyzer ID to the state a report gave it.
type AnalyzerStates map[string]pb.AnalyzerStatus_State

// Ran reports whether the analyzer ran to completion: the only state in
// which its missing findings mean "resolved".
func (a AnalyzerStates) Ran(id string) bool { return a[id] == pb.AnalyzerStatus_STATE_RAN }

// Failed lists the analyzers that ended in an error.
func (a AnalyzerStates) Failed() []string {
	var out []string
	for id, state := range a {
		if state == pb.AnalyzerStatus_STATE_ERROR {
			out = append(out, id)
		}
	}
	slices.Sort(out)
	return out
}

// FindingsFromProto validates a findings report and converts it, stamping
// every finding with cluster, the identity the server authenticated. An
// error means the report is malformed and is NACKed.
func FindingsFromProto(r *pb.FindingsReport, cluster string) ([]mesh.Finding, AnalyzerStates, error) {
	if r.GetVersion() == "" || r.GetNonce() == "" {
		return nil, nil, errors.New("version and nonce are required")
	}
	states := AnalyzerStates{}
	for _, a := range r.GetAnalyzers() {
		if a.GetId() == "" {
			return nil, nil, errors.New("analyzer status without an id")
		}
		if _, dup := states[a.GetId()]; dup {
			return nil, nil, fmt.Errorf("analyzer %q listed twice", a.GetId())
		}
		switch a.GetState() {
		case pb.AnalyzerStatus_STATE_RAN, pb.AnalyzerStatus_STATE_SKIPPED, pb.AnalyzerStatus_STATE_ERROR:
		default:
			// An unset or unknown state is an agent bug: refuse it so it is
			// seen, rather than quietly never resolving that analyzer.
			return nil, nil, fmt.Errorf("analyzer %q has state %v; want RAN, SKIPPED or ERROR", a.GetId(), a.GetState())
		}
		states[a.GetId()] = a.GetState()
	}
	out := make([]mesh.Finding, 0, len(r.GetFindings()))
	for i, f := range r.GetFindings() {
		id := f.GetAnalyzerId()
		switch {
		case id == "":
			return nil, nil, fmt.Errorf("finding %d has no analyzer id", i)
		case strings.HasPrefix(id, PolicyAnalyzerPrefix):
			return nil, nil, fmt.Errorf("finding %d: analyzer ids starting with %q are reserved for policy incidents", i, PolicyAnalyzerPrefix)
		case !states.Ran(id):
			// State of the world: findings only come from analyzers that
			// ran. Anything else would make the report contradict itself.
			return nil, nil, fmt.Errorf("finding %d is from analyzer %q, which the report doesn't list as RAN", i, id)
		case f.GetResource().GetKind() == "" || f.GetResource().GetName() == "":
			return nil, nil, fmt.Errorf("finding %d from %q has no resource kind or name", i, id)
		}
		sev, err := severityFromProto(f.GetSeverity())
		if err != nil {
			return nil, nil, fmt.Errorf("finding %d from %q: %w", i, id, err)
		}
		mf := mesh.Finding{
			AnalyzerID:  id,
			Severity:    sev,
			Resource:    refFromProto(f.GetResource()),
			RawEvidence: fromStruct(f.GetRawEvidence()),
			DetectedAt:  tsFromProto(f.GetDetectedAt()),
			Cluster:     cluster,
		}
		if mf.DetectedAt.IsZero() {
			mf.DetectedAt = tsFromProto(r.GetScannedAt())
		}
		for _, rr := range f.GetRelatedRefs() {
			mf.RelatedRefs = append(mf.RelatedRefs, refFromProto(rr))
		}
		out = append(out, mf)
	}
	return out, states, nil
}

// --- Policy sets ---------------------------------------------------------------

// PolicySetToProto converts the set the server holds a cluster to. Cluster
// selectors aren't sent: selection already happened on the server.
func PolicySetToProto(set policy.PolicySet) (*pb.PolicySet, error) {
	out := &pb.PolicySet{Version: set.Version, Nonce: NewNonce()}
	for _, p := range set.Policies {
		params, err := toStruct(p.Check.Params)
		if err != nil {
			return nil, fmt.Errorf("policy %s params: %w", p.Name, err)
		}
		pp := &pb.Policy{
			Name:          p.Name,
			Title:         p.Title,
			Description:   p.Description,
			Severity:      severityToProto(p.Severity),
			Check:         &pb.CheckRef{Id: p.Check.ID, Params: params},
			RaiseIncident: p.RaiseIncident,
			Namespaces:    &pb.NamespaceSelector{MatchLabels: p.Namespaces.MatchLabels},
		}
		if p.Namespaces.Exclude != nil {
			pp.Namespaces.Exclude = &pb.StringList{Values: p.Namespaces.Exclude}
		}
		for _, e := range p.Exemptions {
			pp.Exemptions = append(pp.Exemptions, exemptionToProto(e))
		}
		out.Policies = append(out.Policies, pp)
	}
	return out, nil
}

// PolicySetFromProto decodes a pushed set. The version is the server's and
// is used as is: the agent echoes it in its compliance reports.
func PolicySetFromProto(m *pb.PolicySet) (policy.PolicySet, error) {
	if m.GetVersion() == "" {
		return policy.PolicySet{}, errors.New("policy set has no version")
	}
	set := policy.PolicySet{Version: m.GetVersion(), Policies: []policy.Policy{}}
	for i, pp := range m.GetPolicies() {
		if pp.GetName() == "" || pp.GetCheck().GetId() == "" {
			return policy.PolicySet{}, fmt.Errorf("policy %d has no name or check id", i)
		}
		sev, err := severityFromProto(pp.GetSeverity())
		if err != nil {
			return policy.PolicySet{}, fmt.Errorf("policy %s: %w", pp.GetName(), err)
		}
		p := policy.Policy{
			Name:          pp.GetName(),
			Title:         pp.GetTitle(),
			Description:   pp.GetDescription(),
			Severity:      sev,
			Check:         policy.CheckRef{ID: pp.GetCheck().GetId(), Params: fromStruct(pp.GetCheck().GetParams())},
			RaiseIncident: pp.GetRaiseIncident(),
			Namespaces:    policy.NamespaceSelector{MatchLabels: pp.GetNamespaces().GetMatchLabels()},
		}
		if ex := pp.GetNamespaces().GetExclude(); ex != nil {
			p.Namespaces.Exclude = append([]string{}, ex.GetValues()...)
		}
		for _, e := range pp.GetExemptions() {
			p.Exemptions = append(p.Exemptions, exemptionFromProto(e))
		}
		set.Policies = append(set.Policies, p)
	}
	return set, nil
}

func exemptionToProto(e policy.Exemption) *pb.Exemption {
	return &pb.Exemption{
		Namespace: e.Namespace, Kind: e.Kind, Name: e.Name,
		Reason: e.Reason, ApprovedBy: e.ApprovedBy, Expires: timestamppb.New(e.Expires),
	}
}

func exemptionFromProto(e *pb.Exemption) policy.Exemption {
	return policy.Exemption{
		Namespace: e.GetNamespace(), Kind: e.GetKind(), Name: e.GetName(),
		Reason: e.GetReason(), ApprovedBy: e.GetApprovedBy(), Expires: tsFromProto(e.GetExpires()),
	}
}

// --- Compliance reports -------------------------------------------------------

// ComplianceToProto converts a sealed report. Its version (which already
// excludes the evaluation time) is kept; the nonce is set when sent.
func ComplianceToProto(r policy.ComplianceReport) (*pb.ComplianceReport, error) {
	out := &pb.ComplianceReport{
		Version:          r.Version,
		PolicySetVersion: r.PolicySetVersion,
		EvaluatedAt:      timestamppb.New(r.EvaluatedAt),
	}
	for _, s := range r.Summaries {
		out.Summaries = append(out.Summaries, &pb.PolicySummary{
			Policy: s.Policy, Status: statusToProto[s.Status], Severity: severityToProto(s.Severity),
			Compliant: uint32(s.Compliant), NonCompliant: uint32(s.NonCompliant),
			Exempt: uint32(s.Exempt), Errors: uint32(s.Errors),
		})
	}
	for _, res := range r.Results {
		ev, err := toStruct(res.Evidence)
		if err != nil {
			return nil, fmt.Errorf("result %s on %s: evidence: %w", res.Policy, res.Target, err)
		}
		pr := &pb.PolicyResult{
			Policy: res.Policy, Status: statusToProto[res.Status], Severity: severityToProto(res.Severity),
			Target: refToProto(res.Target), Message: res.Message, Evidence: ev,
		}
		if res.Exemption != nil {
			pr.Exemption = exemptionToProto(*res.Exemption)
		}
		out.Results = append(out.Results, pr)
	}
	return out, nil
}

// ComplianceFromProto validates a compliance report and converts it, with
// cluster set to the authenticated identity. An error means it is NACKed.
func ComplianceFromProto(m *pb.ComplianceReport, cluster string) (policy.ComplianceReport, error) {
	if m.GetVersion() == "" || m.GetNonce() == "" {
		return policy.ComplianceReport{}, errors.New("version and nonce are required")
	}
	if m.GetPolicySetVersion() == "" {
		return policy.ComplianceReport{}, errors.New("policy_set_version is required")
	}
	r := policy.ComplianceReport{
		Cluster:          cluster,
		PolicySetVersion: m.GetPolicySetVersion(),
		EvaluatedAt:      tsFromProto(m.GetEvaluatedAt()),
		Version:          m.GetVersion(),
		Summaries:        []policy.PolicySummary{},
		Results:          []policy.Result{},
	}
	for _, s := range m.GetSummaries() {
		st, err := statusFromProto(s.GetStatus())
		if err != nil {
			return policy.ComplianceReport{}, fmt.Errorf("summary for %q: %w", s.GetPolicy(), err)
		}
		sev, err := severityFromProto(s.GetSeverity())
		if err != nil {
			return policy.ComplianceReport{}, fmt.Errorf("summary for %q: %w", s.GetPolicy(), err)
		}
		r.Summaries = append(r.Summaries, policy.PolicySummary{
			Policy: s.GetPolicy(), Status: st, Severity: sev,
			Compliant: int(s.GetCompliant()), NonCompliant: int(s.GetNonCompliant()),
			Exempt: int(s.GetExempt()), Errors: int(s.GetErrors()),
		})
	}
	for _, pr := range m.GetResults() {
		st, err := statusFromProto(pr.GetStatus())
		if err != nil {
			return policy.ComplianceReport{}, fmt.Errorf("result for %q: %w", pr.GetPolicy(), err)
		}
		sev, err := severityFromProto(pr.GetSeverity())
		if err != nil {
			return policy.ComplianceReport{}, fmt.Errorf("result for %q: %w", pr.GetPolicy(), err)
		}
		res := policy.Result{
			Policy: pr.GetPolicy(), Status: st, Severity: sev,
			Target: refFromProto(pr.GetTarget()), Message: pr.GetMessage(), Evidence: fromStruct(pr.GetEvidence()),
		}
		if pr.GetExemption() != nil {
			e := exemptionFromProto(pr.GetExemption())
			res.Exemption = &e
		}
		r.Results = append(r.Results, res)
	}
	return r, nil
}

// --- Size limits -----------------------------------------------------------------

// trimmedMarker replaces evidence removed to fit a report under the limit.
var trimmedMarker = &structpb.Struct{Fields: map[string]*structpb.Value{"talamTrimmed": structpb.NewBoolValue(true)}}

// TrimFindingsReport makes r fit in max bytes. Evidence goes first, largest
// first, replaced with a marker. If that isn't enough, the findings of the
// analyzer with the most findings are dropped and that analyzer is reported
// as ERROR, so the server keeps its incidents open rather than resolving
// them: a report never claims a cluster is cleaner than it is. Returns how
// many findings lost their evidence and how many were dropped.
func TrimFindingsReport(r *pb.FindingsReport, max int) (trimmedEvidence, dropped int) {
	if proto.Size(r) <= max {
		return 0, 0
	}
	sizes := make([]int, len(r.Findings))
	idx := make([]int, len(r.Findings))
	for i, f := range r.Findings {
		idx[i], sizes[i] = i, proto.Size(f.GetRawEvidence())
	}
	sort.SliceStable(idx, func(a, b int) bool { return sizes[idx[a]] > sizes[idx[b]] })
	cur, markerSize := proto.Size(r), proto.Size(trimmedMarker)
	for _, i := range idx {
		if cur <= max {
			break
		}
		if r.Findings[i].RawEvidence != nil && sizes[i] > markerSize {
			r.Findings[i].RawEvidence = proto.Clone(trimmedMarker).(*structpb.Struct)
			cur -= sizes[i] - markerSize // approximate; checked exactly below
			trimmedEvidence++
		}
	}
	for proto.Size(r) > max && len(r.Findings) > 0 {
		counts := map[string]int{}
		for _, f := range r.Findings {
			counts[f.AnalyzerId]++
		}
		worst, n := "", 0
		for id, c := range counts {
			if c > n || (c == n && id < worst) {
				worst, n = id, c
			}
		}
		kept := r.Findings[:0]
		for _, f := range r.Findings {
			if f.AnalyzerId != worst {
				kept = append(kept, f)
			}
		}
		r.Findings = kept
		dropped += n
		for _, a := range r.Analyzers {
			if a.Id == worst {
				a.State = pb.AnalyzerStatus_STATE_ERROR
				a.Message = fmt.Sprintf("report too large: %d findings not sent", n)
			}
		}
	}
	return trimmedEvidence, dropped
}

// TrimComplianceReport removes result evidence to fit under max. A
// compliance report can't be partially sent (it would close incidents for
// results it left out), so if it still doesn't fit it returns an error and
// the agent sends nothing.
func TrimComplianceReport(r *pb.ComplianceReport, max int) error {
	if proto.Size(r) <= max {
		return nil
	}
	for _, res := range r.Results {
		if res.Evidence != nil {
			res.Evidence = proto.Clone(trimmedMarker).(*structpb.Struct)
		}
	}
	if proto.Size(r) <= max {
		return nil
	}
	return fmt.Errorf("compliance report is %d bytes after removing evidence, over the %d-byte limit", proto.Size(r), max)
}
