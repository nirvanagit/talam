package telltale

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/pem"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	pb "github.com/nirvanagit/talam/api/telltale/v1"
	"github.com/nirvanagit/talam/pkg/mesh"
	"github.com/nirvanagit/talam/pkg/policy"
)

func discard() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestTokensAreRandomAndOnlyTheirHashIsStored(t *testing.T) {
	a, ha, err := NewToken()
	if err != nil {
		t.Fatal(err)
	}
	b, hb, _ := NewToken()
	if a == b || ha == hb {
		t.Fatal("two tokens are equal")
	}
	if strings.Contains(ha, a) || !strings.HasPrefix(ha, "sha256:") || HashToken(a) != ha {
		t.Fatalf("hash %q of token is wrong", ha)
	}
}

func TestTokenSetAcceptsUpToTwoTokensPerCluster(t *testing.T) {
	dir := t.TempDir()
	cur, hCur, _ := NewToken()
	next, hNext, _ := NewToken()
	_, h3, _ := NewToken()
	other, hOther, _ := NewToken()
	writeFile(t, filepath.Join(dir, "prod-east"), "# rotation in progress\n"+hCur+"\n"+strings.ToUpper(hNext[7:])+"\n")
	writeFile(t, filepath.Join(dir, "too-many"), hOther+"\n"+h3+"\n"+HashToken("x")+"\n")
	writeFile(t, filepath.Join(dir, "Bad_Name"), HashToken("y"))
	writeFile(t, filepath.Join(dir, "garbage"), "not-a-hash\n")
	if err := os.Mkdir(filepath.Join(dir, "..data"), 0o700); err != nil {
		t.Fatal(err)
	}
	set, err := LoadTokenSet(dir)
	if err != nil {
		t.Fatal(err)
	}
	if c, _, ok := set.Lookup(cur); !ok || c != "prod-east" {
		t.Errorf("current token: %q %v", c, ok)
	}
	// An uppercase hex line without the prefix is not accepted: hashes
	// must be written exactly as talamctl prints them.
	if _, _, ok := set.Lookup(next); ok {
		t.Error("a malformed hash line was accepted")
	}
	if _, _, ok := set.Lookup(other); ok {
		t.Error("a cluster with three tokens must be rejected entirely")
	}
	if _, _, ok := set.Lookup("not-a-token"); ok {
		t.Error("unknown token accepted")
	}
	if got := set.Clusters(); !reflect.DeepEqual(got, []string{"prod-east"}) {
		t.Errorf("clusters = %v", got)
	}
	joined := strings.Join(set.Problems, "\n")
	for _, want := range []string{"too-many", "Bad_Name", "garbage"} {
		if !strings.Contains(joined, want) {
			t.Errorf("problems %q don't mention %s", joined, want)
		}
	}
	if strings.Contains(joined, "sha256:") || strings.Contains(joined, cur) {
		t.Error("problems must never contain a token or a hash")
	}

	// Rotation: both the current and the next token work.
	writeFile(t, filepath.Join(dir, "prod-east"), hCur+"\n"+hNext+"\n")
	set, _ = LoadTokenSet(dir)
	for _, tok := range []string{cur, next} {
		if c, _, ok := set.Lookup(tok); !ok || c != "prod-east" {
			t.Errorf("rotation: token not accepted (%q %v)", c, ok)
		}
	}
}

func TestTokenSetRejectsATokenSharedByTwoClusters(t *testing.T) {
	dir := t.TempDir()
	tok, h, _ := NewToken()
	for _, c := range []string{"a", "b", "c"} {
		writeFile(t, filepath.Join(dir, c), h)
	}
	set, _ := LoadTokenSet(dir)
	if c, _, ok := set.Lookup(tok); ok {
		t.Fatalf("shared token authenticated as %q", c)
	}
}

func TestMissingTokenDirIsAnEmptySet(t *testing.T) {
	set, err := LoadTokenSet(filepath.Join(t.TempDir(), "absent"))
	if err != nil || set.Len() != 0 {
		t.Fatalf("set=%v err=%v", set.Len(), err)
	}
}

func TestTokenWatcherReportsChangesOnly(t *testing.T) {
	dir := t.TempDir()
	_, h, _ := NewToken()
	writeFile(t, filepath.Join(dir, "c1"), h)
	changes := 0
	w := &TokenWatcher{Dir: dir, Log: discard(), OnChange: func(*TokenSet) { changes++ }}
	w.Load()
	w.Load()
	if changes != 1 {
		t.Fatalf("changes = %d after two identical loads", changes)
	}
	if err := os.Remove(filepath.Join(dir, "c1")); err != nil {
		t.Fatal(err)
	}
	w.Load()
	if changes != 2 || w.Current().Len() != 0 {
		t.Fatalf("revocation not seen: changes=%d len=%d", changes, w.Current().Len())
	}
}

func TestServerCertificateCoversItsNamesAndChainsToTheCA(t *testing.T) {
	caCert, caKey, err := NewCA("ca", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	certPEM, _, err := NewServerCert(caCert, caKey, []string{"talam-server.talam-system.svc", "127.0.0.1"}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(certPEM)
	cert, _ := x509.ParseCertificate(block.Bytes)
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(caCert)
	for _, name := range []string{"talam-server.talam-system.svc", "127.0.0.1"} {
		if _, err := cert.Verify(x509.VerifyOptions{Roots: pool, DNSName: name}); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := cert.Verify(x509.VerifyOptions{Roots: pool, DNSName: "evil.example"}); err == nil {
		t.Error("certificate verified for a name it wasn't issued for")
	}
}

// An expired server certificate locks every agent out, so the server warns
// ahead of it, and stops warning once the certificate is replaced.
func TestCertExpiryIsLoggedAndWarnedAbout(t *testing.T) {
	caCert, caKey, _ := NewCA("ca", time.Hour)
	for name, tc := range map[string]struct {
		validity time.Duration
		warn     bool
	}{"fresh": {ExpiryWarning + time.Hour, false}, "expiring": {ExpiryWarning - time.Hour, true}} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			r := &CertReloader{CertPath: filepath.Join(dir, TLSCertFile), KeyPath: filepath.Join(dir, TLSKeyFile)}
			if _, ok := r.NotAfter(); ok {
				t.Fatal("an expiry without a certificate")
			}
			c, k, err := NewServerCert(caCert, caKey, []string{"one"}, tc.validity)
			if err != nil {
				t.Fatal(err)
			}
			writeFile(t, r.CertPath, string(c))
			writeFile(t, r.KeyPath, string(k))
			ctx, cancel := context.WithCancel(context.Background())
			cancel() // one check, then return
			var buf bytes.Buffer
			r.WatchExpiry(ctx, slog.New(slog.NewTextHandler(&buf, nil)), time.Hour)
			if !strings.Contains(buf.String(), "notAfter=") {
				t.Errorf("expiry not logged: %s", buf.String())
			}
			if got := strings.Contains(buf.String(), "expires soon"); got != tc.warn {
				t.Errorf("warned = %v, want %v: %s", got, tc.warn, buf.String())
			}
		})
	}
}

func TestCertReloaderPicksUpARotatedCertificate(t *testing.T) {
	caCert, caKey, _ := NewCA("ca", time.Hour)
	dir := t.TempDir()
	r := &CertReloader{CertPath: filepath.Join(dir, TLSCertFile), KeyPath: filepath.Join(dir, TLSKeyFile)}
	if _, err := r.GetCertificate(nil); err == nil {
		t.Fatal("no certificate on disk, yet one was served")
	}
	c1, k1, _ := NewServerCert(caCert, caKey, []string{"one"}, time.Hour)
	writeFile(t, r.CertPath, string(c1))
	writeFile(t, r.KeyPath, string(k1))
	got1, err := r.GetCertificate(nil)
	if err != nil {
		t.Fatal(err)
	}
	c2, k2, _ := NewServerCert(caCert, caKey, []string{"two"}, time.Hour)
	writeFile(t, r.CertPath, string(c2))
	writeFile(t, r.KeyPath, string(k2))
	r.checked = time.Time{} // skip the recheck interval
	got2, _ := r.GetCertificate(nil)
	if got1 == got2 {
		t.Fatal("rotated certificate not picked up")
	}
}

func sampleFindings(now time.Time) []mesh.Finding {
	return []mesh.Finding{
		{AnalyzerID: "b", Severity: mesh.SeverityCritical, Resource: mesh.ResourceRef{Group: "networking.istio.io", Kind: "Gateway", Namespace: "n", Name: "s"},
			RawEvidence: map[string]any{"ports": []int32{80, 443}, "nested": map[string]string{"k": "v"}}, DetectedAt: now, Cluster: "ignored"},
		{AnalyzerID: "a", Severity: mesh.SeverityWarning, Resource: mesh.ResourceRef{Kind: "Pod", Namespace: "n", Name: "p"},
			RelatedRefs: []mesh.ResourceRef{{Kind: "Service", Namespace: "n", Name: "s"}}, DetectedAt: now},
	}
}

func ran(ids ...string) []*pb.AnalyzerStatus {
	var out []*pb.AnalyzerStatus
	for _, id := range ids {
		out = append(out, &pb.AnalyzerStatus{Id: id, State: pb.AnalyzerStatus_STATE_RAN})
	}
	return out
}

func TestFindingsReportVersionIgnoresTimesAndOrder(t *testing.T) {
	t0 := time.Now()
	f := sampleFindings(t0)
	r1, err := NewFindingsReport(t0, f, ran("a", "b"))
	if err != nil {
		t.Fatal(err)
	}
	later := sampleFindings(t0.Add(time.Hour))
	later[0], later[1] = later[1], later[0]
	r2, _ := NewFindingsReport(t0.Add(time.Hour), later, ran("b", "a"))
	if r1.Version == "" || r1.Version != r2.Version {
		t.Fatalf("same content, different versions: %q %q", r1.Version, r2.Version)
	}
	f[0].Severity = mesh.SeverityInfo
	r3, _ := NewFindingsReport(t0, f, ran("a", "b"))
	if r3.Version == r1.Version {
		t.Fatal("changed content kept its version")
	}
	r4, _ := NewFindingsReport(t0, sampleFindings(t0), []*pb.AnalyzerStatus{{Id: "a", State: pb.AnalyzerStatus_STATE_RAN}, {Id: "b", State: pb.AnalyzerStatus_STATE_ERROR}})
	if r4.Version == r1.Version {
		t.Fatal("a changed analyzer status kept the version")
	}
}

func TestFindingsRoundTripStampsTheAuthenticatedCluster(t *testing.T) {
	t0 := time.Now().UTC().Truncate(time.Millisecond)
	r, _ := NewFindingsReport(t0, sampleFindings(t0), ran("a", "b"))
	r.Nonce = NewNonce()
	got, states, err := FindingsFromProto(r, "prod-east")
	if err != nil {
		t.Fatal(err)
	}
	if !states.Ran("a") || states.Ran("zzz") {
		t.Errorf("states = %v", states)
	}
	if len(got) != 2 || got[0].AnalyzerID != "a" || got[1].AnalyzerID != "b" {
		t.Fatalf("findings = %+v", got)
	}
	for _, f := range got {
		if f.Cluster != "prod-east" {
			t.Errorf("cluster %q, want the authenticated identity", f.Cluster)
		}
		if !f.DetectedAt.Equal(t0) {
			t.Errorf("detectedAt %v, want %v", f.DetectedAt, t0)
		}
	}
	if ev := got[1].RawEvidence; !reflect.DeepEqual(ev["ports"], []any{80.0, 443.0}) || ev["nested"].(map[string]any)["k"] != "v" {
		t.Errorf("evidence = %#v", ev)
	}
	if got[0].RelatedRefs[0].Name != "s" || got[1].Resource.Group != "networking.istio.io" {
		t.Errorf("related refs lost: %+v", got[0].RelatedRefs)
	}
}

func TestMalformedFindingsReportsAreRefused(t *testing.T) {
	ok := func() *pb.FindingsReport {
		r, _ := NewFindingsReport(time.Now(), sampleFindings(time.Now()), ran("a", "b"))
		r.Nonce = "n"
		return r
	}
	tests := map[string]func(*pb.FindingsReport){
		"no nonce":             func(r *pb.FindingsReport) { r.Nonce = "" },
		"no version":           func(r *pb.FindingsReport) { r.Version = "" },
		"finding from skipped": func(r *pb.FindingsReport) { r.Analyzers[0].State = pb.AnalyzerStatus_STATE_SKIPPED },
		"unlisted analyzer":    func(r *pb.FindingsReport) { r.Analyzers = r.Analyzers[1:] },
		"unspecified state":    func(r *pb.FindingsReport) { r.Analyzers[0].State = pb.AnalyzerStatus_STATE_UNSPECIFIED },
		"policy prefix": func(r *pb.FindingsReport) {
			r.Findings[0].AnalyzerId = "policy/x"
			r.Analyzers = append(r.Analyzers, &pb.AnalyzerStatus{Id: "policy/x", State: pb.AnalyzerStatus_STATE_RAN})
		},
		"no severity":      func(r *pb.FindingsReport) { r.Findings[0].Severity = pb.Severity_SEVERITY_UNSPECIFIED },
		"no resource":      func(r *pb.FindingsReport) { r.Findings[0].Resource = nil },
		"duplicate status": func(r *pb.FindingsReport) { r.Analyzers = append(r.Analyzers, r.Analyzers[0]) },
		"anonymous status": func(r *pb.FindingsReport) { r.Analyzers[0].Id = "" },
		"finding no id":    func(r *pb.FindingsReport) { r.Findings[0].AnalyzerId = "" },
		"unspecified state without findings": func(r *pb.FindingsReport) {
			r.Analyzers = append(r.Analyzers, &pb.AnalyzerStatus{Id: "quiet"})
		},
		"unknown state": func(r *pb.FindingsReport) {
			r.Analyzers = append(r.Analyzers, &pb.AnalyzerStatus{Id: "quiet", State: 42})
		},
		"finding from errored": func(r *pb.FindingsReport) { r.Analyzers[1].State = pb.AnalyzerStatus_STATE_ERROR },
	}
	if _, _, err := FindingsFromProto(ok(), "c"); err != nil {
		t.Fatalf("valid report refused: %v", err)
	}
	for name, mutate := range tests {
		r := ok()
		mutate(r)
		if _, _, err := FindingsFromProto(r, "c"); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestPolicySetRoundTripKeepsVersionAndExcludeSemantics(t *testing.T) {
	exp := time.Now().Add(24 * time.Hour).UTC().Truncate(time.Second)
	set := policy.NewPolicySet([]policy.Policy{
		{Name: "default-exclude", Severity: mesh.SeverityCritical, Check: policy.CheckRef{ID: "istio.mtls.strict", Params: map[string]any{"rootNamespace": "istio-system"}},
			Clusters: policy.ClusterSelector{Names: []string{"c1"}}, RaiseIncident: true,
			Exemptions: []policy.Exemption{{Namespace: "legacy", Reason: "r", ApprovedBy: "me", Expires: exp}}},
		{Name: "exclude-nothing", Severity: mesh.SeverityInfo, Check: policy.CheckRef{ID: "istio.workload.in-mesh"},
			Namespaces: policy.NamespaceSelector{MatchLabels: map[string]string{"tier": "app"}, Exclude: []string{}}},
	})
	m, err := PolicySetToProto(set)
	if err != nil {
		t.Fatal(err)
	}
	got, err := PolicySetFromProto(m)
	if err != nil {
		t.Fatal(err)
	}
	if got.Version != set.Version || len(got.Policies) != 2 {
		t.Fatalf("got %+v", got)
	}
	p0, p1 := got.Policies[0], got.Policies[1]
	if p0.Namespaces.Exclude != nil {
		t.Error("unset exclude must stay nil (default exclusions)")
	}
	if p1.Namespaces.Exclude == nil || len(p1.Namespaces.Exclude) != 0 {
		t.Error("an empty exclude list must stay empty, not become the defaults")
	}
	if p0.Check.Params["rootNamespace"] != "istio-system" || !p0.RaiseIncident || !p0.Exemptions[0].Expires.Equal(exp) {
		t.Errorf("policy = %+v", p0)
	}
	if len(p0.Clusters.Names) != 0 {
		t.Error("cluster selectors must not be sent to agents")
	}
	m.Version = ""
	if _, err := PolicySetFromProto(m); err == nil {
		t.Error("a set without a version was accepted")
	}
}

func TestComplianceRoundTrip(t *testing.T) {
	exp := time.Now().Add(time.Hour).UTC().Truncate(time.Second)
	r := policy.ComplianceReport{
		Cluster: "agent-claims-this", PolicySetVersion: "v1", EvaluatedAt: time.Now().UTC().Truncate(time.Second),
		Summaries: []policy.PolicySummary{{Policy: "p", Status: policy.StatusNonCompliant, Severity: mesh.SeverityWarning, NonCompliant: 1, Exempt: 1}},
		Results: []policy.Result{
			{Policy: "p", Status: policy.StatusNonCompliant, Severity: mesh.SeverityWarning, Target: mesh.ResourceRef{Kind: "Namespace", Name: "a"}, Message: "m", Evidence: map[string]any{"mode": "PERMISSIVE"}},
			{Policy: "p", Status: policy.StatusExempt, Severity: mesh.SeverityWarning, Target: mesh.ResourceRef{Kind: "Namespace", Name: "b"},
				Exemption: &policy.Exemption{Namespace: "b", Reason: "r", ApprovedBy: "x", Expires: exp}},
		},
	}
	r.Seal()
	m, err := ComplianceToProto(r)
	if err != nil {
		t.Fatal(err)
	}
	m.Nonce = "n"
	got, err := ComplianceFromProto(m, "prod-east")
	if err != nil {
		t.Fatal(err)
	}
	want := r
	want.Cluster = "prod-east"
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("round trip:\n got %+v\nwant %+v", got, want)
	}
	m.Results[0].Status = pb.ComplianceStatus_COMPLIANCE_STATUS_UNSPECIFIED
	if _, err := ComplianceFromProto(m, "c"); err == nil {
		t.Error("unspecified status accepted")
	}
}

func bigFinding(id string, evidenceBytes int) mesh.Finding {
	return mesh.Finding{AnalyzerID: id, Severity: mesh.SeverityWarning, Resource: mesh.ResourceRef{Kind: "Pod", Namespace: "n", Name: id + NewNonce()},
		RawEvidence: map[string]any{"blob": strings.Repeat("x", evidenceBytes)}, DetectedAt: time.Now()}
}

func TestTrimRemovesEvidenceFirst(t *testing.T) {
	r, _ := NewFindingsReport(time.Now(), []mesh.Finding{bigFinding("a", 5000), bigFinding("a", 100), bigFinding("b", 3000)}, ran("a", "b"))
	version := r.Version
	ev, dropped := TrimFindingsReport(r, 4000)
	if proto.Size(r) > 4000 || dropped != 0 || ev == 0 {
		t.Fatalf("size=%d evidenceTrimmed=%d dropped=%d", proto.Size(r), ev, dropped)
	}
	if r.Version != version {
		t.Error("trimming changed the version")
	}
	trimmed := 0
	for _, f := range r.Findings {
		if f.GetRawEvidence().GetFields()["talamTrimmed"].GetBoolValue() {
			trimmed++
		}
	}
	if trimmed != ev {
		t.Errorf("%d findings carry the marker, %d reported", trimmed, ev)
	}
}

// When removing evidence isn't enough, a whole analyzer's findings go and
// it is reported as ERROR, so the server keeps its incidents open instead
// of resolving them.
func TestTrimDropsAnAnalyzerAndMarksItErrored(t *testing.T) {
	var fs []mesh.Finding
	for range 50 {
		fs = append(fs, bigFinding("many", 0))
	}
	fs = append(fs, bigFinding("few", 0))
	r, _ := NewFindingsReport(time.Now(), fs, ran("few", "many"))
	_, dropped := TrimFindingsReport(r, 1000)
	if dropped != 50 || proto.Size(r) > 1000 {
		t.Fatalf("dropped=%d size=%d", dropped, proto.Size(r))
	}
	r.Nonce = "n"
	got, states, err := FindingsFromProto(r, "c")
	if err != nil {
		t.Fatalf("trimmed report is invalid: %v", err)
	}
	if states.Ran("many") || !states.Ran("few") || len(got) != 1 {
		t.Fatalf("states=%v findings=%d", states, len(got))
	}
}

func TestOversizedComplianceReportIsNotSentPartially(t *testing.T) {
	var results []policy.Result
	for i := range 100 {
		results = append(results, policy.Result{Policy: "p", Status: policy.StatusCompliant, Severity: mesh.SeverityInfo,
			Target: mesh.ResourceRef{Kind: "Namespace", Name: strings.Repeat("n", 50) + string(rune('a'+i%26))}})
	}
	r := policy.ComplianceReport{PolicySetVersion: "v", Results: results}
	r.Seal()
	m, _ := ComplianceToProto(r)
	if err := TrimComplianceReport(m, 500); err == nil {
		t.Fatal("an oversized report was declared sendable")
	}
	if len(m.Results) != 100 {
		t.Fatal("results were dropped from a compliance report")
	}
}
