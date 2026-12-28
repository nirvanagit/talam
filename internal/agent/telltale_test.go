package agent

import (
	"context"
	"errors"
	"fmt"
	"net"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"
	"google.golang.org/protobuf/types/known/durationpb"

	pb "github.com/nirvanagit/talam/api/telltale/v1"
	"github.com/nirvanagit/talam/internal/server"
	"github.com/nirvanagit/talam/internal/telltale"
	"github.com/nirvanagit/talam/internal/telltale/telltaletest"
	"github.com/nirvanagit/talam/pkg/api"
	"github.com/nirvanagit/talam/pkg/mesh"
	"github.com/nirvanagit/talam/pkg/policy"
)

// --- A scripted Telltale server ---------------------------------------------------

type fakeServer struct {
	pb.UnimplementedTelltaleServer
	streams chan *fakeStream
}

type fakeStream struct {
	token  string
	at     time.Time
	stream pb.Telltale_ReportServer
	in     chan *pb.AgentMessage // closed when the agent's side ends
	end    chan error
}

func (f *fakeServer) Report(s pb.Telltale_ReportServer) error {
	md, _ := metadata.FromIncomingContext(s.Context())
	tok := ""
	if v := md.Get("authorization"); len(v) == 1 {
		tok = strings.TrimPrefix(v[0], "Bearer ")
	}
	fs := &fakeStream{token: tok, at: time.Now(), stream: s, in: make(chan *pb.AgentMessage, 64), end: make(chan error, 1)}
	go func() {
		defer close(fs.in)
		for {
			m, err := s.Recv()
			if err != nil {
				return
			}
			fs.in <- m
		}
	}()
	f.streams <- fs
	select {
	case err := <-fs.end:
		return err
	case <-s.Context().Done():
		return s.Context().Err()
	}
}

// next returns the agent's next message other than a heartbeat.
func (fs *fakeStream) next(t *testing.T) *pb.AgentMessage {
	t.Helper()
	for {
		select {
		case m, ok := <-fs.in:
			if !ok {
				t.Fatal("agent closed the stream")
			}
			if m.GetHeartbeat() != nil {
				continue
			}
			return m
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for the agent")
		}
	}
}

// quiet asserts the agent sends nothing (but heartbeats) for d.
func (fs *fakeStream) quiet(t *testing.T, d time.Duration) {
	t.Helper()
	deadline := time.After(d)
	for {
		select {
		case m, ok := <-fs.in:
			if !ok {
				return
			}
			if m.GetHeartbeat() == nil {
				t.Fatalf("agent sent %v, want nothing", m)
			}
		case <-deadline:
			return
		}
	}
}

func (fs *fakeStream) send(t *testing.T, m *pb.ServerMessage) {
	t.Helper()
	if err := fs.stream.Send(m); err != nil {
		t.Fatalf("send: %v", err)
	}
}

// handshake reads Hello and answers Welcome with w (defaults filled in).
func (fs *fakeStream) handshake(t *testing.T, w *pb.Welcome) *pb.Hello {
	t.Helper()
	h := fs.next(t).GetHello()
	if h == nil {
		t.Fatal("first message is not Hello")
	}
	if w == nil {
		w = &pb.Welcome{}
	}
	if w.Cluster == "" {
		w.Cluster = "c1"
	}
	if w.AckTimeout == nil {
		w.AckTimeout = durationpb.New(5 * time.Second)
	}
	fs.send(t, &pb.ServerMessage{Msg: &pb.ServerMessage_Welcome{Welcome: w}})
	return h
}

func (fs *fakeStream) ack(t *testing.T, nonce, version string) {
	fs.send(t, &pb.ServerMessage{Msg: &pb.ServerMessage_Ack{Ack: &pb.Ack{Nonce: nonce, Version: version}}})
}

type fakeEnv struct {
	fake  *fakeServer
	pki   *telltaletest.PKI
	creds string
	token string
	dial  func(ctx context.Context, _ string) (net.Conn, error)
}

func newFakeEnv(t *testing.T) *fakeEnv {
	t.Helper()
	pki := telltaletest.New(t)
	lis := bufconn.Listen(1 << 20)
	fake := &fakeServer{streams: make(chan *fakeStream, 16)}
	srv := grpc.NewServer(grpc.Creds(credentials.NewTLS(telltale.ServerTLSConfig(pki.CertRld))))
	pb.RegisterTelltaleServer(srv, fake)
	go func() { _ = srv.Serve(lis) }()
	t.Cleanup(srv.Stop)
	tok, _, _ := telltale.NewToken()
	return &fakeEnv{fake: fake, pki: pki, token: tok, creds: pki.AgentCredentials(t, tok),
		dial: func(ctx context.Context, _ string) (net.Conn, error) { return lis.DialContext(ctx) }}
}

func (e *fakeEnv) client(t *testing.T) *TelltaleClient {
	return &TelltaleClient{
		Address: "passthrough:///telltale", ServerName: telltaletest.ServerName,
		CredentialsDir: e.creds, Cluster: "c1", AgentVersion: "test", MeshBackend: "istio",
		Checks: []string{"istio.mtls.strict"}, Log: testLogger(), Dialer: e.dial,
		MinBackoff: 20 * time.Millisecond, MaxBackoff: 80 * time.Millisecond,
		SupersededWait: 500 * time.Millisecond, CredentialPoll: 20 * time.Millisecond, HeartbeatInterval: time.Hour,
	}
}

func run(t *testing.T, c *TelltaleClient) {
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { c.Run(ctx); close(done) }()
	t.Cleanup(func() { cancel(); <-done })
}

func (e *fakeEnv) nextStream(t *testing.T) *fakeStream {
	t.Helper()
	select {
	case fs := <-e.fake.streams:
		return fs
	case <-time.After(5 * time.Second):
		t.Fatal("agent didn't connect")
		return nil
	}
}

func (e *fakeEnv) noStream(t *testing.T, d time.Duration) {
	t.Helper()
	select {
	case <-e.fake.streams:
		t.Fatalf("agent reconnected within %s", d)
	case <-time.After(d):
	}
}

func report(t *testing.T, ids ...string) *pb.FindingsReport {
	t.Helper()
	var fs []mesh.Finding
	var st []*pb.AnalyzerStatus
	for _, id := range ids {
		fs = append(fs, mesh.Finding{AnalyzerID: id, Severity: mesh.SeverityWarning, Resource: mesh.ResourceRef{Kind: "Pod", Namespace: "n", Name: id}, DetectedAt: time.Now()})
		st = append(st, &pb.AnalyzerStatus{Id: id, State: pb.AnalyzerStatus_STATE_RAN})
	}
	r, err := telltale.NewFindingsReport(time.Now(), fs, st)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// --- Client behavior -------------------------------------------------------------

func TestClientSendsTheLatestReportOnEveryNewStream(t *testing.T) {
	e := newFakeEnv(t)
	c := e.client(t)
	f1 := report(t, "a")
	c.SubmitFindings(f1)
	run(t, c)

	fs := e.nextStream(t)
	if fs.token != e.token {
		t.Fatal("bearer token not sent")
	}
	hello := fs.handshake(t, nil)
	for _, want := range []string{telltale.CapReport, telltale.CapPolicy, "check:istio.mtls.strict"} {
		if !slices.Contains(hello.Capabilities, want) {
			t.Errorf("hello capabilities %v lack %s", hello.Capabilities, want)
		}
	}
	got := fs.next(t).GetReport()
	if got == nil || got.Version != f1.Version || got.Nonce == "" {
		t.Fatalf("want the latest report, got %v", got)
	}
	fs.ack(t, got.Nonce, got.Version)
	fs.end <- status.Error(codes.Unavailable, "restarting")

	// A new stream: resent although it was acknowledged, with a new nonce.
	fs2 := e.nextStream(t)
	fs2.handshake(t, nil)
	again := fs2.next(t).GetReport()
	if again == nil || again.Version != f1.Version || again.Nonce == got.Nonce {
		t.Fatalf("want the same report with a new nonce, got %v", again)
	}
}

// At most one report in flight: newer scans replace the waiting report
// rather than queueing, and a late or mismatched ACK doesn't settle it.
func TestClientKeepsOneReportInFlightAndSendsTheNewest(t *testing.T) {
	e := newFakeEnv(t)
	c := e.client(t)
	run(t, c)
	fs := e.nextStream(t)
	fs.handshake(t, nil)

	f1, f2, f3 := report(t, "a"), report(t, "a", "b"), report(t, "a", "b", "c")
	c.SubmitFindings(f1)
	sent1 := fs.next(t).GetReport()
	c.SubmitFindings(f2)
	c.SubmitFindings(f3)
	fs.quiet(t, 150*time.Millisecond)

	fs.ack(t, "some-other-nonce", sent1.Version) // not ours
	fs.ack(t, sent1.Nonce, f2.Version)           // right nonce, wrong version
	fs.quiet(t, 150*time.Millisecond)

	fs.ack(t, sent1.Nonce, sent1.Version)
	sent := fs.next(t).GetReport()
	if sent.GetVersion() != f3.Version {
		t.Fatalf("after the ACK the newest report must go out, got %s want %s", sent.GetVersion(), f3.Version)
	}
	fs.ack(t, sent.Nonce, sent.Version)
	// Unchanged content isn't resent.
	c.SubmitFindings(report(t, "a", "b", "c"))
	fs.quiet(t, 150*time.Millisecond)
}

func TestClientReconnectsWhenAnAckIsOverdue(t *testing.T) {
	e := newFakeEnv(t)
	c := e.client(t)
	c.SubmitFindings(report(t, "a"))
	run(t, c)
	fs := e.nextStream(t)
	fs.handshake(t, &pb.Welcome{AckTimeout: durationpb.New(200 * time.Millisecond)})
	fs.next(t) // never acknowledged
	fs2 := e.nextStream(t)
	if gap := fs2.at.Sub(fs.at); gap < 200*time.Millisecond {
		t.Fatalf("reconnected after %s, before the ack timeout", gap)
	}
	if !strings.Contains(c.State().LastError, "acknowledgement") {
		t.Errorf("last error = %q", c.State().LastError)
	}
}

func TestClientDoesNotResendANackedReport(t *testing.T) {
	e := newFakeEnv(t)
	c := e.client(t)
	f1 := report(t, "a")
	c.SubmitFindings(f1)
	run(t, c)
	fs := e.nextStream(t)
	fs.handshake(t, &pb.Welcome{KeepaliveReportInterval: durationpb.New(100 * time.Millisecond)})
	sent := fs.next(t).GetReport()
	fs.send(t, &pb.ServerMessage{Msg: &pb.ServerMessage_Nack{Nack: &pb.Nack{Nonce: sent.Nonce, Version: sent.Version, Reason: "bad"}}})
	c.SubmitFindings(report(t, "a"))
	fs.quiet(t, 300*time.Millisecond) // not even at the keepalive interval
	if !strings.Contains(c.State().LastNack, "bad") {
		t.Errorf("NACK reason not kept: %q", c.State().LastNack)
	}
	// A changed report is sent on the same stream.
	f2 := report(t, "b")
	c.SubmitFindings(f2)
	if got := fs.next(t).GetReport(); got.GetVersion() != f2.Version {
		t.Fatalf("changed report not sent: %v", got)
	}
}

// A refused version is retried once on the next stream: the server may
// have been upgraded or rolled back since, and on a quiet cluster the
// content may not change for days.
func TestClientRetriesANackedReportOnTheNextStream(t *testing.T) {
	e := newFakeEnv(t)
	c := e.client(t)
	f1 := report(t, "a")
	c.SubmitFindings(f1)
	run(t, c)
	fs := e.nextStream(t)
	fs.handshake(t, &pb.Welcome{KeepaliveReportInterval: durationpb.New(100 * time.Millisecond)})
	sent := fs.next(t).GetReport()
	fs.send(t, &pb.ServerMessage{Msg: &pb.ServerMessage_Nack{Nack: &pb.Nack{Nonce: sent.Nonce, Version: sent.Version, Reason: "bad"}}})
	fs.quiet(t, 300*time.Millisecond)
	fs.end <- status.Error(codes.Unavailable, "upgrading")

	fs2 := e.nextStream(t)
	fs2.handshake(t, nil)
	again := fs2.next(t).GetReport()
	if again.GetVersion() != f1.Version {
		t.Fatalf("NACKed version not retried on the new stream: %v", again)
	}
	fs2.send(t, &pb.ServerMessage{Msg: &pb.ServerMessage_Nack{Nack: &pb.Nack{Nonce: again.Nonce, Version: again.Version, Reason: "still bad"}}})
	fs2.quiet(t, 300*time.Millisecond) // once per stream, not in a loop
}

// stallServer welcomes the agent and then never reads again, like a server
// stuck applying a report whose transport still answers keepalives.
type stallServer struct {
	pb.UnimplementedTelltaleServer
	streams chan time.Time
}

func (f *stallServer) Report(s pb.Telltale_ReportServer) error {
	if _, err := s.Recv(); err != nil {
		return err
	}
	f.streams <- time.Now()
	_ = s.Send(&pb.ServerMessage{Msg: &pb.ServerMessage_Welcome{Welcome: &pb.Welcome{
		Cluster: "c1", AckTimeout: durationpb.New(300 * time.Millisecond), MaxReportBytes: 64 << 20}}})
	<-s.Context().Done()
	return nil
}

// The ack timeout must fire even while a Send is blocked on flow control:
// that is the stuck-server case it exists for.
func TestClientAckTimeoutFiresWhileASendIsBlocked(t *testing.T) {
	e := newFakeEnv(t)
	lis := bufconn.Listen(1 << 20)
	stall := &stallServer{streams: make(chan time.Time, 8)}
	// Fixed 64 KiB windows: no BDP-driven growth that would let the whole
	// report through without the server reading it.
	srv := grpc.NewServer(grpc.Creds(credentials.NewTLS(telltale.ServerTLSConfig(e.pki.CertRld))),
		grpc.InitialWindowSize(64<<10), grpc.InitialConnWindowSize(64<<10))
	pb.RegisterTelltaleServer(srv, stall)
	go func() { _ = srv.Serve(lis) }()
	t.Cleanup(srv.Stop)
	c := e.client(t)
	c.Dialer = func(ctx context.Context, _ string) (net.Conn, error) { return lis.DialContext(ctx) }

	// Far larger than the HTTP/2 stream window, so Send blocks.
	var fs []mesh.Finding
	for i := range 20 {
		fs = append(fs, mesh.Finding{AnalyzerID: "a", Severity: mesh.SeverityWarning,
			Resource:    mesh.ResourceRef{Kind: "Pod", Namespace: "n", Name: fmt.Sprintf("p%d", i)},
			RawEvidence: map[string]any{"blob": strings.Repeat(fmt.Sprint(i), 20000)}, DetectedAt: time.Now()})
	}
	r, err := telltale.NewFindingsReport(time.Now(), fs, []*pb.AnalyzerStatus{{Id: "a", State: pb.AnalyzerStatus_STATE_RAN}})
	if err != nil {
		t.Fatal(err)
	}
	c.SubmitFindings(r)
	// gRPC queues one message past the window without blocking; the second
	// Send is the one that blocks.
	c.SubmitCompliance(&pb.ComplianceReport{Version: "cv1", PolicySetVersion: "ps1"})
	run(t, c)
	first := <-stall.streams
	select {
	case second := <-stall.streams:
		if gap := second.Sub(first); gap < 250*time.Millisecond {
			t.Fatalf("reconnected after %s, before the ack timeout", gap)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("blocked Send: the ack timeout never fired")
	}
	if !strings.Contains(c.State().LastError, "acknowledgement") {
		t.Errorf("last error = %q", c.State().LastError)
	}
}

func TestClientResendsAtTheKeepaliveInterval(t *testing.T) {
	e := newFakeEnv(t)
	c := e.client(t)
	c.SubmitFindings(report(t, "a"))
	run(t, c)
	fs := e.nextStream(t)
	fs.handshake(t, &pb.Welcome{KeepaliveReportInterval: durationpb.New(300 * time.Millisecond)})
	first := fs.next(t).GetReport()
	fs.ack(t, first.Nonce, first.Version)
	start := time.Now()
	again := fs.next(t).GetReport()
	if again.GetVersion() != first.Version || time.Since(start) < 200*time.Millisecond {
		t.Fatalf("keepalive resend after %s: %v", time.Since(start), again)
	}
}

func TestClientBacksOffExponentiallyUpToTheMaximum(t *testing.T) {
	e := newFakeEnv(t)
	c := e.client(t)
	run(t, c)
	var at []time.Time
	for range 6 {
		fs := e.nextStream(t)
		at = append(at, fs.at)
		fs.end <- status.Error(codes.Unavailable, "down")
	}
	var gaps []time.Duration
	for i := 1; i < len(at); i++ {
		gaps = append(gaps, at[i].Sub(at[i-1]))
	}
	// Jittered waits: [10,20], [20,40], [40,80], then capped at [40,80]ms.
	if gaps[0] > 60*time.Millisecond {
		t.Errorf("first retry after %s; the minimum backoff is 20ms", gaps[0])
	}
	for i, g := range gaps[2:] {
		if g < 35*time.Millisecond || g > 300*time.Millisecond {
			t.Errorf("gap %d = %s, want between the jittered 40ms and the 80ms cap", i+2, g)
		}
	}
}

// A superseded agent waits SupersededWait instead of its normal backoff, so
// two agents sharing a token don't displace each other in a tight loop.
func TestClientWaitsAfterBeingSuperseded(t *testing.T) {
	e := newFakeEnv(t)
	c := e.client(t)
	run(t, c)
	fs := e.nextStream(t)
	fs.handshake(t, nil)
	fs.end <- status.Error(codes.AlreadyExists, "superseded: a newer stream for this cluster connected")
	e.noStream(t, 350*time.Millisecond)
	if c.State().SupersededUntil.IsZero() {
		t.Error("superseded state not exposed")
	}
	e.nextStream(t)
}

func TestClientHonorsGoodbye(t *testing.T) {
	e := newFakeEnv(t)
	c := e.client(t)
	run(t, c)
	fs := e.nextStream(t)
	fs.handshake(t, nil)
	fs.send(t, &pb.ServerMessage{Msg: &pb.ServerMessage_Goodbye{Goodbye: &pb.Goodbye{ReconnectAfter: durationpb.New(300 * time.Millisecond), Reason: "draining"}}})
	fs.end <- nil
	next := e.nextStream(t)
	if gap := next.at.Sub(fs.at); gap < 250*time.Millisecond {
		t.Fatalf("reconnected %s after Goodbye asked for 300ms", gap)
	}
}

func TestClientReconnectsWhenItsTokenIsRotated(t *testing.T) {
	e := newFakeEnv(t)
	c := e.client(t)
	run(t, c)
	fs := e.nextStream(t)
	fs.handshake(t, nil)
	next, _, _ := telltale.NewToken()
	telltaletest.WriteAgentCredentials(t, e.creds, next, e.pki.CAPEM)
	fs2 := e.nextStream(t)
	if fs2.token != next {
		t.Fatal("reconnected with the old token")
	}
	if fs2.at.Sub(fs.at) > 2*time.Second {
		t.Fatal("rotation took too long")
	}
}

// The agent verifies the server's certificate against its CA bundle only;
// a server it can't verify never sees the Hello or the token.
func TestClientRefusesAServerItCannotVerify(t *testing.T) {
	e := newFakeEnv(t)
	other := telltaletest.New(t)
	telltaletest.WriteAgentCredentials(t, e.creds, e.token, other.CAPEM)
	c := e.client(t)
	run(t, c)
	e.noStream(t, 300*time.Millisecond)
	if msg := c.State().LastError; !strings.Contains(msg, "certificate") && !strings.Contains(msg, "authentication handshake") {
		t.Fatalf("last error = %q, want a TLS verification failure", msg)
	}
}

func TestClientInstallsPolicySetsAndResendsCompliance(t *testing.T) {
	e := newFakeEnv(t)
	c := e.client(t)
	var mu sync.Mutex
	var installed []policy.PolicySet
	c.OnPolicySet = func(s policy.PolicySet) error {
		mu.Lock()
		defer mu.Unlock()
		installed = append(installed, s)
		return nil
	}
	cr := &pb.ComplianceReport{Version: "cv1", PolicySetVersion: "ps1"}
	c.SubmitCompliance(cr)
	run(t, c)
	fs := e.nextStream(t)
	fs.handshake(t, nil)
	sent := fs.next(t).GetCompliance()
	fs.ack(t, sent.Nonce, sent.Version)

	set, _ := telltale.PolicySetToProto(policy.NewPolicySet([]policy.Policy{{Name: "p", Severity: mesh.SeverityInfo, Check: policy.CheckRef{ID: "x"}}}))
	fs.send(t, &pb.ServerMessage{Msg: &pb.ServerMessage_Policies{Policies: set}})
	ack := fs.next(t).GetAck()
	if ack == nil || ack.Nonce != set.Nonce || ack.Version != set.Version {
		t.Fatalf("policy set not acknowledged: %v", ack)
	}
	// Re-sent after a new set, even though unchanged and acknowledged.
	if again := fs.next(t).GetCompliance(); again.GetVersion() != "cv1" {
		t.Fatalf("compliance not resent after the policy set: %v", again)
	}
	mu.Lock()
	if len(installed) != 1 || installed[0].Version != set.Version {
		t.Fatalf("installed = %+v", installed)
	}
	mu.Unlock()

	bad := &pb.PolicySet{Nonce: "n2"} // no version: can't be decoded
	fs.send(t, &pb.ServerMessage{Msg: &pb.ServerMessage_Policies{Policies: bad}})
	for {
		m := fs.next(t)
		if m.GetCompliance() != nil {
			fs.ack(t, m.GetCompliance().Nonce, m.GetCompliance().Version)
			continue
		}
		if n := m.GetNack(); n == nil || n.Nonce != "n2" || n.Reason == "" {
			t.Fatalf("undecodable set not NACKed: %v", m)
		}
		break
	}
}

// --- Against the real server -------------------------------------------------------

type realServer struct {
	srv *grpc.Server
	tt  *server.Telltale
}

func startReal(t *testing.T, pki *telltaletest.PKI, store *server.Store, reg *server.PolicyRegistry, lis *bufconn.Listener) *realServer {
	t.Helper()
	tt := &server.Telltale{Store: store, Policies: reg, Log: testLogger()}
	tt.Tokens = &telltale.TokenWatcher{Dir: pki.TokDir, Log: testLogger(), OnChange: tt.TokensChanged}
	tt.Tokens.Load()
	srv := grpc.NewServer(tt.ServerOptions(pki.CertRld)...)
	pb.RegisterTelltaleServer(srv, tt)
	go func() { _ = srv.Serve(lis) }()
	return &realServer{srv: srv, tt: tt}
}

func (r *realServer) shutdown() {
	r.tt.Drain()
	r.srv.GracefulStop()
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// End to end: findings flow over an authenticated stream into incidents;
// the server restarts (Goodbye, new process, same store file); the agent
// reconnects by itself and resends; state is intact.
func TestAgentAndServerOverTelltaleSurviveAServerRestart(t *testing.T) {
	pki := telltaletest.New(t)
	token := pki.AddToken(t, "kind-local")
	path := filepath.Join(t.TempDir(), "store.json")

	var mu sync.Mutex
	lis := bufconn.Listen(1 << 20)
	dial := func(ctx context.Context, _ string) (net.Conn, error) {
		mu.Lock()
		l := lis
		mu.Unlock()
		return l.DialContext(ctx)
	}
	store, _ := server.NewStore(path)
	reg := server.NewPolicyRegistry(nil, "", testLogger())
	reg.Set(nil)
	s1 := startReal(t, pki, store, reg, lis)

	c := &TelltaleClient{
		Address: "passthrough:///telltale", ServerName: telltaletest.ServerName, CredentialsDir: pki.AgentCredentials(t, token),
		Cluster: "kind-local", AgentVersion: "test", MeshBackend: "istio", Log: testLogger(), Dialer: dial,
		MinBackoff: 20 * time.Millisecond, MaxBackoff: 100 * time.Millisecond, CredentialPoll: 20 * time.Millisecond, HeartbeatInterval: time.Hour,
		OnPolicySet: func(policy.PolicySet) error { return nil },
	}
	c.SubmitFindings(report(t, "istio.destinationrule.orphaned-subset"))
	run(t, c)
	waitFor(t, "an incident from the agent", func() bool { return len(store.ListIncidents("kind-local")) == 1 })
	waitFor(t, "connected state", func() bool { return c.State().Connected && c.State().Cluster == "kind-local" })
	before := store.ListIncidents("kind-local")[0]

	s1.shutdown()
	store2, err := server.NewStore(path)
	if err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	lis = bufconn.Listen(1 << 20)
	mu.Unlock()
	s2 := startReal(t, pki, store2, reg, lis)
	defer s2.shutdown()
	waitFor(t, "the agent to reconnect", func() bool { return len(s2.tt.Connected()) == 1 })
	waitFor(t, "the resent report to be acknowledged", func() bool {
		st := store2.ClusterStatuses(s2.tt.Connected(), nil)
		return len(st) == 1 && st[0].Connected && !st[0].LastSeen.Before(before.LastSeen)
	})
	after := store2.ListIncidents("kind-local")
	if len(after) != 1 || after[0].ID != before.ID || after[0].State != api.IncidentOpen {
		t.Fatalf("after restart: %+v", after)
	}

	// The finding clears: the incident resolves over the new stream.
	c.SubmitFindings(func() *pb.FindingsReport {
		r, _ := telltale.NewFindingsReport(time.Now(), nil, []*pb.AnalyzerStatus{{Id: "istio.destinationrule.orphaned-subset", State: pb.AnalyzerStatus_STATE_RAN}})
		return r
	}())
	waitFor(t, "the incident to resolve", func() bool {
		inc, _ := store2.GetIncident(before.ID)
		return inc.State == api.IncidentResolved
	})

	// Revoking the token ends the stream, and the agent can't get back in.
	pki.Revoke(t, "kind-local")
	s2.tt.Tokens.Load()
	waitFor(t, "the revoked agent to be refused", func() bool {
		return !c.State().Connected && strings.Contains(c.State().LastError, "Unauthenticated")
	})
	if len(s2.tt.Connected()) != 0 {
		t.Fatal("revoked agent still connected")
	}
}

func TestStatusCodesUsedForClassification(t *testing.T) {
	if !isSuperseded(status.Error(codes.AlreadyExists, "superseded")) || isSuperseded(errors.New("x")) {
		t.Fatal("superseded classification")
	}
}
