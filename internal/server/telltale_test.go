package server

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"
	"google.golang.org/protobuf/proto"

	pb "github.com/nirvanagit/talam/api/telltale/v1"
	"github.com/nirvanagit/talam/internal/apiauth"
	"github.com/nirvanagit/talam/internal/telltale"
	"github.com/nirvanagit/talam/internal/telltale/telltaletest"
	"github.com/nirvanagit/talam/pkg/api"
	"github.com/nirvanagit/talam/pkg/mesh"
	"github.com/nirvanagit/talam/pkg/policy"
)

// harness runs a real Telltale server (TLS, auth interceptor, store) on an
// in-memory listener.
type harness struct {
	t      *testing.T
	pki    *telltaletest.PKI
	store  *Store
	reg    *PolicyRegistry
	tt     *Telltale
	srv    *grpc.Server
	lis    *bufconn.Listener
	tokens map[string]string
	news   chan []api.Incident
}

func quiet() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func newHarness(t *testing.T, cfg TelltaleConfig, storePath string, pki *telltaletest.PKI) *harness {
	t.Helper()
	if pki == nil {
		pki = telltaletest.New(t)
	}
	store, err := NewStore(storePath)
	if err != nil {
		t.Fatal(err)
	}
	reg := NewPolicyRegistry(nil, "", quiet())
	h := &harness{t: t, pki: pki, store: store, reg: reg, tokens: map[string]string{}, news: make(chan []api.Incident, 16)}
	h.tt = &Telltale{Store: store, Policies: reg, Log: quiet(), Config: cfg, OnNewIncidents: func(i []api.Incident) { h.news <- i }}
	h.tt.Tokens = &telltale.TokenWatcher{Dir: pki.TokDir, Log: quiet(), OnChange: h.tt.TokensChanged}
	h.lis = bufconn.Listen(1 << 20)
	h.srv = grpc.NewServer(h.tt.ServerOptions(pki.CertRld)...)
	pb.RegisterTelltaleServer(h.srv, h.tt)
	go func() { _ = h.srv.Serve(h.lis) }()
	t.Cleanup(h.stop)
	return h
}

// stop drains like a shutdown does and waits for every handler to return,
// so nothing writes to the store afterwards.
func (h *harness) stop() {
	h.tt.Drain()
	done := make(chan struct{})
	go func() { h.srv.GracefulStop(); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		h.srv.Stop()
		h.t.Error("handlers didn't return after Drain")
	}
}

// token issues (once) and returns cluster's token, reloading the server's
// token set.
func (h *harness) token(cluster string) string {
	if tok, ok := h.tokens[cluster]; ok {
		return tok
	}
	tok := h.pki.AddToken(h.t, cluster)
	h.tokens[cluster] = tok
	h.tt.Tokens.Load()
	return tok
}

type bearerCreds struct {
	token  string
	secure bool
}

func (b bearerCreds) GetRequestMetadata(context.Context, ...string) (map[string]string, error) {
	if b.token == "" {
		return nil, nil
	}
	return map[string]string{"authorization": "Bearer " + b.token}, nil
}
func (b bearerCreds) RequireTransportSecurity() bool { return b.secure }

func (h *harness) conn(token string, caPEM []byte) *grpc.ClientConn {
	h.t.Helper()
	if caPEM == nil {
		caPEM = h.pki.CAPEM
	}
	tlsCfg, err := telltale.ClientTLSConfig(caPEM, telltaletest.ServerName)
	if err != nil {
		h.t.Fatal(err)
	}
	cc, err := grpc.NewClient("passthrough:///bufnet",
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) { return h.lis.DialContext(ctx) }),
		grpc.WithTransportCredentials(credentials.NewTLS(tlsCfg)),
		grpc.WithPerRPCCredentials(bearerCreds{token: token, secure: true}))
	if err != nil {
		h.t.Fatal(err)
	}
	h.t.Cleanup(func() { cc.Close() })
	return cc
}

// rawAgent drives one Report stream by hand.
type rawAgent struct {
	t      *testing.T
	stream pb.Telltale_ReportClient
	cancel context.CancelFunc
	in     chan recvMsg
}

type recvMsg struct {
	m   *pb.ServerMessage
	err error
}

func (h *harness) open(token string) *rawAgent {
	h.t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	h.t.Cleanup(cancel)
	stream, err := pb.NewTelltaleClient(h.conn(token, nil)).Report(ctx)
	if err != nil {
		h.t.Fatal(err)
	}
	a := &rawAgent{t: h.t, stream: stream, cancel: cancel, in: make(chan recvMsg, 16)}
	go func() {
		for {
			m, err := stream.Recv()
			a.in <- recvMsg{m, err}
			if err != nil {
				return
			}
		}
	}()
	return a
}

func (a *rawAgent) send(m *pb.AgentMessage) {
	a.t.Helper()
	_ = a.stream.Send(m) // a refused stream surfaces on recv
}

func (a *rawAgent) hello(caps ...string) {
	if len(caps) == 0 {
		caps = []string{telltale.CapReport, telltale.CapPolicy, "check:istio.mtls.strict"}
	}
	a.send(&pb.AgentMessage{Msg: &pb.AgentMessage_Hello{Hello: &pb.Hello{AgentVersion: "test", MeshBackend: "istio", Capabilities: caps}}})
}

func (a *rawAgent) recv() (*pb.ServerMessage, error) {
	a.t.Helper()
	select {
	case r := <-a.in:
		return r.m, r.err
	case <-time.After(5 * time.Second):
		a.t.Fatal("timed out waiting for the server")
		return nil, nil
	}
}

func (a *rawAgent) expect() *pb.ServerMessage {
	a.t.Helper()
	m, err := a.recv()
	if err != nil {
		a.t.Fatalf("stream failed: %v", err)
	}
	return m
}

// expectCode waits for the stream to end with code.
func (a *rawAgent) expectCode(code codes.Code) error {
	a.t.Helper()
	for {
		m, err := a.recv()
		if err != nil {
			if status.Code(err) != code {
				a.t.Fatalf("stream ended with %v, want %v", err, code)
			}
			return err
		}
		_ = m
	}
}

// connect opens a stream for cluster and completes the handshake.
func (h *harness) connect(cluster string) (*rawAgent, *pb.Welcome) {
	h.t.Helper()
	a := h.open(h.token(cluster))
	a.hello()
	w := a.expect().GetWelcome()
	if w == nil {
		h.t.Fatal("first server message is not Welcome")
	}
	return a, w
}

func findingsReport(t *testing.T, statuses []*pb.AnalyzerStatus, findings ...mesh.Finding) *pb.FindingsReport {
	t.Helper()
	r, err := telltale.NewFindingsReport(time.Now(), findings, statuses)
	if err != nil {
		t.Fatal(err)
	}
	r.Nonce = telltale.NewNonce()
	return r
}

func ranAll(ids ...string) []*pb.AnalyzerStatus {
	var out []*pb.AnalyzerStatus
	for _, id := range ids {
		out = append(out, &pb.AnalyzerStatus{Id: id, State: pb.AnalyzerStatus_STATE_RAN})
	}
	return out
}

func reportMsg(r *pb.FindingsReport) *pb.AgentMessage {
	return &pb.AgentMessage{Msg: &pb.AgentMessage_Report{Report: r}}
}

func (a *rawAgent) expectAck(nonce, version string) {
	a.t.Helper()
	m := a.expect()
	if ack := m.GetAck(); ack == nil || ack.Nonce != nonce || ack.Version != version {
		a.t.Fatalf("want ACK %s/%s, got %v", nonce, version, m)
	}
}

func (a *rawAgent) expectNack(nonce string) *pb.Nack {
	a.t.Helper()
	m := a.expect()
	n := m.GetNack()
	if n == nil || n.Nonce != nonce {
		a.t.Fatalf("want NACK for %s, got %v", nonce, m)
	}
	return n
}

// --- Authentication and transport security ---------------------------------

func TestTelltaleRefusesStreamsWithoutAValidToken(t *testing.T) {
	h := newHarness(t, TelltaleConfig{}, "", nil)
	h.token("c1")
	for name, tok := range map[string]string{"no token": "", "unknown token": "talam_tt_not-a-real-token"} {
		a := h.open(tok)
		a.hello()
		if err := a.expectCode(codes.Unauthenticated); err == nil {
			t.Fatalf("%s: accepted", name)
		}
	}
	if len(h.tt.Connected()) != 0 {
		t.Fatal("a refused stream was registered")
	}
}

func TestTelltaleRefusesPlaintext(t *testing.T) {
	h := newHarness(t, TelltaleConfig{}, "", nil)
	tok := h.token("c1")
	cc, err := grpc.NewClient("passthrough:///bufnet",
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) { return h.lis.DialContext(ctx) }),
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithPerRPCCredentials(bearerCreds{token: tok, secure: false}))
	if err != nil {
		t.Fatal(err)
	}
	defer cc.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	stream, err := pb.NewTelltaleClient(cc).Report(ctx)
	if err == nil {
		_ = stream.Send(&pb.AgentMessage{Msg: &pb.AgentMessage_Hello{Hello: &pb.Hello{Capabilities: []string{telltale.CapReport}}}})
		_, err = stream.Recv()
	}
	if status.Code(err) != codes.Unavailable {
		t.Fatalf("plaintext client with a valid token got %v, want the connection refused", err)
	}
	if len(h.tt.Connected()) != 0 {
		t.Fatal("a plaintext stream was registered")
	}
}

// An agent verifies the server against its CA bundle only: a server with a
// certificate from another CA (an impostor) is refused before the token is
// ever sent.
func TestTelltaleClientRefusesAServerFromAnotherCA(t *testing.T) {
	h := newHarness(t, TelltaleConfig{}, "", nil)
	other := telltaletest.New(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	stream, err := pb.NewTelltaleClient(h.conn(h.token("c1"), other.CAPEM)).Report(ctx)
	if err == nil {
		_, err = stream.Recv()
	}
	if status.Code(err) != codes.Unavailable {
		t.Fatalf("got %v, want a TLS verification failure", err)
	}
}

// The server names the cluster from the token alone. A report on c2's
// stream lands on c2, whatever the agent was configured to call itself.
func TestTelltaleIdentityComesFromTheToken(t *testing.T) {
	h := newHarness(t, TelltaleConfig{}, "", nil)
	h.token("c1")
	a, w := h.connect("c2")
	if w.Cluster != "c2" {
		t.Fatalf("welcome names %q", w.Cluster)
	}
	r := findingsReport(t, ranAll("a"), finding("c1", "a", "x", time.Now()))
	a.send(reportMsg(r))
	a.expectAck(r.Nonce, r.Version)
	if len(h.store.ListIncidents("c1")) != 0 || len(h.store.ListIncidents("c2")) != 1 {
		t.Fatalf("incident filed under the wrong cluster: c1=%d c2=%d", len(h.store.ListIncidents("c1")), len(h.store.ListIncidents("c2")))
	}
}

func TestTelltaleProbeIsNotRegistered(t *testing.T) {
	h := newHarness(t, TelltaleConfig{}, "", nil)
	agent, _ := h.connect("c1")
	probe := h.open(h.token("c1"))
	probe.hello(telltale.CapReport, telltale.CapProbe)
	if w := probe.expect().GetWelcome(); w == nil || w.Cluster != "c1" {
		t.Fatal("probe got no Welcome")
	}
	if _, err := probe.recv(); err != io.EOF {
		t.Fatalf("probe stream should end cleanly, got %v", err)
	}
	// The agent's stream is untouched.
	r := findingsReport(t, ranAll("a"))
	agent.send(reportMsg(r))
	agent.expectAck(r.Nonce, r.Version)
}

// --- Handshake ------------------------------------------------------------------

func TestTelltaleHandshakeRules(t *testing.T) {
	h := newHarness(t, TelltaleConfig{HelloTimeout: 200 * time.Millisecond}, "", nil)
	tok := h.token("c1")

	a := h.open(tok)
	a.send(reportMsg(findingsReport(t, nil)))
	a.expectCode(codes.InvalidArgument)

	a = h.open(tok)
	a.hello("tools.v9")
	a.expectCode(codes.FailedPrecondition)

	a = h.open(tok)
	a.expectCode(codes.DeadlineExceeded)

	a, w := h.connect("c1")
	if w.MaxReportBytes != 4<<20 || w.KeepaliveReportInterval.AsDuration() != 5*time.Minute || w.AckTimeout.AsDuration() != 30*time.Second {
		t.Fatalf("defaults: %v", w)
	}
	a.hello()
	a.expectCode(codes.InvalidArgument)
}

// --- Report rules ------------------------------------------------------------------

func TestTelltaleAppliesReportsAndResolvesOnlyAnalyzersThatRan(t *testing.T) {
	h := newHarness(t, TelltaleConfig{}, "", nil)
	a, _ := h.connect("c1")

	r1 := findingsReport(t, ranAll("a"), finding("", "a", "x", time.Now()))
	a.send(reportMsg(r1))
	a.expectAck(r1.Nonce, r1.Version)
	select {
	case news := <-h.news:
		if len(news) != 1 {
			t.Fatalf("new incidents = %d", len(news))
		}
	case <-time.After(2 * time.Second):
		t.Fatal("new incident not handed to the orchestrator")
	}

	// Skipped: didn't look, so not resolved.
	r2 := findingsReport(t, []*pb.AnalyzerStatus{{Id: "a", State: pb.AnalyzerStatus_STATE_SKIPPED}})
	a.send(reportMsg(r2))
	a.expectAck(r2.Nonce, r2.Version)
	// Errored and unlisted: same.
	r3 := findingsReport(t, []*pb.AnalyzerStatus{{Id: "a", State: pb.AnalyzerStatus_STATE_ERROR, Message: "boom"}})
	a.send(reportMsg(r3))
	a.expectAck(r3.Nonce, r3.Version)
	r4 := findingsReport(t, ranAll("other"))
	a.send(reportMsg(r4))
	a.expectAck(r4.Nonce, r4.Version)
	if inc := h.store.ListIncidents("c1")[0]; inc.State != api.IncidentOpen {
		t.Fatal("an analyzer that didn't run resolved its incident")
	}
	r5 := findingsReport(t, ranAll("a"))
	a.send(reportMsg(r5))
	a.expectAck(r5.Nonce, r5.Version)
	if inc := h.store.ListIncidents("c1")[0]; inc.State != api.IncidentResolved {
		t.Fatal("a clean report from the analyzer that ran didn't resolve its incident")
	}
}

func TestTelltaleNacksMalformedReportsWithoutApplyingThem(t *testing.T) {
	h := newHarness(t, TelltaleConfig{}, "", nil)
	a, _ := h.connect("c1")
	good := findingsReport(t, ranAll("a"), finding("", "a", "x", time.Now()))
	a.send(reportMsg(good))
	a.expectAck(good.Nonce, good.Version)

	// Claims a clean cluster through a finding-less analyzer list, but also
	// carries a finding from an analyzer it says didn't run: contradictory.
	bad := findingsReport(t, []*pb.AnalyzerStatus{{Id: "a", State: pb.AnalyzerStatus_STATE_RAN}, {Id: "b", State: pb.AnalyzerStatus_STATE_SKIPPED}},
		finding("", "b", "y", time.Now()))
	a.send(reportMsg(bad))
	n := a.expectNack(bad.Nonce)
	if n.Version != bad.Version || n.Reason == "" {
		t.Fatalf("nack = %v", n)
	}
	if inc := h.store.ListIncidents("c1"); len(inc) != 1 || inc[0].State != api.IncidentOpen {
		t.Fatal("a NACKed report changed incident state")
	}
	spoof := findingsReport(t, ranAll("policy/mtls"), policyFinding("", "mtls", "shop"))
	a.send(reportMsg(spoof))
	a.expectNack(spoof.Nonce)

	st := h.store.ClusterStatuses(nil, nil)
	if st[0].LastNack == nil || st[0].LastNack.Kind != "findings" {
		t.Fatalf("NACK not recorded for the admin view: %+v", st[0].LastNack)
	}
	// The stream survives a NACK.
	r := findingsReport(t, ranAll("a"))
	a.send(reportMsg(r))
	a.expectAck(r.Nonce, r.Version)
}

func TestTelltaleAcknowledgesAnUnchangedReportWithoutReapplyingIt(t *testing.T) {
	h := newHarness(t, TelltaleConfig{}, "", nil)
	a, _ := h.connect("c1")
	r := findingsReport(t, ranAll("a"), finding("", "a", "x", time.Now()))
	a.send(reportMsg(r))
	a.expectAck(r.Nonce, r.Version)
	again := findingsReport(t, ranAll("a"), finding("", "a", "x", time.Now().Add(time.Minute)))
	if again.Version != r.Version || again.Nonce == r.Nonce {
		t.Fatal("test setup: expected same version, new nonce")
	}
	a.send(reportMsg(again))
	a.expectAck(again.Nonce, again.Version)
	if n := len(h.store.ListIncidents("c1")[0].Findings); n != 1 {
		t.Fatalf("unchanged report re-applied: %d findings in history", n)
	}
}

// One agent per cluster: a newer stream ends the older one with
// ALREADY_EXISTS, and the older one can't apply anything after that.
func TestTelltaleNewerStreamSupersedesTheOlder(t *testing.T) {
	h := newHarness(t, TelltaleConfig{}, "", nil)
	old, _ := h.connect("c1")
	newer, _ := h.connect("c1")
	err := old.expectCode(codes.AlreadyExists)
	if st, _ := status.FromError(err); st.Message() == "" {
		t.Fatal("superseded without a reason")
	}
	stale := findingsReport(t, ranAll("a"), finding("", "a", "x", time.Now()))
	old.send(reportMsg(stale))
	if len(h.store.ListIncidents("c1")) != 0 {
		t.Fatal("a superseded stream applied a report")
	}
	r := findingsReport(t, ranAll("a"))
	newer.send(reportMsg(r))
	newer.expectAck(r.Nonce, r.Version)
	if c := h.tt.Connected(); len(c) != 1 {
		t.Fatalf("connected = %v", c)
	}
}

// --- Lifecycle ----------------------------------------------------------------------

func TestTelltaleRevokedTokenEndsTheStream(t *testing.T) {
	h := newHarness(t, TelltaleConfig{}, "", nil)
	a, _ := h.connect("c1")
	other, _ := h.connect("c2")
	h.pki.Revoke(t, "c1")
	h.tt.Tokens.Load()
	a.expectCode(codes.Unauthenticated)
	// Other clusters are unaffected.
	r := findingsReport(t, ranAll("a"))
	other.send(reportMsg(r))
	other.expectAck(r.Nonce, r.Version)
	// And the revoked token can't reconnect.
	again := h.open(h.tokens["c1"])
	again.hello()
	again.expectCode(codes.Unauthenticated)
}

// A stream authenticates when it opens but registers only at Hello. A
// token revoked in between must not register: TokensChanged only ends
// registered streams, so without the check in register such a stream would
// supersede the real agent and run until its maximum age.
func TestTelltaleTokenRevokedDuringTheHandshakeIsRefused(t *testing.T) {
	h := newHarness(t, TelltaleConfig{}, "", nil)
	agent, _ := h.connect("c1")
	pending := h.open(h.token("c1")) // authenticated, no Hello yet
	time.Sleep(50 * time.Millisecond)
	h.pki.Revoke(t, "c1")
	h.tt.Tokens.Load()
	agent.expectCode(codes.Unauthenticated)

	pending.hello()
	pending.expectCode(codes.Unauthenticated)
	if c := h.tt.Connected(); len(c) != 0 {
		t.Fatalf("a stream with a revoked token registered: %v", c)
	}
	if len(h.store.ListIncidents("c1")) != 0 {
		t.Fatal("state changed")
	}
}

// A report the server had received but not applied when its token was revoked
// must not be applied afterwards.
func TestTelltaleReportQueuedDuringARevocationIsNotApplied(t *testing.T) {
	h := newHarness(t, TelltaleConfig{}, "", nil)
	a, _ := h.connect("c1")
	mu := h.tt.clusterLock("c1")
	mu.Lock()
	a.send(reportMsg(findingsReport(t, ranAll("a"), finding("", "a", "x", time.Now()))))
	time.Sleep(50 * time.Millisecond) // the report now waits for the lock
	h.pki.Revoke(t, "c1")
	h.tt.Tokens.Load()
	mu.Unlock()
	a.expectCode(codes.Unauthenticated)
	time.Sleep(50 * time.Millisecond)
	if inc := h.store.ListIncidents("c1"); len(inc) != 0 {
		t.Fatalf("applied after the revocation: %+v", inc)
	}
}

// An ACK promises the report is persisted. If the store can't be written
// the stream ends with UNAVAILABLE instead; the resend on the next stream
// is acknowledged once the write succeeds, and isn't applied twice.
func TestTelltaleDoesNotAcknowledgeWhatItCannotPersist(t *testing.T) {
	dir := t.TempDir()
	h := newHarness(t, TelltaleConfig{}, filepath.Join(dir, "store.json"), nil)
	a, _ := h.connect("c1")
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	r := findingsReport(t, ranAll("a"), finding("", "a", "x", time.Now()))
	a.send(reportMsg(r))
	a.expectCode(codes.Unavailable)

	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	b, _ := h.connect("c1")
	resend := proto.Clone(r).(*pb.FindingsReport)
	resend.Nonce = telltale.NewNonce()
	b.send(reportMsg(resend))
	b.expectAck(resend.Nonce, resend.Version)
	if inc := h.store.ListIncidents("c1"); len(inc) != 1 || len(inc[0].Findings) != 1 {
		t.Fatalf("incidents after the retry: %+v", inc)
	}
	reloaded, err := NewStore(filepath.Join(dir, "store.json"))
	if err != nil || len(reloaded.ListIncidents("c1")) != 1 {
		t.Fatalf("the acknowledged report isn't on disk: %v", err)
	}
}

func TestTelltaleStreamsEndAtMaxAgeWithGoodbye(t *testing.T) {
	h := newHarness(t, TelltaleConfig{MaxStreamAge: 300 * time.Millisecond}, "", nil)
	a, _ := h.connect("c1")
	m := a.expect()
	if g := m.GetGoodbye(); g == nil || g.Reason == "" {
		t.Fatalf("want Goodbye, got %v", m)
	}
	if _, err := a.recv(); err != io.EOF {
		t.Fatalf("stream should end cleanly after Goodbye, got %v", err)
	}
}

func TestTelltaleDrainSaysGoodbyeAndRefusesNewStreams(t *testing.T) {
	h := newHarness(t, TelltaleConfig{}, "", nil)
	a, _ := h.connect("c1")
	h.tt.Drain()
	m := a.expect()
	if g := m.GetGoodbye(); g == nil || g.ReconnectAfter.AsDuration() <= 0 {
		t.Fatalf("want Goodbye with a reconnect delay, got %v", m)
	}
	a.expectCode(codes.Unavailable)
	b := h.open(h.token("c1"))
	b.hello()
	b.expectCode(codes.Unavailable)
}

func TestTelltaleCapsConcurrentSetups(t *testing.T) {
	h := newHarness(t, TelltaleConfig{MaxConcurrentSetups: 1, HelloTimeout: 2 * time.Second}, "", nil)
	slow := h.open(h.token("c1")) // holds the only setup slot: no Hello yet
	time.Sleep(100 * time.Millisecond)
	b := h.open(h.token("c2"))
	b.hello()
	b.expectCode(codes.ResourceExhausted)
	slow.hello()
	if slow.expect().GetWelcome() == nil {
		t.Fatal("slow agent not welcomed")
	}
	c, _ := h.connect("c2") // the slot is free again
	_ = c
}

// State survives a server restart: incidents and the last applied version
// are in the store file, so the agent's resend on reconnect is acknowledged
// without reopening anything.
func TestTelltaleServerRestartKeepsState(t *testing.T) {
	path := filepath.Join(t.TempDir(), "store.json")
	pki := telltaletest.New(t)
	h1 := newHarness(t, TelltaleConfig{}, path, pki)
	a, _ := h1.connect("c1")
	r := findingsReport(t, ranAll("a"), finding("", "a", "x", time.Now()))
	a.send(reportMsg(r))
	a.expectAck(r.Nonce, r.Version)
	<-h1.news
	before := h1.store.ListIncidents("c1")
	h1.stop()

	h2 := newHarness(t, TelltaleConfig{}, path, pki)
	h2.tokens = h1.tokens
	h2.tt.Tokens.Load()
	b, _ := h2.connect("c1")
	resend := proto.Clone(r).(*pb.FindingsReport)
	resend.Nonce = telltale.NewNonce()
	b.send(reportMsg(resend))
	b.expectAck(resend.Nonce, resend.Version)
	after := h2.store.ListIncidents("c1")
	if len(after) != 1 || after[0].ID != before[0].ID || after[0].State != api.IncidentOpen || len(after[0].Findings) != 1 {
		t.Fatalf("state after restart: %+v (before %+v)", after, before)
	}
	select {
	case n := <-h2.news:
		t.Fatalf("restart reopened %d incidents", len(n))
	default:
	}
}

// --- Policies and compliance (ADR-0011) ---------------------------------------------

func complianceMsg(t *testing.T, r policy.ComplianceReport) (*pb.AgentMessage, *pb.ComplianceReport) {
	t.Helper()
	m, err := telltale.ComplianceToProto(r)
	if err != nil {
		t.Fatal(err)
	}
	m.Nonce = telltale.NewNonce()
	return &pb.AgentMessage{Msg: &pb.AgentMessage_Compliance{Compliance: m}}, m
}

func TestTelltalePushesPolicySetsAndAppliesCurrentComplianceOnly(t *testing.T) {
	h := newHarness(t, TelltaleConfig{}, "", nil)
	h.reg.Set([]policy.Policy{
		{Name: "mtls", Severity: mesh.SeverityCritical, Check: policy.CheckRef{ID: "istio.mtls.strict"}, RaiseIncident: true},
		{Name: "only-c2", Severity: mesh.SeverityInfo, Check: policy.CheckRef{ID: "istio.mtls.strict"}, Clusters: policy.ClusterSelector{Names: []string{"c2"}}},
	})
	a, _ := h.connect("c1")
	ps := a.expect().GetPolicies()
	if ps == nil || len(ps.Policies) != 1 || ps.Policies[0].Name != "mtls" {
		t.Fatalf("want c1's policy set on connect, got %v", ps)
	}
	a.send(&pb.AgentMessage{Msg: &pb.AgentMessage_Ack{Ack: &pb.Ack{Nonce: ps.Nonce, Version: ps.Version}}})

	nc := policy.Result{Policy: "mtls", Status: policy.StatusNonCompliant, Severity: mesh.SeverityCritical, Target: mesh.ResourceRef{Kind: "Namespace", Namespace: "shop", Name: "shop"}}
	msg, m := complianceMsg(t, complianceReport("agent-name", ps.Version, nc))
	a.send(msg)
	a.expectAck(m.Nonce, m.Version)
	open := h.store.ListIncidents("c1")
	if len(open) != 1 || open[0].Findings[0].AnalyzerID != "policy/mtls" {
		t.Fatalf("want one policy incident, got %+v", open)
	}

	// A clean report for some other set version is stored, shown as
	// stale, and ACKed, but resolves nothing.
	msg, m = complianceMsg(t, complianceReport("c1", "older", policy.Result{Policy: "mtls", Status: policy.StatusCompliant, Severity: mesh.SeverityCritical}))
	a.send(msg)
	a.expectAck(m.Nonce, m.Version)
	if inc, _ := h.store.GetIncident(open[0].ID); inc.State != api.IncidentOpen {
		t.Fatal("a report for another policy set resolved an incident")
	}
	if st := h.store.ComplianceStatuses(func(string) string { return ps.Version }); !st[0].Stale || st[0].Report.Cluster != "c1" {
		t.Fatalf("compliance status = %+v", st)
	}

	// A changed set is pushed to the open stream.
	h.reg.Set([]policy.Policy{{Name: "mtls", Severity: mesh.SeverityWarning, Check: policy.CheckRef{ID: "istio.mtls.strict"}, RaiseIncident: true}})
	ps2 := a.expect().GetPolicies()
	if ps2 == nil || ps2.Version == ps.Version {
		t.Fatalf("changed set not pushed: %v", ps2)
	}
	msg, m = complianceMsg(t, complianceReport("c1", ps2.Version, policy.Result{Policy: "mtls", Status: policy.StatusCompliant, Severity: mesh.SeverityWarning}))
	a.send(msg)
	a.expectAck(m.Nonce, m.Version)
	if inc, _ := h.store.GetIncident(open[0].ID); inc.State != api.IncidentResolved {
		t.Fatal("a clean report for the current set didn't resolve the incident")
	}
}

// An agent resends its unchanged compliance report on every new stream and
// after every policy set push. Applying it again would add the same
// findings to every policy incident's history once more.
func TestTelltaleAppliesAnUnchangedComplianceReportOnce(t *testing.T) {
	h := newHarness(t, TelltaleConfig{}, "", nil)
	h.reg.Set([]policy.Policy{{Name: "mtls", Severity: mesh.SeverityCritical, Check: policy.CheckRef{ID: "istio.mtls.strict"}, RaiseIncident: true}})
	a, _ := h.connect("c1")
	ps := a.expect().GetPolicies()
	nc := policy.Result{Policy: "mtls", Status: policy.StatusNonCompliant, Severity: mesh.SeverityCritical, Target: mesh.ResourceRef{Kind: "Namespace", Namespace: "shop", Name: "shop"}}
	for range 3 {
		msg, m := complianceMsg(t, complianceReport("c1", ps.Version, nc))
		a.send(msg)
		a.expectAck(m.Nonce, m.Version)
	}
	inc := h.store.ListIncidents("c1")
	if len(inc) != 1 || len(inc[0].Findings) != 1 {
		t.Fatalf("unchanged report applied more than once: %d incidents, %d findings", len(inc), len(inc[0].Findings))
	}
	// A changed report is applied.
	nc.Message = "changed"
	msg, m := complianceMsg(t, complianceReport("c1", ps.Version, nc))
	a.send(msg)
	a.expectAck(m.Nonce, m.Version)
	if n := len(h.store.ListIncidents("c1")[0].Findings); n != 2 {
		t.Fatalf("changed report not applied: %d findings", n)
	}
}

// After a restart the agent may reconnect before the server has read its
// policies. Its resend is then stored as stale; that must not make the
// server forget the version it already applied, or the resend after the
// policies load would add every finding to the incidents' history again.
func TestTelltaleComplianceAppliedOnceAcrossARestartBeforePoliciesLoad(t *testing.T) {
	path := filepath.Join(t.TempDir(), "store.json")
	pki := telltaletest.New(t)
	policies := []policy.Policy{{Name: "mtls", Severity: mesh.SeverityCritical, Check: policy.CheckRef{ID: "istio.mtls.strict"}, RaiseIncident: true}}
	nc := policy.Result{Policy: "mtls", Status: policy.StatusNonCompliant, Severity: mesh.SeverityCritical, Target: mesh.ResourceRef{Kind: "Namespace", Namespace: "shop", Name: "shop"}}

	h1 := newHarness(t, TelltaleConfig{}, path, pki)
	h1.reg.Set(policies)
	a, _ := h1.connect("c1")
	ps := a.expect().GetPolicies()
	report := complianceReport("c1", ps.Version, nc)
	msg, m := complianceMsg(t, report)
	a.send(msg)
	a.expectAck(m.Nonce, m.Version)
	h1.stop()

	h2 := newHarness(t, TelltaleConfig{}, path, pki) // policies not loaded yet
	h2.tokens = h1.tokens
	h2.tt.Tokens.Load()
	b, _ := h2.connect("c1")
	msg, m = complianceMsg(t, report)
	b.send(msg)
	b.expectAck(m.Nonce, m.Version) // stored as stale
	h2.reg.Set(policies)
	if ps2 := b.expect().GetPolicies(); ps2.GetVersion() != ps.Version {
		t.Fatalf("pushed %v", ps2)
	}
	msg, m = complianceMsg(t, report)
	b.send(msg)
	b.expectAck(m.Nonce, m.Version)

	inc := h2.store.ListIncidents("c1")
	if len(inc) != 1 || len(inc[0].Findings) != 1 {
		t.Fatalf("applied again after the restart: %d incidents, %d findings", len(inc), len(inc[0].Findings))
	}
	if st := h2.store.ComplianceStatuses(func(string) string { return ps.Version }); st[0].Stale {
		t.Fatal("the current report is shown as stale")
	}
}

// Until the server has read its policies it pushes no set (an empty one
// would close every policy incident), and reports change no incident.
func TestTelltaleSendsNoPolicySetUntilPoliciesAreLoaded(t *testing.T) {
	h := newHarness(t, TelltaleConfig{}, "", nil)
	news := h.store.IngestCompliance(complianceReport("c1", "v1"), true, []mesh.Finding{policyFinding("c1", "mtls", "shop")})
	a, _ := h.connect("c1")
	msg, m := complianceMsg(t, complianceReport("c1", policy.NewPolicySet(nil).Version))
	a.send(msg)
	a.expectAck(m.Nonce, m.Version) // the ACK is first: nothing was pushed
	if inc, _ := h.store.GetIncident(news[0].ID); inc.State != api.IncidentOpen {
		t.Fatal("report ingested before policies were loaded resolved a policy incident")
	}
	h.reg.Set(nil)
	if ps := a.expect().GetPolicies(); ps == nil {
		t.Fatal("no policy set pushed once the policies were loaded")
	}
}

func TestTelltaleComplianceRequiresThePolicyCapability(t *testing.T) {
	h := newHarness(t, TelltaleConfig{}, "", nil)
	h.reg.Set(nil)
	a := h.open(h.token("c1"))
	a.hello(telltale.CapReport)
	w := a.expect().GetWelcome()
	if w == nil || len(w.Capabilities) != 1 {
		t.Fatalf("welcome = %v", w)
	}
	msg, m := complianceMsg(t, complianceReport("c1", "v"))
	a.send(msg)
	a.expectNack(m.Nonce)
}

func TestClustersEndpointShowsConnectedAndStale(t *testing.T) {
	h := newHarness(t, TelltaleConfig{}, "", nil)
	h.token("idle")
	a, _ := h.connect("c1")
	tok, hash, _ := apiauth.NewToken()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "viewer"), []byte(apiauth.Entry([]apiauth.Role{apiauth.RoleViewer}, []string{"*"}, hash)), 0o600); err != nil {
		t.Fatal(err)
	}
	set, err := apiauth.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	srv := &Server{Store: h.store, Policies: h.reg, Telltale: h.tt, Auth: &Auth{Principals: func() *apiauth.Set { return set }}}
	ts := httptest.NewServer(srv.Routes())
	defer ts.Close()
	get := func() map[string]api.ClusterStatus {
		req, _ := http.NewRequest("GET", ts.URL+"/v1/clusters", nil)
		req.Header.Set("Authorization", "Bearer "+tok)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var list []api.ClusterStatus
		_ = json.NewDecoder(resp.Body).Decode(&list)
		out := map[string]api.ClusterStatus{}
		for _, c := range list {
			out[c.Cluster] = c
		}
		return out
	}
	got := get()
	if c := got["c1"]; !c.Connected || c.StaleSince != nil || c.AgentVersion != "test" || len(c.Checks) != 1 || !c.Registered {
		t.Fatalf("c1 = %+v", c)
	}
	if c := got["idle"]; c.Connected || !c.Registered {
		t.Fatalf("idle = %+v", c)
	}
	a.cancel()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && get()["c1"].Connected {
		time.Sleep(20 * time.Millisecond)
	}
	if c := get()["c1"]; c.Connected || c.StaleSince == nil {
		t.Fatalf("after disconnect c1 = %+v", c)
	}
}
