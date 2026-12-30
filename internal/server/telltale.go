package server

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"slices"
	"strings"
	"sync"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/keepalive"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/durationpb"

	pb "github.com/nirvanagit/talam/api/telltale/v1"
	ipolicy "github.com/nirvanagit/talam/internal/policy"
	"github.com/nirvanagit/talam/internal/telltale"
	"github.com/nirvanagit/talam/pkg/api"
)

// TelltaleConfig holds the server's protocol parameters (ADR-0010). Zero
// values take the defaults below.
type TelltaleConfig struct {
	KeepaliveReportInterval time.Duration // 5m: agents resend unchanged reports this often
	MaxReportBytes          int           // 4 MiB: gRPC's default message limit
	AckTimeout              time.Duration // 30s: agents treat a longer wait as a broken stream
	MaxStreamAge            time.Duration // 30m, ±10% jitter: bounds how long a revoked token keeps working
	HelloTimeout            time.Duration // 10s: a stream must say Hello within this
	MaxConcurrentSetups     int           // 16: streams between connect and Welcome
	TrafficLearning         time.Duration // 7 days: how long a cluster's calls are learned before new ones are events
}

func (c TelltaleConfig) withDefaults() TelltaleConfig {
	if c.KeepaliveReportInterval == 0 {
		c.KeepaliveReportInterval = 5 * time.Minute
	}
	if c.MaxReportBytes == 0 {
		c.MaxReportBytes = 4 << 20
	}
	if c.AckTimeout == 0 {
		c.AckTimeout = 30 * time.Second
	}
	if c.MaxStreamAge == 0 {
		c.MaxStreamAge = 30 * time.Minute
	}
	if c.HelloTimeout == 0 {
		c.HelloTimeout = 10 * time.Second
	}
	if c.MaxConcurrentSetups == 0 {
		c.MaxConcurrentSetups = 16
	}
	if c.TrafficLearning == 0 {
		c.TrafficLearning = 7 * 24 * time.Hour // covers calls made once a week
	}
	return c
}

// Telltale is the server end of the Telltale protocol: one Report stream
// per cluster, authenticated by a per-cluster bearer token over TLS.
type Telltale struct {
	pb.UnimplementedTelltaleServer

	Store    *Store
	Policies *PolicyRegistry
	Tokens   *telltale.TokenWatcher
	// OnNewIncidents runs the explain/propose flow; called in its own
	// goroutine so a slow LLM never delays an acknowledgement.
	OnNewIncidents func([]api.Incident)
	Log            *slog.Logger
	Config         TelltaleConfig

	initOnce sync.Once
	cfg      TelltaleConfig
	setups   chan struct{}
	draining chan struct{}
	drainMu  sync.Once

	mu      sync.Mutex
	streams map[string]*reportStream // live stream per cluster
	applyMu map[string]*sync.Mutex   // serializes report application per cluster
	nextID  uint64
}

type reportStream struct {
	id        uint64
	cluster   string
	tokenHash string
	since     time.Time
	ctx       context.Context
	cancel    context.CancelCauseFunc

	peer        string       // the connection it runs on
	servesTools bool         // negotiated tools.v1
	followUps   bool         // the cluster allows calls the LLM chooses
	tools       *toolSession // guarded by Telltale.mu; nil until its Tools stream is ready
}

// endStream ends a stream with a gRPC status the handler returns.
func (r *reportStream) end(err error) { r.cancel(err) }

type identity struct {
	cluster   string
	tokenHash string
}

type identityKey struct{}

func (t *Telltale) init() {
	t.initOnce.Do(func() {
		t.cfg = t.Config.withDefaults()
		t.setups = make(chan struct{}, t.cfg.MaxConcurrentSetups)
		t.draining = make(chan struct{})
		t.streams = map[string]*reportStream{}
		t.applyMu = map[string]*sync.Mutex{}
	})
}

// ServerOptions returns the gRPC options Telltale needs: TLS, the auth
// interceptors, the message size limit, and keepalives every 30 seconds in
// both directions so load balancers don't cut idle streams.
func (t *Telltale) ServerOptions(certs *telltale.CertReloader) []grpc.ServerOption {
	t.init()
	return []grpc.ServerOption{
		grpc.Creds(credentials.NewTLS(telltale.ServerTLSConfig(certs))),
		grpc.StreamInterceptor(t.authStream),
		grpc.UnaryInterceptor(denyUnary),
		// The report plus its envelope.
		grpc.MaxRecvMsgSize(t.cfg.MaxReportBytes + 4096),
		grpc.MaxConcurrentStreams(16),
		grpc.KeepaliveParams(keepalive.ServerParameters{Time: 30 * time.Second, Timeout: 10 * time.Second}),
		grpc.KeepaliveEnforcementPolicy(keepalive.EnforcementPolicy{MinTime: 20 * time.Second, PermitWithoutStream: true}),
	}
}

func denyUnary(context.Context, any, *grpc.UnaryServerInfo, grpc.UnaryHandler) (any, error) {
	return nil, status.Error(codes.Unimplemented, "telltale has no unary methods")
}

// authStream authenticates every stream before its handler runs. The
// identity comes from the bearer token only; nothing a message says can
// change it. Failures are logged with the peer address, never the token.
func (t *Telltale) authStream(srv any, ss grpc.ServerStream, info *grpc.StreamServerInfo, handler grpc.StreamHandler) error {
	t.init()
	ctx := ss.Context()
	p, _ := peer.FromContext(ctx)
	if p == nil || p.AuthInfo == nil || p.AuthInfo.AuthType() != "tls" {
		// Belt and braces: the listener is TLS-only, but a server built
		// without TLS credentials must still refuse.
		return status.Error(codes.Unauthenticated, "telltale requires TLS")
	}
	md, _ := metadata.FromIncomingContext(ctx)
	vals := md.Get(telltale.AuthHeader)
	token, ok := "", len(vals) == 1
	if ok {
		token, ok = strings.CutPrefix(vals[0], "Bearer ")
	}
	if !ok || token == "" {
		t.Log.Warn("telltale: stream refused: no bearer token", "peer", p.Addr.String(), "method", info.FullMethod)
		return status.Error(codes.Unauthenticated, "a bearer token is required")
	}
	cluster, hash, ok := t.Tokens.Current().Lookup(token)
	if !ok {
		t.Log.Warn("telltale: stream refused: unknown token", "peer", p.Addr.String(), "method", info.FullMethod)
		return status.Error(codes.Unauthenticated, "invalid token")
	}
	return handler(srv, &identifiedStream{ServerStream: ss, ctx: context.WithValue(ctx, identityKey{}, identity{cluster: cluster, tokenHash: hash})})
}

type identifiedStream struct {
	grpc.ServerStream
	ctx context.Context
}

func (s *identifiedStream) Context() context.Context { return s.ctx }

// TokensChanged ends every stream whose token is no longer accepted, so a
// revoked token stops working at once instead of at the stream's maximum age.
func (t *Telltale) TokensChanged(set *telltale.TokenSet) {
	t.init()
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, s := range t.streams {
		if !set.Valid(s.tokenHash, s.cluster) {
			t.Log.Info("telltale: ending stream: its token was revoked", "cluster", s.cluster)
			s.end(status.Error(codes.Unauthenticated, "token revoked"))
		}
	}
}

// Drain tells every stream to say Goodbye and end. Call before
// grpc.Server.GracefulStop on shutdown.
func (t *Telltale) Drain() {
	t.init()
	t.drainMu.Do(func() { close(t.draining) })
}

// Connected returns the clusters with a live stream and when it opened.
func (t *Telltale) Connected() map[string]time.Time {
	t.init()
	t.mu.Lock()
	defer t.mu.Unlock()
	out := make(map[string]time.Time, len(t.streams))
	for c, s := range t.streams {
		out[c] = s.since
	}
	return out
}

// register makes s the cluster's stream, superseding any older one: one
// agent per cluster (ADR-0010).
//
// It checks the token again: the stream was authenticated when it opened,
// but the token may have been revoked while it waited for Hello, and
// TokensChanged only ends registered streams. TokenWatcher publishes a new
// set before calling TokensChanged, and both run under t.mu, so either
// TokensChanged sees this stream or this check sees the new set.
func (t *Telltale) register(s *reportStream) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.Tokens == nil || !t.Tokens.Current().Valid(s.tokenHash, s.cluster) {
		return status.Error(codes.Unauthenticated, "token revoked")
	}
	t.nextID++
	s.id = t.nextID
	if old, ok := t.streams[s.cluster]; ok {
		t.Log.Warn("telltale: a newer stream for the cluster superseded the open one", "cluster", s.cluster)
		old.end(status.Error(codes.AlreadyExists, "superseded: a newer stream for this cluster connected"))
	}
	t.streams[s.cluster] = s
	return nil
}

// unregister removes s if it is still the cluster's stream, and reports
// whether it was.
func (t *Telltale) unregister(s *reportStream) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.streams[s.cluster] == s {
		delete(t.streams, s.cluster)
		return true
	}
	return false
}

// current reports whether s is still its cluster's stream.
func (t *Telltale) current(s *reportStream) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.streams[s.cluster] == s
}

func (t *Telltale) clusterLock(cluster string) *sync.Mutex {
	t.mu.Lock()
	defer t.mu.Unlock()
	m, ok := t.applyMu[cluster]
	if !ok {
		m = &sync.Mutex{}
		t.applyMu[cluster] = m
	}
	return m
}

type recvResult struct {
	msg *pb.AgentMessage
	err error
}

// Report runs one agent's stream: Hello, Welcome, then reports in and
// acknowledgements and policy sets out until the stream ends.
func (t *Telltale) Report(stream pb.Telltale_ReportServer) error {
	t.init()
	id, ok := stream.Context().Value(identityKey{}).(identity)
	if !ok {
		return status.Error(codes.Unauthenticated, "unauthenticated stream")
	}
	select {
	case <-t.draining:
		return status.Error(codes.Unavailable, "server is shutting down")
	default:
	}
	// Cap concurrent setups so a reconnect storm after a restart can't
	// pile up; refused agents back off and retry.
	select {
	case t.setups <- struct{}{}:
	default:
		return status.Error(codes.ResourceExhausted, "too many agents connecting at once; retry later")
	}
	setupDone := false
	releaseSetup := func() {
		if !setupDone {
			setupDone = true
			<-t.setups
		}
	}
	defer releaseSetup()

	ctx, cancel := context.WithCancelCause(stream.Context())
	defer cancel(nil)
	in := make(chan recvResult)
	go func() {
		for {
			m, err := stream.Recv()
			select {
			case in <- recvResult{m, err}:
			case <-ctx.Done():
				return
			}
			if err != nil {
				return
			}
		}
	}()

	hello, err := t.awaitHello(ctx, in)
	if err != nil {
		return err
	}
	accepted := acceptedCapabilities(hello.GetCapabilities())
	if !slices.Contains(accepted, telltale.CapReport) {
		return status.Errorf(codes.FailedPrecondition, "incompatible agent: it doesn't support %s", telltale.CapReport)
	}
	welcome := &pb.Welcome{
		Capabilities:            accepted,
		KeepaliveReportInterval: durationpb.New(t.cfg.KeepaliveReportInterval),
		MaxReportBytes:          uint32(t.cfg.MaxReportBytes),
		AckTimeout:              durationpb.New(t.cfg.AckTimeout),
		Cluster:                 id.cluster,
	}
	if slices.Contains(accepted, telltale.CapProbe) {
		// A connectivity check: answer and stop, without registering, so
		// it can't displace the cluster's agent.
		return stream.Send(&pb.ServerMessage{Msg: &pb.ServerMessage_Welcome{Welcome: welcome}})
	}

	rs := &reportStream{cluster: id.cluster, tokenHash: id.tokenHash, since: time.Now().UTC(), ctx: ctx, cancel: cancel,
		peer: peerAddr(ctx), servesTools: slices.Contains(accepted, telltale.CapTools), followUps: slices.Contains(accepted, telltale.CapFollowUps)}
	if err := t.register(rs); err != nil {
		t.Log.Info("telltale: refusing stream: its token was revoked during the handshake", "cluster", id.cluster)
		return err
	}
	defer func() {
		if t.unregister(rs) {
			t.Store.ClusterDisconnected(rs.cluster)
		}
	}()
	log := t.Log.With("cluster", id.cluster)
	if err := stream.Send(&pb.ServerMessage{Msg: &pb.ServerMessage_Welcome{Welcome: welcome}}); err != nil {
		return err
	}
	releaseSetup()
	var checks []string
	for _, c := range hello.GetCapabilities() {
		if strings.HasPrefix(c, telltale.CapCheckPrefix) {
			checks = append(checks, strings.TrimPrefix(c, telltale.CapCheckPrefix))
		}
	}
	t.Store.ClusterConnected(id.cluster, hello.GetAgentVersion(), hello.GetMeshBackend(), checks)
	if !slices.Contains(accepted, telltale.CapInventory) {
		t.Store.ForgetInventory(id.cluster)
	}
	if !slices.Contains(accepted, telltale.CapReach) {
		t.Store.ForgetReach(id.cluster)
	}
	if !slices.Contains(accepted, telltale.CapTraffic) {
		t.Store.TrafficOff(id.cluster)
	}
	log.Info("telltale: agent connected", "agentVersion", hello.GetAgentVersion(), "capabilities", accepted)

	sess := &session{t: t, ctx: ctx, stream: stream, rs: rs, log: log, policies: slices.Contains(accepted, telltale.CapPolicy)}
	return sess.run(ctx, in)
}

func (t *Telltale) awaitHello(ctx context.Context, in <-chan recvResult) (*pb.Hello, error) {
	timer := time.NewTimer(t.cfg.HelloTimeout)
	defer timer.Stop()
	select {
	case r := <-in:
		if r.err != nil {
			return nil, r.err
		}
		if h := r.msg.GetHello(); h != nil {
			return h, nil
		}
		return nil, status.Error(codes.InvalidArgument, "the first message must be Hello")
	case <-timer.C:
		return nil, status.Error(codes.DeadlineExceeded, "no Hello received")
	case <-t.draining:
		return nil, status.Error(codes.Unavailable, "server shutting down")
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// acceptedCapabilities is the subset of the agent's capabilities this
// server implements. Check IDs are recorded, not negotiated.
func acceptedCapabilities(offered []string) []string {
	var out []string
	for _, c := range []string{telltale.CapReport, telltale.CapPolicy, telltale.CapProbe, telltale.CapTools, telltale.CapFollowUps, telltale.CapInventory, telltale.CapKubernetes, telltale.CapReach, telltale.CapTraffic} {
		if slices.Contains(offered, c) {
			out = append(out, c)
		}
	}
	return out
}

// session is one registered stream after the handshake. Only run's
// goroutine sends on the stream.
type session struct {
	t        *Telltale
	ctx      context.Context // ended by supersede, revocation, max age or drain
	stream   pb.Telltale_ReportServer
	rs       *reportStream
	log      *slog.Logger
	policies bool // the agent negotiated policy.v1

	pushedVersion string // last PolicySet version sent on this stream
	pushedNonce   string
}

func (s *session) send(m *pb.ServerMessage) error { return s.stream.Send(m) }

func (s *session) run(ctx context.Context, in <-chan recvResult) error {
	t := s.t
	policyChanged := t.Policies.Changed()
	if err := s.pushPolicySet(); err != nil {
		return err
	}
	maxAge := time.NewTimer(jitter(t.cfg.MaxStreamAge, 0.1))
	defer maxAge.Stop()
	for {
		select {
		case <-ctx.Done():
			if cause := context.Cause(ctx); cause != nil && !errors.Is(cause, context.Canceled) {
				return cause // superseded or revoked
			}
			return ctx.Err()
		case <-t.draining:
			_ = s.goodbye(jitter(3*time.Second, 0.66), "server shutting down")
			return status.Error(codes.Unavailable, "server shutting down")
		case <-maxAge.C:
			// Ending streams periodically re-authenticates every agent, so
			// a revoked token stops working within this bound, and
			// rebalances agents across server restarts.
			s.log.Info("telltale: maximum stream age reached; asking the agent to reconnect")
			_ = s.goodbye(jitter(2*time.Second, 1), "maximum stream age reached")
			return nil
		case <-policyChanged:
			policyChanged = t.Policies.Changed()
			if err := s.pushPolicySet(); err != nil {
				return err
			}
		case r := <-in:
			if errors.Is(r.err, io.EOF) {
				return nil
			}
			if r.err != nil {
				return r.err
			}
			if err := s.handle(r.msg); err != nil {
				return err
			}
		}
	}
}

func (s *session) goodbye(after time.Duration, reason string) error {
	return s.send(&pb.ServerMessage{Msg: &pb.ServerMessage_Goodbye{Goodbye: &pb.Goodbye{ReconnectAfter: durationpb.New(after), Reason: reason}}})
}

// pushPolicySet sends the cluster's policy set if it differs from what this
// stream last got. Nothing is sent until the server has read its policies:
// an empty set would let the agent's next report close every policy
// incident (ADR-0011).
func (s *session) pushPolicySet() error {
	t := s.t
	if !s.policies || !t.Policies.Loaded() {
		return nil
	}
	set := t.Policies.SetFor(s.rs.cluster)
	if set.Version == s.pushedVersion {
		return nil
	}
	m, err := telltale.PolicySetToProto(set)
	if err != nil {
		s.log.Error("telltale: encoding policy set failed", "err", err)
		return nil
	}
	if err := s.send(&pb.ServerMessage{Msg: &pb.ServerMessage_Policies{Policies: m}}); err != nil {
		return err
	}
	s.pushedVersion, s.pushedNonce = m.Version, m.Nonce
	t.Store.PolicySetSent(s.rs.cluster, m.Version, false)
	s.log.Info("telltale: policy set sent", "version", m.Version, "policies", len(m.Policies))
	return nil
}

func (s *session) handle(m *pb.AgentMessage) error {
	t := s.t
	switch msg := m.Msg.(type) {
	case *pb.AgentMessage_Hello:
		return status.Error(codes.InvalidArgument, "Hello sent twice")
	case *pb.AgentMessage_Heartbeat:
		t.Store.ClusterSeen(s.rs.cluster)
		return nil
	case *pb.AgentMessage_Report:
		return s.applyFindings(msg.Report)
	case *pb.AgentMessage_Compliance:
		return s.applyCompliance(msg.Compliance)
	case *pb.AgentMessage_Inventory:
		return s.applyInventory(msg.Inventory)
	case *pb.AgentMessage_Reach:
		return s.applyReach(msg.Reach)
	case *pb.AgentMessage_Traffic:
		return s.applyTraffic(msg.Traffic)
	case *pb.AgentMessage_Ack:
		if msg.Ack.GetNonce() == s.pushedNonce && msg.Ack.GetVersion() == s.pushedVersion {
			t.Store.PolicySetSent(s.rs.cluster, msg.Ack.GetVersion(), true)
		}
		return nil
	case *pb.AgentMessage_Nack:
		s.log.Warn("telltale: agent refused the policy set", "version", msg.Nack.GetVersion(), "reason", msg.Nack.GetReason())
		t.Store.RecordNack(s.rs.cluster, api.Nack{Kind: "policyset", Version: msg.Nack.GetVersion(), Reason: msg.Nack.GetReason()})
		return nil
	default:
		return status.Error(codes.InvalidArgument, "unknown message")
	}
}

// apply runs fn under the cluster's lock if s is still the cluster's
// stream. A superseded stream must not apply anything: its agent is not
// the one the server now listens to.
func (s *session) apply(fn func()) error {
	mu := s.t.clusterLock(s.rs.cluster)
	mu.Lock()
	defer mu.Unlock()
	// An ended stream applies nothing, even a report it received before it
	// was ended: run's select may pick that report over ctx.Done(), and the
	// stream stays registered until its handler returns.
	if err := s.ctx.Err(); err != nil {
		if cause := context.Cause(s.ctx); cause != nil {
			return cause
		}
		return err
	}
	if !s.t.current(s.rs) {
		return status.Error(codes.AlreadyExists, "superseded: a newer stream for this cluster connected")
	}
	fn()
	return nil
}

func (s *session) nack(kind, nonce, version, reason string) error {
	s.log.Warn("telltale: report refused", "kind", kind, "version", version, "reason", reason)
	s.t.Store.RecordNack(s.rs.cluster, api.Nack{Kind: kind, Version: version, Reason: reason})
	return s.send(&pb.ServerMessage{Msg: &pb.ServerMessage_Nack{Nack: &pb.Nack{Nonce: nonce, Version: version, Reason: reason}}})
}

func (s *session) ack(nonce, version string) error {
	return s.send(&pb.ServerMessage{Msg: &pb.ServerMessage_Ack{Ack: &pb.Ack{Nonce: nonce, Version: version}}})
}

// ackDurable ACKs a report only once the store is on disk: an ACK means
// "applied and persisted", and the agent won't send that version again on
// this stream. If the write failed, the stream ends with UNAVAILABLE instead.
// The agent reconnects and resends; the server recognizes the version
// (it is applied in memory), retries the write, and ACKs once it succeeds.
func (s *session) ackDurable(nonce, version string) error {
	if err := s.t.Store.Durable(); err != nil {
		s.log.Error("telltale: not acknowledging a report: the store can't be written", "version", version, "err", err)
		return status.Error(codes.Unavailable, "the server can't persist its state; retry later")
	}
	return s.ack(nonce, version)
}

// applyFindings applies a findings report, then ACKs it: an ACK means the
// report is in the server's state and persisted.
func (s *session) applyFindings(r *pb.FindingsReport) error {
	findings, states, err := telltale.FindingsFromProto(r, s.rs.cluster)
	if err != nil {
		return s.nack("findings", r.GetNonce(), r.GetVersion(), err.Error())
	}
	var news []api.Incident
	var applied bool
	if err := s.apply(func() {
		var scanned, next time.Time
		if at := r.GetScannedAt(); at.IsValid() {
			scanned = at.AsTime()
		}
		if at := r.GetNextScanAt(); at.IsValid() { // a wrong one would break the JSON
			next = at.AsTime()
		}
		s.t.Store.SetScan(s.rs.cluster, scanned, states.Failed(), next)
		news, applied = s.t.Store.IngestFindings(s.rs.cluster, r.GetVersion(), findings, states.Ran)
	}); err != nil {
		return err
	}
	if applied {
		s.log.Info("telltale: findings applied", "version", r.GetVersion(), "findings", len(findings), "analyzers", len(states), "newIncidents", len(news))
	}
	if len(news) > 0 && s.t.OnNewIncidents != nil {
		go s.t.OnNewIncidents(news)
	}
	return s.ackDurable(r.GetNonce(), r.GetVersion())
}

// applyCompliance stores a compliance report. Incidents are opened and
// resolved only from a report that evaluated exactly the set the server
// holds now (ADR-0011); any other report is stored and shown as stale. It
// is ACKed either way: it is in the server's state. When the set changes,
// the server pushes it, and the agent re-evaluates and reports again.
func (s *session) applyCompliance(m *pb.ComplianceReport) error {
	if !s.policies {
		return s.nack("compliance", m.GetNonce(), m.GetVersion(), "policy.v1 was not negotiated on this stream")
	}
	report, err := telltale.ComplianceFromProto(m, s.rs.cluster)
	if err != nil {
		return s.nack("compliance", m.GetNonce(), m.GetVersion(), err.Error())
	}
	var news []api.Incident
	var authoritative, unchanged bool
	if err := s.apply(func() {
		set := s.t.Policies.SetFor(s.rs.cluster)
		authoritative = s.t.Policies.Loaded() && report.PolicySetVersion == set.Version
		if authoritative && s.t.Store.ComplianceAlreadyApplied(report) {
			unchanged = true
			return
		}
		news = s.t.Store.IngestCompliance(report, authoritative, ipolicy.Findings(set, report))
	}); err != nil {
		return err
	}
	if unchanged {
		s.log.Debug("telltale: compliance report unchanged; already applied", "version", m.GetVersion())
		return s.ackDurable(m.GetNonce(), m.GetVersion())
	}
	s.log.Info("telltale: compliance report stored", "version", m.GetVersion(), "policySet", report.PolicySetVersion, "results", len(report.Results), "applied", authoritative)
	if len(news) > 0 && s.t.OnNewIncidents != nil {
		go s.t.OnNewIncidents(news)
	}
	return s.ackDurable(m.GetNonce(), m.GetVersion())
}

// applyInventory stores which mesh versions the cluster runs (ADR-0013),
// then ACKs. It replaces the cluster's previous inventory.
func (s *session) applyInventory(m *pb.InventoryReport) error {
	components, err := telltale.InventoryFromProto(m)
	if err != nil {
		return s.nack("inventory", m.GetNonce(), m.GetVersion(), err.Error())
	}
	var changed bool
	if err := s.apply(func() {
		changed = s.t.Store.SetInventory(s.rs.cluster, m.GetVersion(), m.GetScannedAt().AsTime(), components)
	}); err != nil {
		return err
	}
	if changed {
		s.log.Info("telltale: inventory stored", "version", m.GetVersion(), "components", len(components))
	}
	return s.ackDurable(m.GetNonce(), m.GetVersion())
}

// applyReach stores what each workload could reach (ADR-0014), then ACKs. It
// replaces the cluster's previous report.
func (s *session) applyReach(m *pb.ReachReport) error {
	workloads, err := telltale.ReachFromProto(m)
	if err != nil {
		return s.nack("reach", m.GetNonce(), m.GetVersion(), err.Error())
	}
	var changed bool
	if err := s.apply(func() {
		changed = s.t.Store.SetReach(s.rs.cluster, &ReachEntry{ScannedAt: m.GetScannedAt().AsTime(), Version: m.GetVersion(),
			Total: int(m.GetWorkloadsTotal()), Workloads: workloads})
	}); err != nil {
		return err
	}
	if changed {
		s.log.Info("telltale: blast radius stored", "version", m.GetVersion(), "workloads", len(workloads))
	}
	return s.ackDurable(m.GetNonce(), m.GetVersion())
}

// applyTraffic merges who called whom into what is known about the cluster
// (ADR-0015), then ACKs. Counts alone may not be on disk yet: they are totals,
// so the next report repeats them.
func (s *session) applyTraffic(m *pb.TrafficReport) error {
	report, err := telltale.TrafficFromProto(m)
	if err != nil {
		return s.nack("traffic", m.GetNonce(), m.GetVersion(), err.Error())
	}
	var events int
	if err := s.apply(func() {
		events = s.t.Store.ApplyTraffic(s.rs.cluster, report, s.t.cfg.TrafficLearning)
	}); err != nil {
		return err
	}
	if events > 0 {
		s.log.Info("telltale: unusual traffic recorded", "newEvents", events)
	}
	return s.ackDurable(m.GetNonce(), m.GetVersion())
}

// jitter returns d varied by up to ±frac of itself.
func jitter(d time.Duration, frac float64) time.Duration {
	return time.Duration(float64(d) * (1 + frac*(2*rand.Float64()-1)))
}

// String helps logs and tests name a stream.
func (r *reportStream) String() string { return fmt.Sprintf("%s#%d", r.cluster, r.id) }
