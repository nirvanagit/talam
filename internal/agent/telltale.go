package agent

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/keepalive"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	pb "github.com/nirvanagit/talam/api/telltale/v1"
	"github.com/nirvanagit/talam/internal/telltale"
	"github.com/nirvanagit/talam/pkg/policy"
)

// TelltaleClient is the agent end of Telltale (ADR-0010): it dials the
// server, keeps one authenticated Report stream open, and sends the latest
// findings and compliance reports on it. Scanning never waits on it: the
// scan loop hands over its latest report and moves on, and while the server
// is unreachable the client keeps only the newest report of each kind.
type TelltaleClient struct {
	// Address is the server's host:port.
	Address string
	// ServerName overrides the name verified against the server's
	// certificate (default: Address's host).
	ServerName string
	// CredentialsDir holds "token" and "ca.crt" (a mounted Secret). It is
	// re-read on every connection and watched while connected: a rotated
	// token or CA is picked up by reconnecting.
	CredentialsDir string
	// Cluster is the name this agent was configured with. Only used to
	// warn when the server's view of our identity differs.
	Cluster      string
	AgentVersion string
	MeshBackend  string
	// Checks are the policy check IDs this agent can evaluate, advertised
	// so the server can warn about policies this agent can't run.
	Checks []string
	// OnPolicySet installs a set the server pushed. An error NACKs it.
	OnPolicySet func(policy.PolicySet) error
	// Traffic says this agent reports who calls whom (ADR-0015).
	Traffic bool
	// Tools, if set, answers the server's tool calls on a Tools stream.
	Tools ToolServer
	// LLMFollowUps tells the server its LLM may choose calls. The tool
	// server enforces it; this only saves the server from asking in vain.
	LLMFollowUps bool
	Log          *slog.Logger

	// Tunables; zero means the ADR-0010 default.
	MinBackoff        time.Duration // 1s
	MaxBackoff        time.Duration // 60s
	SupersededWait    time.Duration // 5m
	CredentialPoll    time.Duration // 10s
	HeartbeatInterval time.Duration // 60s
	// Dialer replaces the network dialer (tests).
	Dialer func(ctx context.Context, addr string) (net.Conn, error)

	wakeOnce   sync.Once
	wake       chan struct{} // a report was submitted; see wakeCh
	mu         sync.Mutex
	findings   slot
	compliance slot
	inventory  slot
	reach      slot
	traffic    slot
	// accepted is what the server on the current stream takes. One that
	// predates a kind of report ends the stream when it gets one.
	accepted []string
	state    ClientState
}

// wakeCh signals the connected session that a report is waiting.
func (c *TelltaleClient) wakeCh() chan struct{} {
	c.wakeOnce.Do(func() { c.wake = make(chan struct{}, 1) })
	return c.wake
}

// ClientState is what the client reports about itself, for logs and status.
type ClientState struct {
	Connected       bool
	Cluster         string // identity the server derived from our token
	LastError       string
	SupersededUntil time.Time
	LastNack        string // the latest refusal, kept after a later report is accepted
	// Refused says why the server refuses the current report; empty when it
	// doesn't.
	Refused string
}

// slot holds the latest report of one kind and what the server has said
// about it. At most one report per kind is in flight; a newer report
// replaces a waiting one rather than queueing behind it.
type slot struct {
	latest   proto.Message // *pb.FindingsReport, *pb.ComplianceReport, *pb.InventoryReport, *pb.ReachReport or *pb.TrafficReport
	version  string
	acked    string // last version the server ACKed (on any stream)
	nacked   string // last version the server NACKed: not resent on this stream
	refusal  string // why, until a report of this kind is ACKed
	inflight *inflight
	lastSent time.Time
	// resend forces the latest report out once even if already ACKed: on
	// every new stream, and for compliance after a new policy set.
	resend bool
}

type inflight struct {
	nonce, version string
	at             time.Time
}

var (
	errCredentialsChanged = errors.New("credentials changed")
	errAckTimeout         = errors.New("no acknowledgement within the server's ack timeout")
)

func (c *TelltaleClient) defaults() {
	if c.MinBackoff == 0 {
		c.MinBackoff = time.Second
	}
	if c.MaxBackoff == 0 {
		c.MaxBackoff = 60 * time.Second
	}
	if c.SupersededWait == 0 {
		c.SupersededWait = 5 * time.Minute
	}
	if c.CredentialPoll == 0 {
		c.CredentialPoll = 10 * time.Second
	}
	if c.HeartbeatInterval == 0 {
		c.HeartbeatInterval = 60 * time.Second
	}
}

// SubmitFindings makes r the latest findings report. Never blocks.
func (c *TelltaleClient) SubmitFindings(r *pb.FindingsReport) {
	c.submit(&c.findings, r, r.GetVersion())
}

// SubmitCompliance makes r the latest compliance report. Never blocks.
func (c *TelltaleClient) SubmitCompliance(r *pb.ComplianceReport) {
	c.submit(&c.compliance, r, r.GetVersion())
}

// SubmitInventory makes r the latest inventory report. Never blocks.
func (c *TelltaleClient) SubmitInventory(r *pb.InventoryReport) {
	c.submit(&c.inventory, r, r.GetVersion())
}

// SubmitReach makes r the latest blast-radius report. Never blocks.
func (c *TelltaleClient) SubmitReach(r *pb.ReachReport) {
	c.submit(&c.reach, r, r.GetVersion())
}

// SubmitTraffic makes r the latest traffic report. Never blocks.
func (c *TelltaleClient) SubmitTraffic(r *pb.TrafficReport) {
	c.submit(&c.traffic, r, r.GetVersion())
}

// slots are the reports the client sends, in sending order.
func (c *TelltaleClient) slots() []namedSlot {
	return []namedSlot{
		{"findings", "", &c.findings}, {"compliance", "", &c.compliance},
		{"inventory", telltale.CapInventory, &c.inventory}, {"reach", telltale.CapReach, &c.reach},
		{"traffic", telltale.CapTraffic, &c.traffic},
	}
}

type namedSlot struct {
	kind string
	// needs is the capability the server must have accepted, if any.
	needs string
	*slot
}

func (c *TelltaleClient) submit(s *slot, m proto.Message, version string) {
	c.mu.Lock()
	s.latest, s.version = m, version
	c.mu.Unlock()
	c.poke()
}

func (c *TelltaleClient) poke() {
	select {
	case c.wakeCh() <- struct{}{}:
	default:
	}
}

// State returns a copy of the client's state.
func (c *TelltaleClient) State() ClientState {
	c.mu.Lock()
	defer c.mu.Unlock()
	st := c.state
	for _, s := range c.slots() {
		if st.Refused == "" {
			st.Refused = s.refusal
		}
	}
	return st
}

func (c *TelltaleClient) setState(f func(*ClientState)) {
	c.mu.Lock()
	defer c.mu.Unlock()
	f(&c.state)
}

// outcome is how one connection attempt ended.
type outcome struct {
	err          error
	welcomed     bool
	superseded   bool
	goodbyeAfter *time.Duration
	creds        credentialSet // what this attempt dialed with
}

// Run connects and reconnects until ctx is done.
func (c *TelltaleClient) Run(ctx context.Context) {
	c.defaults()
	backoff := c.MinBackoff
	for ctx.Err() == nil {
		start := time.Now()
		o := c.session(ctx)
		c.setState(func(s *ClientState) {
			s.Connected = false
			if o.err != nil {
				s.LastError = o.err.Error()
			}
		})
		if ctx.Err() != nil {
			return
		}
		var wait time.Duration
		switch {
		case o.superseded:
			// Another agent holds this cluster's stream. Reconnecting on
			// the normal backoff would make two agents displace each other
			// forever, so wait long enough for a human to notice.
			wait = c.SupersededWait
			until := time.Now().Add(wait)
			c.setState(func(s *ClientState) { s.SupersededUntil = until })
			c.Log.Warn("telltale: another agent for this cluster replaced our stream; waiting before reconnecting",
				"wait", wait, "hint", "two agents share one cluster token; check for a second talam-agent")
			backoff = c.MinBackoff
		case errors.Is(o.err, errCredentialsChanged):
			c.Log.Info("telltale: credentials changed; reconnecting")
			backoff = c.MinBackoff
			continue
		case o.goodbyeAfter != nil:
			wait = *o.goodbyeAfter
			backoff = c.MinBackoff
		default:
			if o.welcomed && time.Since(start) > time.Minute {
				backoff = c.MinBackoff
			}
			wait = backoff/2 + rand.N(backoff/2+1)
			backoff = min(2*backoff, c.MaxBackoff)
			c.Log.Warn("telltale: stream ended; reconnecting with backoff", "err", o.err, "wait", wait.Round(time.Millisecond))
		}
		c.wait(ctx, wait, o.creds)
		c.setState(func(s *ClientState) { s.SupersededUntil = time.Time{} })
	}
}

// wait sleeps for d, returning early if ctx ends or the credentials change
// from those of the last attempt (a rotated token should be tried at once).
func (c *TelltaleClient) wait(ctx context.Context, d time.Duration, last credentialSet) {
	timer := time.NewTimer(d)
	defer timer.Stop()
	poll := time.NewTicker(c.CredentialPoll)
	defer poll.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			return
		case <-poll.C:
			if cur, err := c.loadCredentials(); err == nil && !cur.equal(last) {
				return
			}
		}
	}
}

type credentialSet struct {
	token string
	ca    []byte
}

func (a credentialSet) equal(b credentialSet) bool {
	return a.token == b.token && bytes.Equal(a.ca, b.ca)
}

func (c *TelltaleClient) loadCredentials() (credentialSet, error) {
	tok, err1 := os.ReadFile(filepath.Join(c.CredentialsDir, telltale.TokenFile))
	ca, err2 := os.ReadFile(filepath.Join(c.CredentialsDir, telltale.CAFile))
	if err := errors.Join(err1, err2); err != nil {
		return credentialSet{}, fmt.Errorf("reading telltale credentials: %w", err)
	}
	token := string(bytes.TrimSpace(tok))
	if token == "" {
		return credentialSet{}, errors.New("telltale token file is empty")
	}
	return credentialSet{token: token, ca: ca}, nil
}

// bearer attaches the token to every RPC, and only over TLS.
type bearer string

func (b bearer) GetRequestMetadata(context.Context, ...string) (map[string]string, error) {
	return map[string]string{telltale.AuthHeader: "Bearer " + string(b)}, nil
}
func (bearer) RequireTransportSecurity() bool { return true }

type agentRecv struct {
	msg *pb.ServerMessage
	err error
}

// session is one connection: dial, Hello, Welcome, then send and receive
// until the stream ends.
func (c *TelltaleClient) session(ctx context.Context) (o outcome) {
	creds, err := c.loadCredentials()
	if err != nil {
		return outcome{err: err}
	}
	o.creds = creds
	tlsCfg, err := telltale.ClientTLSConfig(creds.ca, c.ServerName)
	if err != nil {
		o.err = err
		return o
	}
	opts := []grpc.DialOption{
		grpc.WithTransportCredentials(credentials.NewTLS(tlsCfg)),
		grpc.WithPerRPCCredentials(bearer(creds.token)),
		grpc.WithKeepaliveParams(keepalive.ClientParameters{Time: 30 * time.Second, Timeout: 10 * time.Second, PermitWithoutStream: true}),
	}
	if c.Dialer != nil {
		opts = append(opts, grpc.WithContextDialer(c.Dialer))
	}
	conn, err := grpc.NewClient(c.Address, opts...)
	if err != nil {
		o.err = err
		return o
	}
	defer conn.Close()

	sctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	go c.watchCredentials(sctx, cancel, creds)

	client := pb.NewTelltaleClient(conn)
	stream, err := client.Report(sctx)
	if err != nil {
		o.err = err
		return o
	}
	caps := []string{telltale.CapReport, telltale.CapPolicy, telltale.CapInventory, telltale.CapKubernetes, telltale.CapReach}
	if c.Traffic {
		caps = append(caps, telltale.CapTraffic)
	}
	if c.Tools != nil {
		caps = append(caps, telltale.CapTools)
		if c.LLMFollowUps {
			caps = append(caps, telltale.CapFollowUps)
		}
	}
	for _, id := range c.Checks {
		caps = append(caps, telltale.CapCheckPrefix+id)
	}
	if err := stream.Send(&pb.AgentMessage{Msg: &pb.AgentMessage_Hello{Hello: &pb.Hello{
		AgentVersion: c.AgentVersion, MeshBackend: c.MeshBackend, Capabilities: caps,
	}}}); err != nil {
		if _, rerr := stream.Recv(); rerr != nil && !errors.Is(rerr, io.EOF) {
			err = rerr // the server's status, e.g. Unauthenticated
		}
		o.err = err
		o.superseded = isSuperseded(err)
		return o
	}

	in := make(chan agentRecv)
	go func() {
		for {
			m, err := stream.Recv()
			select {
			case in <- agentRecv{m, err}:
			case <-sctx.Done():
				return
			}
			if err != nil {
				return
			}
		}
	}()

	var welcome *pb.Welcome
	welcomeTimer := time.NewTimer(30 * time.Second)
	select {
	case r := <-in:
		welcomeTimer.Stop()
		if r.err != nil {
			o.err = r.err
			o.superseded = isSuperseded(r.err)
			return o
		}
		if welcome = r.msg.GetWelcome(); welcome == nil {
			o.err = errors.New("server's first message was not Welcome")
			return o
		}
	case <-welcomeTimer.C:
		o.err = errors.New("no Welcome from the server")
		return o
	case <-sctx.Done():
		o.err = context.Cause(sctx)
		return o
	}
	o.welcomed = true
	if c.Cluster != "" && welcome.GetCluster() != c.Cluster {
		c.Log.Warn("telltale: the server identifies this agent by its token as a different cluster than configured; the server's name is used",
			"configured", c.Cluster, "server", welcome.GetCluster())
	}
	c.Log.Info("telltale: connected", "server", c.Address, "cluster", welcome.GetCluster(), "capabilities", welcome.GetCapabilities())

	c.mu.Lock()
	c.state.Connected, c.state.Cluster, c.state.LastError = true, welcome.GetCluster(), ""
	// A new stream: resend the latest reports regardless of earlier ACKs,
	// so a server that lost state catches up at once. A NACKed version is
	// retried too, once per stream: the server may have been upgraded or
	// rolled back, or its size limit raised, since it refused it. Streams
	// are rate-limited by backoff and the maximum stream age, so this can't
	// loop hot.
	c.accepted = welcome.GetCapabilities()
	for _, s := range c.slots() {
		s.inflight, s.resend, s.nacked = nil, true, ""
	}
	c.mu.Unlock()

	if c.Tools != nil && slices.Contains(welcome.GetCapabilities(), telltale.CapTools) {
		go c.serveTools(sctx, client)
	}

	sess := &clientSession{
		c: c, stream: stream, cancel: cancel,
		keepalive:  welcome.GetKeepaliveReportInterval().AsDuration(),
		maxBytes:   int(welcome.GetMaxReportBytes()),
		ackTimeout: welcome.GetAckTimeout().AsDuration(),
	}
	sess.defaults()
	err = sess.run(sctx, in)
	o.err = err
	o.superseded = isSuperseded(err)
	o.goodbyeAfter = sess.goodbyeAfter
	return o
}

func isSuperseded(err error) bool {
	return status.Code(err) == codes.AlreadyExists
}

// watchCredentials ends the session when the token or CA on disk changes.
func (c *TelltaleClient) watchCredentials(ctx context.Context, cancel context.CancelCauseFunc, used credentialSet) {
	t := time.NewTicker(c.CredentialPoll)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			cur, err := c.loadCredentials()
			if err == nil && !cur.equal(used) {
				cancel(errCredentialsChanged)
				return
			}
		}
	}
}

type clientSession struct {
	c          *TelltaleClient
	stream     pb.Telltale_ReportClient
	cancel     context.CancelCauseFunc // ends the stream, unblocking a Send
	keepalive  time.Duration
	maxBytes   int
	ackTimeout time.Duration

	goodbyeAfter *time.Duration
}

func (s *clientSession) defaults() {
	if s.keepalive <= 0 {
		s.keepalive = 5 * time.Minute
	}
	if s.maxBytes <= 0 {
		s.maxBytes = 4 << 20
	}
	if s.ackTimeout <= 0 {
		s.ackTimeout = 30 * time.Second
	}
}

func (s *clientSession) run(ctx context.Context, in <-chan agentRecv) error {
	c := s.c
	heartbeat := time.NewTicker(c.HeartbeatInterval)
	defer heartbeat.Stop()
	every := min(max(s.ackTimeout/4, 100*time.Millisecond), time.Second)
	tick := time.NewTicker(every)
	defer tick.Stop()
	// The ack timeout is enforced off this goroutine too: Send blocks when
	// the server stops reading (HTTP/2 flow control), and then this loop
	// can't check anything. Cancelling the stream unblocks the Send.
	go func() {
		t := time.NewTicker(every)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				if s.ackOverdue() {
					s.cancel(errAckTimeout)
					return
				}
			}
		}
	}()
	// A failed Send usually means the server ended the stream; its status
	// (e.g. superseded) arrives on the receive side.
	sendFailed := func(err error) error {
		if ctx.Err() != nil {
			return context.Cause(ctx)
		}
		select {
		case r := <-in:
			if r.err != nil && !errors.Is(r.err, io.EOF) {
				return r.err
			}
		case <-time.After(2 * time.Second):
		case <-ctx.Done():
			return context.Cause(ctx)
		}
		return err
	}
	if err := s.flush(); err != nil {
		return sendFailed(err)
	}
	for {
		var err error
		select {
		case <-ctx.Done():
			return context.Cause(ctx)
		case r := <-in:
			if r.err != nil {
				if errors.Is(r.err, io.EOF) {
					return errors.New("server closed the stream")
				}
				return r.err
			}
			err = s.handle(r.msg)
		case <-c.wakeCh():
			err = s.flush()
		case <-heartbeat.C:
			err = s.stream.Send(&pb.AgentMessage{Msg: &pb.AgentMessage_Heartbeat{Heartbeat: &pb.Heartbeat{SentAt: timestamppb.Now()}}})
		case <-tick.C:
			if s.ackOverdue() {
				return errAckTimeout
			}
			err = s.flush() // keepalive resends
		}
		if err != nil {
			return sendFailed(err)
		}
	}
}

func (s *clientSession) ackOverdue() bool {
	c := s.c
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, sl := range c.slots() {
		if sl.inflight != nil && time.Since(sl.inflight.at) > s.ackTimeout {
			return true
		}
	}
	return false
}

// flush sends whichever latest reports are due.
func (s *clientSession) flush() error {
	for _, sl := range s.c.slots() {
		kind := sl.kind
		m, err := s.next(sl)
		if err != nil {
			s.c.Log.Error("telltale: report can't be sent", "kind", kind, "err", err)
			continue
		}
		if m == nil {
			continue
		}
		if err := s.stream.Send(m); err != nil {
			return err
		}
	}
	return nil
}

// next returns the message to send for sl, or nil if nothing is due: the
// latest report is sent when none is in flight and it is new on this
// stream, changed since the last ACK, or older than the keepalive interval.
// A version NACKed on this stream isn't resent on it; a changed report is.
func (s *clientSession) next(sl namedSlot) (*pb.AgentMessage, error) {
	c := s.c
	c.mu.Lock()
	defer c.mu.Unlock()
	if sl.needs != "" && !slices.Contains(c.accepted, sl.needs) {
		return nil, nil
	}
	if sl.latest == nil || sl.inflight != nil || sl.version == sl.nacked {
		return nil, nil
	}
	if !sl.resend && sl.version == sl.acked && time.Since(sl.lastSent) < s.keepalive {
		return nil, nil
	}
	nonce := telltale.NewNonce()
	var msg *pb.AgentMessage
	switch r := proto.Clone(sl.latest).(type) {
	case *pb.FindingsReport:
		r.Nonce = nonce
		// The version stays the untrimmed content's, so change detection
		// is unaffected by trimming.
		if ev, dropped := telltale.TrimFindingsReport(r, s.maxBytes-1024); ev+dropped > 0 {
			c.Log.Warn("telltale: findings report over the size limit was trimmed", "evidenceRemoved", ev, "findingsDropped", dropped)
		}
		msg = &pb.AgentMessage{Msg: &pb.AgentMessage_Report{Report: r}}
	case *pb.ComplianceReport:
		r.Nonce = nonce
		if err := telltale.TrimComplianceReport(r, s.maxBytes-1024); err != nil {
			sl.nacked = sl.version // can't be sent; wait for a changed report
			sl.refusal = "compliance " + sl.version + ": " + err.Error()
			return nil, err
		}
		msg = &pb.AgentMessage{Msg: &pb.AgentMessage_Compliance{Compliance: r}}
	case *pb.InventoryReport:
		r.Nonce = nonce
		if !slices.Contains(c.accepted, telltale.CapKubernetes) {
			telltale.DropKubernetes(r)
		}
		if telltale.TrimInventoryReport(r, s.maxBytes-1024) {
			c.Log.Warn("telltale: inventory report over the size limit; sending totals per version without workload names")
		}
		msg = &pb.AgentMessage{Msg: &pb.AgentMessage_Inventory{Inventory: r}}
	case *pb.ReachReport:
		r.Nonce = nonce
		if telltale.TrimReachReport(r, s.maxBytes-1024) {
			c.Log.Warn("telltale: blast-radius report over the size limit; some targets or workloads are left out")
		}
		msg = &pb.AgentMessage{Msg: &pb.AgentMessage_Reach{Reach: r}}
	case *pb.TrafficReport:
		r.Nonce = nonce
		if telltale.TrimTrafficReport(r, s.maxBytes-1024) {
			c.Log.Warn("telltale: traffic report over the size limit; the least used connections are missing")
		}
		msg = &pb.AgentMessage{Msg: &pb.AgentMessage_Traffic{Traffic: r}}
	}
	sl.inflight = &inflight{nonce: nonce, version: sl.version, at: time.Now()}
	sl.resend = false
	sl.lastSent = time.Now()
	return msg, nil
}

func (s *clientSession) handle(m *pb.ServerMessage) error {
	c := s.c
	switch msg := m.Msg.(type) {
	case *pb.ServerMessage_Ack:
		c.settle(msg.Ack.GetNonce(), msg.Ack.GetVersion(), "")
		return s.flush()
	case *pb.ServerMessage_Nack:
		c.settle(msg.Nack.GetNonce(), msg.Nack.GetVersion(), msg.Nack.GetReason())
		return s.flush()
	case *pb.ServerMessage_Policies:
		return s.installPolicySet(msg.Policies)
	case *pb.ServerMessage_Goodbye:
		d := msg.Goodbye.GetReconnectAfter().AsDuration()
		s.goodbyeAfter = &d
		c.Log.Info("telltale: server said goodbye", "reason", msg.Goodbye.GetReason(), "reconnectAfter", d)
		return nil
	case *pb.ServerMessage_Heartbeat:
		return nil
	case *pb.ServerMessage_Welcome:
		return errors.New("server sent Welcome twice")
	}
	return nil
}

// settle applies an ACK (reason == "") or NACK. It must match the report in
// flight by nonce and version; a late answer for an older report is ignored.
func (c *TelltaleClient) settle(nonce, version, reason string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, sl := range c.slots() {
		kind := sl.kind
		if sl.inflight == nil || sl.inflight.nonce != nonce || sl.inflight.version != version {
			continue
		}
		sl.inflight = nil
		if reason == "" {
			sl.acked, sl.refusal = version, ""
			return
		}
		sl.nacked = version
		c.state.LastNack = fmt.Sprintf("%s %s: %s", kind, version, reason)
		sl.refusal = c.state.LastNack
		c.Log.Warn("telltale: server refused a report; it is resent only if it changes or on the next stream", "kind", kind, "version", version, "reason", reason)
		return
	}
}

// installPolicySet hands a pushed set to the policy engine and ACKs it, or
// NACKs one that can't be decoded (ADR-0011). After a new set, the
// compliance report is sent again even if its content is unchanged.
func (s *clientSession) installPolicySet(m *pb.PolicySet) error {
	c := s.c
	set, err := telltale.PolicySetFromProto(m)
	if err == nil && c.OnPolicySet != nil {
		err = c.OnPolicySet(set)
	}
	if err != nil {
		c.Log.Warn("telltale: refusing the server's policy set", "version", m.GetVersion(), "err", err)
		return s.stream.Send(&pb.AgentMessage{Msg: &pb.AgentMessage_Nack{Nack: &pb.Nack{Nonce: m.GetNonce(), Version: m.GetVersion(), Reason: err.Error()}}})
	}
	c.Log.Info("telltale: policy set installed", "version", set.Version, "policies", len(set.Policies))
	if err := s.stream.Send(&pb.AgentMessage{Msg: &pb.AgentMessage_Ack{Ack: &pb.Ack{Nonce: m.GetNonce(), Version: m.GetVersion()}}}); err != nil {
		return err
	}
	c.mu.Lock()
	c.compliance.resend = true
	c.mu.Unlock()
	return s.flush()
}
