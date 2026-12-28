package agent

import (
	"context"
	"errors"
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	dynamicfake "k8s.io/client-go/dynamic/fake"

	pb "github.com/nirvanagit/talam/api/telltale/v1"
	"github.com/nirvanagit/talam/internal/agent/tools"
	"github.com/nirvanagit/talam/internal/server"
	"github.com/nirvanagit/talam/internal/server/enrich"
	"github.com/nirvanagit/talam/internal/telltale"
	"github.com/nirvanagit/talam/internal/telltale/telltaletest"
	"github.com/nirvanagit/talam/pkg/policy"
)

// toolEnv is a real agent and a real server, talking over TLS.
type toolEnv struct {
	pki    *telltaletest.PKI
	srv    *realServer
	dial   func(context.Context, string) (net.Conn, error)
	client *TelltaleClient
	call   enrich.ToolCall
}

func newToolEnv(t *testing.T, cfg tools.Config, serve ToolServer) *toolEnv {
	t.Helper()
	pki := telltaletest.New(t)
	token := pki.AddToken(t, "c1")
	lis := bufconn.Listen(1 << 20)
	store, err := server.NewStore("")
	if err != nil {
		t.Fatal(err)
	}
	reg := server.NewPolicyRegistry(nil, "", testLogger())
	reg.Set(nil)
	e := &toolEnv{pki: pki, srv: startReal(t, pki, store, reg, lis),
		dial: func(ctx context.Context, _ string) (net.Conn, error) { return lis.DialContext(ctx) }}
	t.Cleanup(e.srv.shutdown)
	if serve == nil {
		dr := &unstructured.Unstructured{Object: map[string]any{"apiVersion": "networking.istio.io/v1", "kind": "DestinationRule",
			"metadata": map[string]any{"namespace": "demo", "name": "web"}, "spec": map[string]any{"host": "web.demo"}}}
		s := tools.New(dynamicfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), map[schema.GroupVersionResource]string{
			{Group: "networking.istio.io", Version: "v1", Resource: "destinationrules"}: "DestinationRuleList",
		}, dr), cfg, testLogger())
		s.SetFindings(&pb.FindingsReport{Findings: []*pb.Finding{{Resource: &pb.ResourceRef{Namespace: "demo"}}}})
		serve = s
	}
	e.client = e.agent(t, token, serve)
	e.client.LLMFollowUps = cfg.LLMFollowUps
	e.call = enrich.ToolCall{Cluster: "c1", Tool: "get_destination_rule", Arguments: map[string]any{"namespace": "demo", "name": "web"},
		IncidentID: "inc-1", Namespaces: []string{"demo"}, Origin: telltale.OriginCode}
	return e
}

func (e *toolEnv) agent(t *testing.T, token string, serve ToolServer) *TelltaleClient {
	return &TelltaleClient{
		Address: "passthrough:///telltale", ServerName: telltaletest.ServerName, CredentialsDir: e.pki.AgentCredentials(t, token),
		Cluster: "c1", AgentVersion: "test", MeshBackend: "istio", Log: testLogger(), Dialer: e.dial, Tools: serve,
		MinBackoff: 20 * time.Millisecond, MaxBackoff: 100 * time.Millisecond, SupersededWait: time.Minute, CredentialPoll: 20 * time.Millisecond,
		HeartbeatInterval: time.Hour, OnPolicySet: func(policy.PolicySet) error { return nil },
	}
}

// ready waits until the server can call the agent's tools.
func (e *toolEnv) ready(t *testing.T) {
	t.Helper()
	waitFor(t, "the agent's tools", func() bool {
		_, err := e.srv.tt.CallTool(context.Background(), e.call)
		return !errors.Is(err, enrich.ErrNoTools)
	})
}

func TestServerCallsToolsOverTheAgentsConnection(t *testing.T) {
	e := newToolEnv(t, tools.Config{}, nil)
	if _, err := e.srv.tt.CallTool(context.Background(), e.call); !errors.Is(err, enrich.ErrNoTools) {
		t.Errorf("before the agent connects: %v", err)
	}
	run(t, e.client)
	e.ready(t)
	got, err := e.srv.tt.CallTool(context.Background(), e.call)
	if err != nil || got != `{"host":"web.demo"}` {
		t.Fatalf("got %q, %v", got, err)
	}
	// The agent's refusal reaches the server as an error it can record.
	bad := e.call
	bad.Arguments, bad.Namespaces = map[string]any{"namespace": "kube-system", "name": "web"}, []string{"kube-system"}
	if _, err := e.srv.tt.CallTool(context.Background(), bad); err == nil || !strings.Contains(err.Error(), "refused by talam-agent") {
		t.Errorf("a namespace outside the findings: %v", err)
	}
	if other := e.call; true {
		other.Cluster = "c2"
		if _, err := e.srv.tt.CallTool(context.Background(), other); !errors.Is(err, enrich.ErrNoTools) {
			t.Errorf("a cluster that isn't connected: %v", err)
		}
	}
	if tools := e.srv.tt.FollowUpTools("c1"); tools != nil {
		t.Errorf("the LLM was offered %d tools in a cluster that didn't opt in", len(tools))
	}
}

func TestFollowUpToolsOnlyWhereTheClusterAllowsThem(t *testing.T) {
	e := newToolEnv(t, tools.Config{LLMFollowUps: true}, nil)
	run(t, e.client)
	e.ready(t)
	if got := e.srv.tt.FollowUpTools("c1"); !slices.ContainsFunc(got, func(i enrich.ToolInfo) bool { return i.Name == "list_pods" && i.Description != "" }) {
		t.Errorf("tools offered: %+v", got)
	}
	llm := e.call
	llm.Origin = telltale.OriginLLM
	if _, err := e.srv.tt.CallTool(context.Background(), llm); err != nil {
		t.Errorf("a follow-up was refused: %v", err)
	}
}

// blockingTools has one tool that runs until its context ends.
type blockingTools struct {
	server  *mcp.Server
	started chan struct{}
}

func newBlockingTools() *blockingTools {
	b := &blockingTools{server: mcp.NewServer(&mcp.Implementation{Name: "t", Version: "0"}, nil), started: make(chan struct{}, 8)}
	mcp.AddTool(b.server, &mcp.Tool{Name: "block"}, func(ctx context.Context, _ *mcp.CallToolRequest, _ map[string]any) (*mcp.CallToolResult, any, error) {
		b.started <- struct{}{}
		<-ctx.Done()
		return nil, nil, ctx.Err()
	})
	return b
}

func (b *blockingTools) Serve(ctx context.Context, tr mcp.Transport) error {
	s, err := b.server.Connect(ctx, tr, nil)
	if err != nil {
		return err
	}
	return s.Wait()
}

// Revoking the token ends the tools stream with the report stream, and a
// call in flight fails at once instead of at its deadline.
func TestRevokingTheTokenFailsCallsInFlight(t *testing.T) {
	b := newBlockingTools()
	e := newToolEnv(t, tools.Config{}, b)
	run(t, e.client)
	waitFor(t, "the tools stream", func() bool {
		ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
		defer cancel()
		_, err := e.srv.tt.CallTool(ctx, enrich.ToolCall{Cluster: "c1", Tool: "block"})
		return !errors.Is(err, enrich.ErrNoTools)
	})
	for len(b.started) > 0 {
		<-b.started
	}
	failed := make(chan error, 1)
	start := time.Now()
	go func() {
		_, err := e.srv.tt.CallTool(context.Background(), enrich.ToolCall{Cluster: "c1", Tool: "block"})
		failed <- err
	}()
	<-b.started
	e.srv.tt.TokensChanged(&telltale.TokenSet{}) // no token is valid any more
	select {
	case err := <-failed:
		if err == nil || time.Since(start) > 5*time.Second {
			t.Errorf("after %s: %v", time.Since(start), err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the call is still waiting")
	}
}

func realConn(t *testing.T, e *toolEnv, token string) *grpc.ClientConn {
	t.Helper()
	cfg, err := telltale.ClientTLSConfig(e.pki.CAPEM, telltaletest.ServerName)
	if err != nil {
		t.Fatal(err)
	}
	cc, err := grpc.NewClient("passthrough:///telltale", grpc.WithContextDialer(e.dial),
		grpc.WithTransportCredentials(credentials.NewTLS(cfg)), grpc.WithPerRPCCredentials(bearer(token)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cc.Close() })
	return cc
}

// A Tools stream needs its own agent's Report stream on the same connection.
func TestToolsStreamNeedsItsReportStream(t *testing.T) {
	e := newToolEnv(t, tools.Config{}, nil)
	pbc := pb.NewTelltaleClient(realConn(t, e, e.pki.AddToken(t, "c2")))
	e.srv.tt.Tokens.Load()
	s, err := pbc.Tools(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Recv(); status.Code(err) != codes.FailedPrecondition {
		t.Errorf("got %v, want FailedPrecondition", err)
	}
}
