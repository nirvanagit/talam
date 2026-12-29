package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"

	pb "github.com/nirvanagit/talam/api/telltale/v1"
	"github.com/nirvanagit/talam/internal/server/enrich"
	"github.com/nirvanagit/talam/internal/telltale"
	"github.com/nirvanagit/talam/internal/version"
	"github.com/nirvanagit/talam/pkg/api"
)

const (
	// maxToolCalls matches the agent's own limit, so the server waits for a
	// slot instead of being refused.
	maxToolCalls = 4
	// toolCallTimeout is longer than the agent's 10-second deadline: the
	// agent's answer says what happened.
	toolCallTimeout  = 15 * time.Second
	toolSetupTimeout = 10 * time.Second
	toolListInterval = time.Minute
	// What an agent says about its tools goes into prompts, so it's bounded.
	maxTools           = 100
	maxToolDescription = 1024
	maxToolSchema      = 4 << 10
	maxToolName        = 256 // <mcpserver>/<tool>
	maxToolList        = 128 << 10
)

// toolSession is one agent's Tools stream. It lives and dies with the
// agent's Report stream.
type toolSession struct {
	mcp    *mcp.ClientSession
	slots  chan struct{}
	cancel context.CancelFunc
	tools  []enrich.ToolInfo // guarded by Telltale.mu
}

// Tools runs the MCP session in which the server calls an agent's read-only
// tools (ADR-0010). The agent opens the stream next to its Report stream, so
// the server never connects to a cluster.
func (t *Telltale) Tools(stream pb.Telltale_ToolsServer) error {
	t.init()
	id, ok := stream.Context().Value(identityKey{}).(identity)
	if !ok {
		return status.Error(codes.Unauthenticated, "unauthenticated stream")
	}
	rs := t.reportStreamFor(id, peerAddr(stream.Context()))
	if rs == nil {
		return status.Error(codes.FailedPrecondition, "open a Report stream with "+telltale.CapTools+" on this connection first")
	}
	// Ending the Report stream, for whatever reason (a revoked token, a
	// newer agent, shutdown), ends this one.
	ctx, cancel := context.WithCancel(stream.Context())
	defer cancel()
	defer context.AfterFunc(rs.ctx, cancel)()

	transport := &telltale.MCPTransport{Stream: stream, End: cancel}
	// Ending the session at the transport also stops calls that are waiting
	// for an agent that doesn't read.
	defer context.AfterFunc(ctx, transport.Close)()
	client := mcp.NewClient(&mcp.Implementation{Name: "talam-server", Version: version.Version}, nil)
	setup, done := context.WithTimeout(ctx, toolSetupTimeout)
	session, err := client.Connect(setup, transport, nil)
	done()
	if err != nil {
		return status.Errorf(codes.Aborted, "starting the MCP session: %v", err)
	}
	defer session.Close()

	ts := &toolSession{mcp: session, slots: make(chan struct{}, maxToolCalls), cancel: cancel}
	log := t.Log.With("cluster", id.cluster)
	first := true
	tick := time.NewTicker(toolListInterval)
	defer tick.Stop()
	for {
		// Listing again also notices tools of MCPServers that came or went.
		infos, err := listTools(ctx, session)
		if err != nil {
			if ctx.Err() == nil {
				log.Warn("telltale: tools session failed", "err", err)
			}
			return status.Error(codes.Aborted, "the MCP session failed")
		}
		if first {
			first = false
			if !t.attachTools(rs, ts, infos) {
				return status.Error(codes.Aborted, "the Report stream ended")
			}
			defer t.detachTools(rs, ts)
			log.Info("telltale: agent serves tools", "tools", len(infos), "llmFollowUps", rs.followUps)
		} else {
			t.mu.Lock()
			ts.tools = infos
			t.mu.Unlock()
		}
		select {
		case <-ctx.Done():
			return status.Error(codes.Unavailable, "the tools session ended")
		case <-tick.C:
		}
	}
}

func peerAddr(ctx context.Context) string {
	if p, ok := peer.FromContext(ctx); ok && p.Addr != nil {
		return p.Addr.String()
	}
	return ""
}

// reportStreamFor finds the Report stream a Tools stream belongs to: same
// token, same connection. An agent that was superseded can't attach its
// tools to its successor's stream.
func (t *Telltale) reportStreamFor(id identity, peer string) *reportStream {
	t.mu.Lock()
	defer t.mu.Unlock()
	rs := t.streams[id.cluster]
	if rs == nil || !rs.servesTools || rs.tokenHash != id.tokenHash || rs.peer != peer {
		return nil
	}
	return rs
}

func (t *Telltale) attachTools(rs *reportStream, ts *toolSession, tools []enrich.ToolInfo) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.streams[rs.cluster] != rs {
		return false
	}
	if rs.tools != nil {
		rs.tools.cancel()
	}
	ts.tools = tools
	rs.tools = ts
	return true
}

func (t *Telltale) detachTools(rs *reportStream, ts *toolSession) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if rs.tools == ts {
		rs.tools = nil
	}
}

func listTools(ctx context.Context, s *mcp.ClientSession) ([]enrich.ToolInfo, error) {
	ctx, cancel := context.WithTimeout(ctx, toolSetupTimeout)
	defer cancel()
	res, err := s.ListTools(ctx, nil)
	if err != nil {
		return nil, err
	}
	return boundTools(res.Tools), nil
}

// boundTools keeps the tools that fit the limits.
func boundTools(tools []*mcp.Tool) []enrich.ToolInfo {
	var out []enrich.ToolInfo
	total := 0
	for _, tool := range tools {
		if tool == nil || len(tool.Name) > maxToolName || len(out) == maxTools {
			continue
		}
		schema, err := json.Marshal(tool.InputSchema)
		if err != nil || len(schema) > maxToolSchema {
			continue
		}
		desc := tool.Description
		if len(desc) > maxToolDescription {
			desc = strings.ToValidUTF8(desc[:maxToolDescription], "")
		}
		size := len(tool.Name) + len(desc) + len(schema)
		if total+size > maxToolList {
			continue
		}
		total += size
		out = append(out, enrich.ToolInfo{Name: tool.Name, Description: desc, InputSchema: json.RawMessage(schema)})
	}
	return out
}

// CallTool makes one call to a cluster's agent. A stream that ends fails the
// call at once.
func (t *Telltale) CallTool(ctx context.Context, c enrich.ToolCall) (string, error) {
	t.init()
	t.mu.Lock()
	var ts *toolSession
	if rs := t.streams[c.Cluster]; rs != nil {
		ts = rs.tools
	}
	t.mu.Unlock()
	if ts == nil {
		return "", enrich.ErrNoTools
	}
	select {
	case ts.slots <- struct{}{}:
		defer func() { <-ts.slots }()
	case <-ctx.Done():
		return "", ctx.Err()
	}
	// Cancelling ctx sends the agent notifications/cancelled.
	ctx, cancel := context.WithTimeout(ctx, toolCallTimeout)
	defer cancel()
	res, err := ts.mcp.CallTool(ctx, &mcp.CallToolParams{
		Name: c.Tool, Arguments: c.Arguments,
		Meta: mcp.Meta{telltale.MetaIncident: c.IncidentID, telltale.MetaNamespaces: c.Namespaces, telltale.MetaOrigin: c.Origin},
	})
	switch {
	case errors.Is(err, mcp.ErrConnectionClosed):
		return "", errors.New("the agent's tools stream ended during the call")
	case err != nil:
		return "", fmt.Errorf("calling %s: %w", c.Tool, err)
	}
	var b strings.Builder
	for _, part := range res.Content {
		if tc, ok := part.(*mcp.TextContent); ok {
			b.WriteString(tc.Text)
		}
	}
	if res.IsError {
		return "", errors.New(b.String())
	}
	return b.String(), nil
}

// FollowUpTools implements enrich.Tools.
func (t *Telltale) FollowUpTools(cluster string) []enrich.ToolInfo {
	t.init()
	t.mu.Lock()
	defer t.mu.Unlock()
	rs := t.streams[cluster]
	if rs == nil || rs.tools == nil || !rs.followUps {
		return nil
	}
	return slices.Clone(rs.tools.tools)
}

// addTools fills in which tools each connected agent serves.
func (t *Telltale) addTools(list []api.ClusterStatus) {
	t.init()
	t.mu.Lock()
	defer t.mu.Unlock()
	for i := range list {
		rs := t.streams[list[i].Cluster]
		if rs == nil || rs.tools == nil {
			continue
		}
		for _, tool := range rs.tools.tools {
			list[i].Tools = append(list[i].Tools, tool.Name)
		}
		list[i].LLMFollowUps = rs.followUps
	}
}
