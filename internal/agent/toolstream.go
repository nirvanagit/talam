package agent

import (
	"context"
	"math/rand/v2"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	pb "github.com/nirvanagit/talam/api/telltale/v1"
	"github.com/nirvanagit/talam/internal/agent/tools"
	"github.com/nirvanagit/talam/internal/telltale"
)

// ToolServer answers MCP requests. Implemented by tools.Service.
type ToolServer interface {
	Serve(ctx context.Context, t mcp.Transport) error
}

// serveTools keeps a Tools stream open beside the Report stream, on the same
// connection, until ctx ends with that connection. Trouble on it never
// disturbs reporting.
func (c *TelltaleClient) serveTools(ctx context.Context, client pb.TelltaleClient) {
	backoff := c.MinBackoff
	for {
		start := time.Now()
		err := c.serveToolsOnce(ctx, client)
		if ctx.Err() != nil {
			return
		}
		if time.Since(start) > time.Minute {
			backoff = c.MinBackoff
		}
		wait := backoff/2 + rand.N(backoff/2+1)
		backoff = min(2*backoff, c.MaxBackoff)
		c.Log.Warn("telltale: tools stream ended; reopening", "err", err, "wait", wait.Round(time.Millisecond))
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}

func (c *TelltaleClient) serveToolsOnce(ctx context.Context, client pb.TelltaleClient) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stream, err := client.Tools(ctx)
	if err != nil {
		return err
	}
	t := &telltale.MCPTransport{Stream: stream, End: cancel, MaxRequests: tools.MaxSessionRequests}
	err = c.Tools.Serve(ctx, t)
	if terr := t.Err(); terr != nil {
		return terr // says more than MCP's "connection closed"
	}
	return err
}
