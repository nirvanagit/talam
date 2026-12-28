package telltale

import (
	"context"
	"errors"
	"fmt"
	"io"
	"sync"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	pb "github.com/nirvanagit/talam/api/telltale/v1"
)

// Keys in a tools/call request's _meta. The server says which incident a
// call is for and who chose it; the agent logs both and checks the
// namespaces against its own findings (ADR-0010).
const (
	MetaIncident   = "talam.dev/incident"
	MetaNamespaces = "talam.dev/namespaces"
	MetaOrigin     = "talam.dev/origin"

	OriginCode = "code" // the server's fixed enrichment table
	OriginLLM  = "llm"  // a follow-up the model asked for
)

// FrameStream is either end of a Tools stream.
type FrameStream interface {
	Send(*pb.McpFrame) error
	Recv() (*pb.McpFrame, error)
}

// MCPTransport carries one MCP session over one Tools stream: each frame is
// one JSON-RPC message, verbatim. It is used for a single session.
type MCPTransport struct {
	Stream FrameStream
	// End releases the stream; called once, when the session closes.
	End func()
	// MaxRequests, if set, bounds the requests accepted in one session and
	// turns on the check that no JSON-RPC id is used twice. Breaking either
	// rule ends the session. The agent sets it; it doesn't trust the server.
	MaxRequests int

	mu  sync.Mutex
	err error
}

var (
	errDuplicateID     = errors.New("telltale: the peer reused a JSON-RPC id")
	errTooManyRequests = errors.New("telltale: too many requests in one tools session")
)

// Err is why the stream ended, with its gRPC status; nil while it is open or
// if this end closed it.
func (t *MCPTransport) Err() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.err
}

func (t *MCPTransport) fail(err error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.err == nil {
		t.err = err
	}
}

// Connect implements mcp.Transport.
func (t *MCPTransport) Connect(context.Context) (mcp.Connection, error) {
	c := &mcpConn{t: t, in: make(chan jsonrpc.Message), done: make(chan struct{}), broken: make(chan struct{}), seen: map[any]struct{}{}}
	go c.pump()
	return c, nil
}

type mcpConn struct {
	t      *MCPTransport
	in     chan jsonrpc.Message
	done   chan struct{} // closed by Close
	broken chan struct{} // closed when the stream can't be read any more
	once   sync.Once
	sendMu sync.Mutex
	seen   map[any]struct{} // pump's goroutine only
}

func (c *mcpConn) pump() {
	defer close(c.broken)
	for {
		f, err := c.t.Stream.Recv()
		if err != nil {
			select {
			case <-c.done: // we closed it
			default:
				c.t.fail(err)
			}
			return
		}
		m, err := jsonrpc.DecodeMessage(f.GetJsonrpc())
		if err == nil {
			err = c.check(m)
		}
		if err != nil {
			c.t.fail(err)
			return
		}
		select {
		case c.in <- m:
		case <-c.done:
			return
		}
	}
}

func (c *mcpConn) check(m jsonrpc.Message) error {
	req, ok := m.(*jsonrpc.Request)
	if !ok || !req.IsCall() || c.t.MaxRequests == 0 {
		return nil
	}
	id := req.ID.Raw()
	if _, dup := c.seen[id]; dup {
		return fmt.Errorf("%w: %v", errDuplicateID, id)
	}
	if len(c.seen) >= c.t.MaxRequests {
		return errTooManyRequests
	}
	c.seen[id] = struct{}{}
	return nil
}

func (c *mcpConn) Read(ctx context.Context) (jsonrpc.Message, error) {
	select {
	case m := <-c.in:
		return m, nil
	case <-c.broken:
		return nil, io.EOF
	case <-c.done:
		return nil, io.EOF
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (c *mcpConn) Write(_ context.Context, m jsonrpc.Message) error {
	b, err := jsonrpc.EncodeMessage(m)
	if err != nil {
		return err
	}
	c.sendMu.Lock()
	defer c.sendMu.Unlock()
	select {
	case <-c.done:
		return io.ErrClosedPipe
	default:
	}
	return c.t.Stream.Send(&pb.McpFrame{Jsonrpc: b})
}

func (c *mcpConn) Close() error {
	c.once.Do(func() {
		close(c.done)
		if c.t.End != nil {
			c.t.End()
		}
	})
	return nil
}

func (c *mcpConn) SessionID() string { return "" }
