package telltale

import (
	"context"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"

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

	// SendTimeout is how long one frame may wait for a peer that has stopped
	// reading before the session ends; the default is 10 seconds.
	SendTimeout time.Duration

	mu   sync.Mutex
	err  error
	conn *mcpConn
}

var (
	errDuplicateID     = errors.New("telltale: the peer reused a JSON-RPC id")
	errNotReading      = errors.New("telltale: the peer stopped reading the tools stream")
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
	c := &mcpConn{t: t, in: make(chan jsonrpc.Message), out: make(chan outFrame), done: make(chan struct{}), broken: make(chan struct{}), seen: map[any]struct{}{}}
	if t.SendTimeout <= 0 {
		t.SendTimeout = 10 * time.Second
	}
	t.mu.Lock()
	t.conn = c
	t.mu.Unlock()
	go c.pump()
	go c.send()
	return c, nil
}

// Close ends the session at once, whatever is being sent or waited for.
func (t *MCPTransport) Close() {
	t.mu.Lock()
	c := t.conn
	t.mu.Unlock()
	if c != nil {
		_ = c.Close()
	}
}

type mcpConn struct {
	t      *MCPTransport
	in     chan jsonrpc.Message
	out    chan outFrame
	done   chan struct{} // closed by Close
	broken chan struct{} // closed when the stream can't be read any more
	once   sync.Once
	seen   map[any]struct{} // pump's goroutine only
}

type outFrame struct {
	frame *pb.McpFrame
	sent  chan error // buffered
}

// send is the only goroutine that sends. Stream.Send blocks while the peer
// doesn't read, and only the end of the stream unblocks it, so Write mustn't
// wait for it without a way out. The time a frame waits behind others doesn't
// count towards SendTimeout: a slow peer is still reading.
func (c *mcpConn) send() {
	for {
		select {
		case f := <-c.out:
			stuck := time.AfterFunc(c.t.SendTimeout, func() {
				c.t.fail(errNotReading)
				_ = c.Close()
			})
			err := c.t.Stream.Send(f.frame)
			stuck.Stop()
			f.sent <- err
		case <-c.done:
			return
		}
	}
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

func (c *mcpConn) Write(ctx context.Context, m jsonrpc.Message) error {
	b, err := jsonrpc.EncodeMessage(m)
	if err != nil {
		return err
	}
	f, out := outFrame{&pb.McpFrame{Jsonrpc: b}, make(chan error, 1)}, c.out
	for {
		select {
		case out <- f:
			out = nil // being sent; now wait for the result
		case err := <-f.sent:
			return err
		case <-ctx.Done():
			// A frame already being sent still goes out, or ends the
			// session when it takes longer than SendTimeout.
			return ctx.Err()
		case <-c.done:
			if err := c.t.Err(); err != nil {
				return err
			}
			return io.ErrClosedPipe
		}
	}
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
