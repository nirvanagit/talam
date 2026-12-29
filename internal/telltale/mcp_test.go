package telltale

import (
	"context"
	"errors"
	"fmt"
	"io"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"

	pb "github.com/nirvanagit/talam/api/telltale/v1"
)

type frames struct {
	in  chan string
	end chan struct{}
}

func (f *frames) Send(*pb.McpFrame) error { return nil }
func (f *frames) Recv() (*pb.McpFrame, error) {
	select {
	case s := <-f.in:
		return &pb.McpFrame{Jsonrpc: []byte(s)}, nil
	case <-f.end:
		return nil, io.EOF
	}
}

func TestMCPTransportEndsTheSessionOnABadPeer(t *testing.T) {
	call := func(id string) string { return fmt.Sprintf(`{"jsonrpc":"2.0","id":%s,"method":"ping"}`, id) }
	for name, c := range map[string]struct {
		send []string
		want error // nil: any error
		good int
	}{
		"reused id":     {[]string{call("1"), call("2"), call("1")}, errDuplicateID, 2},
		"reused string": {[]string{call(`"a"`), call(`"a"`)}, errDuplicateID, 1},
		"flood":         {[]string{call("1"), call("2"), call("3"), call("4")}, errTooManyRequests, 3},
		"not JSON":      {[]string{call("1"), "{"}, nil, 1},
	} {
		t.Run(name, func(t *testing.T) {
			f := &frames{in: make(chan string, len(c.send)), end: make(chan struct{})}
			for _, s := range c.send {
				f.in <- s
			}
			tr := &MCPTransport{Stream: f, MaxRequests: 3, End: func() { close(f.end) }}
			conn, _ := tr.Connect(context.Background())
			for i := range c.good {
				if _, err := conn.Read(context.Background()); err != nil {
					t.Fatalf("message %d: %v", i, err)
				}
			}
			if _, err := conn.Read(context.Background()); err == nil {
				t.Fatal("the bad message was delivered")
			}
			if err := tr.Err(); err == nil || (c.want != nil && !errors.Is(err, c.want)) {
				t.Errorf("Err() = %v, want %v", err, c.want)
			}
			_ = conn.Close()
			_ = conn.Close() // End runs once
		})
	}
}

func TestMCPTransportCloseUnblocksRead(t *testing.T) {
	f := &frames{in: make(chan string), end: make(chan struct{})}
	tr := &MCPTransport{Stream: f, End: func() { close(f.end) }}
	conn, _ := tr.Connect(context.Background())
	got := make(chan error, 1)
	go func() { _, err := conn.Read(context.Background()); got <- err }()
	_ = conn.Close()
	select {
	case err := <-got:
		if err == nil {
			t.Error("Read returned a message after Close")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Read is still blocked after Close")
	}
	if err := tr.Err(); err != nil {
		t.Errorf("closing our own end is not a failure: %v", err)
	}
}

// stuck is a stream whose peer never reads: Send blocks until the stream ends.
type stuck struct{ end chan struct{} }

func (s stuck) Send(*pb.McpFrame) error     { <-s.end; return io.EOF }
func (s stuck) Recv() (*pb.McpFrame, error) { <-s.end; return nil, io.EOF }

func TestMCPTransportDoesNotWaitForAPeerThatStoppedReading(t *testing.T) {
	msg, err := jsonrpc.DecodeMessage([]byte(`{"jsonrpc":"2.0","method":"x"}`))
	if err != nil {
		t.Fatal(err)
	}
	s := stuck{make(chan struct{})}
	tr := &MCPTransport{Stream: s, End: func() { close(s.end) }, SendTimeout: 300 * time.Millisecond}
	conn, _ := tr.Connect(context.Background())
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	start := time.Now()
	if err := conn.Write(ctx, msg); !errors.Is(err, context.DeadlineExceeded) || time.Since(start) > 200*time.Millisecond {
		t.Errorf("after %s: %v", time.Since(start), err)
	}
	if err := conn.Write(context.Background(), msg); !errors.Is(err, errNotReading) || !errors.Is(tr.Err(), errNotReading) {
		t.Errorf("Write: %v, Err: %v", err, tr.Err())
	}
	if err := conn.Write(context.Background(), msg); !errors.Is(err, errNotReading) {
		t.Errorf("after the session ended: %v", err)
	}
}

// slow is a stream whose peer reads, but takes a while for each frame.
type slow struct{ stuck }

func (s slow) Send(*pb.McpFrame) error { time.Sleep(100 * time.Millisecond); return nil }

func TestMCPTransportWaitsForASlowPeer(t *testing.T) {
	msg, _ := jsonrpc.DecodeMessage([]byte(`{"jsonrpc":"2.0","method":"x"}`))
	s := slow{stuck{make(chan struct{})}}
	tr := &MCPTransport{Stream: s, End: func() { close(s.end) }, SendTimeout: 400 * time.Millisecond}
	conn, _ := tr.Connect(context.Background())
	got := make(chan error, 8)
	for range cap(got) { // the last one waits twice the timeout
		go func() { got <- conn.Write(context.Background(), msg) }()
	}
	for range cap(got) {
		if err := <-got; err != nil {
			t.Errorf("Write: %v", err)
		}
	}
	_ = conn.Close()
}

func TestMCPTransportCloseUnblocksWrite(t *testing.T) {
	msg, _ := jsonrpc.DecodeMessage([]byte(`{"jsonrpc":"2.0","method":"x"}`))
	s := stuck{make(chan struct{})}
	tr := &MCPTransport{Stream: s, End: func() { close(s.end) }, SendTimeout: time.Hour}
	conn, _ := tr.Connect(context.Background())
	got := make(chan error, 1)
	go func() { got <- conn.Write(context.Background(), msg) }()
	time.Sleep(20 * time.Millisecond)
	tr.Close()
	select {
	case err := <-got:
		if err == nil {
			t.Error("the write succeeded")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Write is still blocked after Close")
	}
}
