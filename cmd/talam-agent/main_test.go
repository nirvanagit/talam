package main

import (
	"context"
	"io"
	"log/slog"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	dynamicfake "k8s.io/client-go/dynamic/fake"

	pb "github.com/nirvanagit/talam/api/telltale/v1"
	"github.com/nirvanagit/talam/internal/agent/tools"
	"github.com/nirvanagit/talam/internal/telltale"
)

type sink func()

func (s sink) SubmitFindings(*pb.FindingsReport) { s() }

// The server may ask about a new incident as soon as it has the report, so
// the tools must know its namespaces before it is sent.
func TestToolsLearnTheFindingsBeforeTheServerDoes(t *testing.T) {
	dyn := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), map[schema.GroupVersionResource]string{{Version: "v1", Resource: "pods"}: "PodList"})
	svc := tools.New(dyn, tools.Config{}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	a, b := mcp.NewInMemoryTransports()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = svc.Serve(ctx, a) }()
	cs, err := mcp.NewClient(&mcp.Implementation{Name: "t", Version: "0"}, nil).Connect(ctx, b, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer cs.Close()
	asked := false
	next := sink(func() {
		asked = true
		res, err := cs.CallTool(ctx, &mcp.CallToolParams{Name: "list_pods", Arguments: map[string]any{"namespace": "demo"},
			Meta: mcp.Meta{telltale.MetaIncident: "i", telltale.MetaOrigin: telltale.OriginCode, telltale.MetaNamespaces: []string{"demo"}}})
		if err != nil {
			t.Fatal(err)
		}
		if text := res.Content[0].(*mcp.TextContent).Text; res.IsError || strings.Contains(text, "refused") {
			t.Errorf("refused: %s", text)
		}
	})
	scopedSink{next, svc}.SubmitFindings(&pb.FindingsReport{Findings: []*pb.Finding{{Resource: &pb.ResourceRef{Namespace: "demo"}}}})
	if !asked {
		t.Error("the report wasn't passed on")
	}
}
