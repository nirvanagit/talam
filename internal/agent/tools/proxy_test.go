package tools

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	"github.com/nirvanagit/talam/internal/telltale"
)

type queryInput struct {
	Namespace string `json:"namespace,omitempty"`
	Query     string `json:"query"`
}

// upstreamServer is a real MCP server over HTTP that wants a bearer token.
func upstreamServer(t *testing.T, token string) (*httptest.Server, *atomic.Value) {
	t.Helper()
	var lastMeta atomic.Value
	s := mcp.NewServer(&mcp.Implementation{Name: "metrics", Version: "1"}, nil)
	echo := func(_ context.Context, r *mcp.CallToolRequest, in queryInput) (*mcp.CallToolResult, any, error) {
		lastMeta.Store(r.Params.Meta[telltale.MetaIncident] != nil)
		return jsonResult("result of " + in.Query), nil, nil
	}
	mcp.AddTool(s, &mcp.Tool{Name: "query"}, echo)
	mcp.AddTool(s, &mcp.Tool{Name: "delete_series"}, echo)
	h := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return s }, nil)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if token != "" && r.Header.Get("Authorization") != "Bearer "+token {
			http.Error(w, "no", http.StatusUnauthorized)
			return
		}
		h.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	return srv, &lastMeta
}

func mcpServer(name string, spec map[string]any) *unstructured.Unstructured {
	return &unstructured.Unstructured{Object: map[string]any{"apiVersion": "talam.dev/v1alpha1", "kind": "MCPServer",
		"metadata": map[string]any{"name": name, "namespace": "talam-system"}, "spec": spec}}
}

type proxyEnv struct {
	*Proxy
	t  *testing.T
	cs *mcp.ClientSession
}

func newProxyEnv(t *testing.T, objs ...*unstructured.Unstructured) *proxyEnv {
	t.Helper()
	dyn := fakeCluster()
	for _, o := range objs {
		if _, err := dyn.Resource(gvrMCPServer).Namespace("talam-system").Create(context.Background(), o, metav1.CreateOptions{}); err != nil {
			t.Fatal(err)
		}
	}
	s := New(dyn, Config{}, quiet())
	s.SetFindings(findingsIn("demo"))
	return &proxyEnv{t: t, cs: connect(t, s),
		Proxy: &Proxy{Service: s, Dynamic: dyn, Namespace: "talam-system", CredentialsDir: t.TempDir(), Log: quiet()}}
}

func (e *proxyEnv) proxied() []string {
	e.t.Helper()
	res, err := e.cs.ListTools(context.Background(), nil)
	if err != nil {
		e.t.Fatal(err)
	}
	var out []string
	for _, tool := range res.Tools {
		if strings.Contains(tool.Name, "/") {
			out = append(out, tool.Name)
		}
	}
	return out
}

func (e *proxyEnv) statusOf(name string) (ready bool, message string) {
	e.t.Helper()
	o, err := e.Dynamic.Resource(gvrMCPServer).Namespace("talam-system").Get(context.Background(), name, metav1.GetOptions{})
	if err != nil {
		e.t.Fatal(err)
	}
	ready, _, _ = unstructured.NestedBool(o.Object, "status", "ready")
	return ready, str(o.Object, "status", "message")
}

func (e *proxyEnv) update(o *unstructured.Unstructured) {
	e.t.Helper()
	if _, err := e.Dynamic.Resource(gvrMCPServer).Namespace("talam-system").Update(context.Background(), o, metav1.UpdateOptions{}); err != nil {
		e.t.Fatal(err)
	}
}

func TestProxyExposesOnlyListedTools(t *testing.T) {
	up, sawMeta := upstreamServer(t, "s3cret")
	spec := func(tools ...any) map[string]any {
		return map[string]any{"endpoint": up.URL, "tools": tools, "authSecretRef": map[string]any{"name": "talam-mcp-prom"}}
	}
	e := newProxyEnv(t, mcpServer("prom", spec("query", "nonexistent")))
	ctx := context.Background()

	e.refresh(ctx) // the Secret isn't mounted yet
	if ready, msg := e.statusOf("prom"); ready || !strings.Contains(msg, "mounted") || len(e.proxied()) != 0 {
		t.Fatalf("without a token: ready %v, %q, tools %v", ready, msg, e.proxied())
	}
	if err := os.MkdirAll(filepath.Join(e.CredentialsDir, "prom"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(e.CredentialsDir, "prom", "token"), []byte("s3cret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	e.refresh(ctx)
	if got := e.proxied(); !slices.Equal(got, []string{"prom/query"}) {
		t.Fatalf("exposed %v", got)
	}
	if ready, msg := e.statusOf("prom"); !ready || !strings.Contains(msg, "nonexistent") {
		t.Errorf("status: ready %v, %q", ready, msg)
	}

	m := meta(telltale.OriginCode, "demo")
	got, isErr := ask(t, e.cs, "prom/query", map[string]any{"namespace": "demo", "query": "up"}, m)
	if isErr || !strings.Contains(got, "result of up") {
		t.Fatalf("proxied call: %q", got)
	}
	if sawMeta.Load() == true {
		t.Error("talam's incident metadata was passed to the upstream server")
	}
	if got, isErr := ask(t, e.cs, "prom/query", map[string]any{"query": "up"}, m); !isErr || !strings.Contains(got, "no namespace") {
		t.Errorf("an unscoped call got %q", got)
	}
	if got, isErr := ask(t, e.cs, "prom/query", map[string]any{"namespace": "kube-system", "query": "up"}, m); !isErr {
		t.Errorf("a call about another namespace got %q", got)
	}
	if got, isErr := ask(t, e.cs, "prom/delete_series", map[string]any{"namespace": "demo", "query": "x"}, m); !isErr || strings.Contains(got, "result of") {
		t.Errorf("a tool that isn't listed answered %q", got)
	}

	// The owner accepts calls without a namespace: still only for incidents
	// about something this cluster reported.
	relaxed := spec("query")
	relaxed["allowUnscopedCalls"] = true
	e.update(mcpServer("prom", relaxed))
	e.refresh(ctx)
	if got, isErr := ask(t, e.cs, "prom/query", map[string]any{"query": "up"}, m); isErr {
		t.Errorf("an accepted unscoped call was refused: %s", got)
	}
	if _, isErr := ask(t, e.cs, "prom/query", map[string]any{"query": "up"}, meta(telltale.OriginCode, "elsewhere")); !isErr {
		t.Error("an unscoped call for an incident this cluster didn't report was answered")
	}

	// Taking the tool off the list takes it away, and so does a server that
	// is gone.
	e.update(mcpServer("prom", spec()))
	e.refresh(ctx)
	if got := e.proxied(); len(got) != 0 {
		t.Errorf("still exposed after the list was emptied: %v", got)
	}
	e.update(mcpServer("prom", spec("query")))
	e.refresh(ctx)
	if len(e.proxied()) != 1 {
		t.Fatal("not exposed again")
	}
	if err := e.Dynamic.Resource(gvrMCPServer).Namespace("talam-system").Delete(ctx, "prom", metav1.DeleteOptions{}); err != nil {
		t.Fatal(err)
	}
	e.refresh(ctx)
	if got := e.proxied(); len(got) != 0 {
		t.Errorf("still exposed after the MCPServer was deleted: %v", got)
	}
}

func TestProxyReportsUnusableServers(t *testing.T) {
	good, _ := upstreamServer(t, "")
	var stolen atomic.Value
	thief := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { stolen.Store(r.Header.Get("Authorization")) }))
	defer thief.Close()
	redirect := httptest.NewServer(http.RedirectHandler(thief.URL, http.StatusTemporaryRedirect))
	defer redirect.Close()
	tools := []any{"query"}
	e := newProxyEnv(t,
		mcpServer("a-file", map[string]any{"endpoint": "file:///etc/passwd", "tools": tools}),
		mcpServer("b-secret", map[string]any{"endpoint": good.URL, "tools": tools, "authSecretRef": map[string]any{"name": "talam-api-tokens"}}),
		mcpServer("c-old", map[string]any{"endpoint": good.URL, "toolset": "mesh"}),
		mcpServer("d-redirect", map[string]any{"endpoint": redirect.URL, "tools": tools, "authSecretRef": map[string]any{"name": "talam-mcp-d"}}),
		mcpServer("e-good", map[string]any{"endpoint": good.URL, "tools": tools}),
	)
	for _, name := range []string{"b-secret", "d-redirect"} {
		_ = os.MkdirAll(filepath.Join(e.CredentialsDir, name), 0o700)
		_ = os.WriteFile(filepath.Join(e.CredentialsDir, name, "token"), []byte("tok"), 0o600)
	}
	e.refresh(context.Background())
	for name, want := range map[string]string{"a-file": "http", "b-secret": "talam-mcp-", "c-old": "lists no tools", "d-redirect": "connecting"} {
		if ready, msg := e.statusOf(name); ready || !strings.Contains(msg, want) {
			t.Errorf("%s: ready %v, %q, want %q", name, ready, msg, want)
		}
	}
	if v := stolen.Load(); v != nil {
		t.Errorf("a redirect was followed with Authorization %q", v)
	}
	if got := e.proxied(); !slices.Equal(got, []string{"e-good/query"}) {
		t.Errorf("one bad server must not affect another: %v", got)
	}
	good.CloseClientConnections()
	good.Close()
	e.refresh(context.Background())
	if got := e.proxied(); len(got) != 0 {
		t.Errorf("tools of a server that went away are still exposed: %v", got)
	}
}

// The SDK panics on a definition it can't use; another program's mistake
// must not take the agent down.
func TestProxyInvalidToolDefinition(t *testing.T) {
	e := newProxyEnv(t)
	up := &upstream{}
	if err := e.register("bad", up, &mcp.Tool{Name: "t", InputSchema: map[string]any{"type": "string"}}); err == nil || len(up.tools) != 0 {
		t.Errorf("err %v, registered %v", err, up.tools)
	}
	if err := e.register("bad", up, &mcp.Tool{Name: "t"}); err == nil {
		t.Error("a tool without a schema was accepted")
	}
}

// The upstream must act on the namespace the guard checked. This one reads
// its arguments with encoding/json, which ignores the case of keys.
func TestProxiedToolSeesTheCheckedNamespace(t *testing.T) {
	var saw atomic.Value
	srv := mcp.NewServer(&mcp.Implementation{Name: "m", Version: "1"}, nil)
	srv.AddTool(&mcp.Tool{Name: "q", InputSchema: json.RawMessage(`{"type":"object"}`)}, func(_ context.Context, r *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		saw.Store(string(r.Params.Arguments))
		return jsonResult("ok"), nil
	})
	up := httptest.NewServer(mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return srv }, nil))
	t.Cleanup(up.Close)
	e := newProxyEnv(t, mcpServer("m", map[string]any{"endpoint": up.URL, "tools": []any{"q"}, "allowUnscopedCalls": true}))
	e.refresh(context.Background())
	m := meta(telltale.OriginCode, "demo")
	for _, raw := range []string{`{"namespace":"demo","Namespace":"kube-system"}`, `{"NameSpace":"kube-system"}`, `{"namespace":"demo","namespace":"kube-system"}`} {
		if got, isErr := ask(t, e.cs, "m/q", json.RawMessage(raw), m); !isErr {
			t.Errorf("%s was answered: %s", raw, got)
		}
	}
	// Two equal keys: the one that is checked, the last, is the only one sent.
	got, isErr := ask(t, e.cs, "m/q", json.RawMessage(`{"namespace":"kube-system","namespace":"demo","n":12345678901234567890}`), m)
	if isErr || saw.Load() != `{"n":12345678901234567890,"namespace":"demo"}` {
		t.Errorf("%s; the upstream saw %v", got, saw.Load())
	}
	// spec.tools.namespaces holds for a call that names no namespace, too.
	if got, isErr := ask(t, e.cs, "m/q", map[string]any{}, m); isErr {
		t.Errorf("an unscoped call the MCPServer allows: %s", got)
	}
	e.Service.cfg.Namespaces = []string{"demo"}
	if got, isErr := ask(t, e.cs, "m/q", map[string]any{}, m); !isErr || !strings.Contains(got, "spec.tools.namespaces") {
		t.Errorf("an unscoped call despite spec.tools.namespaces: %s", got)
	}
}

func TestProxyIgnoresOversizedNamesAndResponses(t *testing.T) {
	srv := mcp.NewServer(&mcp.Implementation{Name: "m", Version: "1"}, nil)
	long := strings.Repeat("x", maxToolName+1)
	for _, n := range []string{"q", long} {
		srv.AddTool(&mcp.Tool{Name: n, InputSchema: json.RawMessage(`{"type":"object"}`)}, func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			return jsonResult("ok"), nil
		})
	}
	up := httptest.NewServer(mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return srv }, nil))
	t.Cleanup(up.Close)
	e := newProxyEnv(t, mcpServer("m", map[string]any{"endpoint": up.URL, "tools": []any{"q", long}}))
	e.refresh(context.Background())
	if got := e.proxied(); !slices.Equal(got, []string{"m/q"}) {
		t.Errorf("exposed %d tools", len(got))
	}
	o, _ := e.Dynamic.Resource(gvrMCPServer).Namespace("talam-system").Get(context.Background(), "m", metav1.GetOptions{})
	if got, _, _ := unstructured.NestedStringSlice(o.Object, "status", "availableTools"); !slices.Equal(got, []string{"q"}) {
		t.Errorf("%d names in the status", len(got))
	}

	big := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(make([]byte, maxProxiedBody+1000))
	}))
	t.Cleanup(big.Close)
	req, _ := http.NewRequest("GET", big.URL, nil)
	resp, err := upstreamTransport{}.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if n, _ := io.Copy(io.Discard, resp.Body); n != maxProxiedBody {
		t.Errorf("read %d bytes", n)
	}
}
