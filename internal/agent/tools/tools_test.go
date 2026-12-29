package tools

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	"k8s.io/client-go/rest"

	pb "github.com/nirvanagit/talam/api/telltale/v1"
	"github.com/nirvanagit/talam/internal/telltale"
)

func quiet() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func fakeCluster(objs ...runtime.Object) dynamic.Interface {
	return dynamicfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), map[schema.GroupVersionResource]string{
		gvrDestinationRules: "DestinationRuleList", gvrVirtualServices: "VirtualServiceList", gvrServiceEntries: "ServiceEntryList",
		gvrGateways: "GatewayList", gvrSidecars: "SidecarList", gvrPeerAuthentications: "PeerAuthenticationList",
		gvrServices: "ServiceList", gvrPods: "PodList", gvrMCPServer: "MCPServerList",
	}, objs...)
}

func object(t *testing.T, manifest string) *unstructured.Unstructured {
	t.Helper()
	o := &unstructured.Unstructured{}
	if err := o.UnmarshalJSON([]byte(manifest)); err != nil {
		t.Fatal(err)
	}
	return o
}

func findingsIn(namespaces ...string) *pb.FindingsReport {
	r := &pb.FindingsReport{}
	for _, ns := range namespaces {
		r.Findings = append(r.Findings, &pb.Finding{Resource: &pb.ResourceRef{Namespace: ns}})
	}
	return r
}

func connect(t *testing.T, s *Service) *mcp.ClientSession {
	t.Helper()
	a, b := mcp.NewInMemoryTransports()
	ctx, cancel := context.WithCancel(context.Background())
	go func() { _ = s.Serve(ctx, a) }()
	cs, err := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "0"}, nil).Connect(ctx, b, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cs.Close(); cancel() })
	return cs
}

func meta(origin string, namespaces ...string) mcp.Meta {
	return mcp.Meta{telltale.MetaIncident: "inc-1", telltale.MetaOrigin: origin, telltale.MetaNamespaces: namespaces}
}

// ask calls a tool and returns its text and whether it is an error.
func ask(t *testing.T, cs *mcp.ClientSession, tool string, args any, m mcp.Meta) (string, bool) {
	t.Helper()
	res, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Meta: maps.Clone(m), Name: tool, Arguments: args})
	if err != nil {
		t.Fatalf("%s: %v", tool, err)
	}
	if len(res.Content) != 1 {
		t.Fatalf("%s: content %v", tool, res.Content)
	}
	return res.Content[0].(*mcp.TextContent).Text, res.IsError
}

// secret appears in every field of the objects below that must not leave the
// cluster.
const secret = "hunter2"

func TestToolsReturnOnlyProjectedFields(t *testing.T) {
	md := `"metadata":{"namespace":"demo","name":"x","annotations":{"note":"hunter2"},"managedFields":[{"manager":"hunter2"}]`
	ist := `"apiVersion":"networking.istio.io/v1"`
	cluster := fakeCluster(
		object(t, `{`+ist+`,"kind":"DestinationRule",`+md+`},"spec":{"host":"web","subsets":[{"name":"v1","labels":{"version":"v1"}},{"name":"v2","labels":{"version":"v2"},"trafficPolicy":{"tls":{"mode":"DISABLE"}}}],
			"trafficPolicy":{"tls":{"mode":"MUTUAL","credentialName":"hunter2","privateKey":"hunter2"},"loadBalancer":{"consistentHash":{"httpCookie":{"name":"hunter2"}}}}}}`),
		object(t, `{`+ist+`,"kind":"VirtualService",`+md+`},"spec":{"hosts":["web"],"gateways":["gw"],"http":[{"name":"hunter2","match":[{"headers":{"x-key":{"exact":"hunter2"}}}],
			"headers":{"request":{"set":{"authorization":"hunter2"}}},"route":[{"destination":{"host":"web","subset":"v2","port":{"number":80}},"weight":100}]}]}}`),
		object(t, `{`+ist+`,"kind":"ServiceEntry",`+md+`},"spec":{"hosts":["api.example.com"],"location":"MESH_EXTERNAL","endpoints":[{"address":"hunter2"}]}}`),
		object(t, `{`+ist+`,"kind":"Sidecar",`+md+`},"spec":{"workloadSelector":{"labels":{"app":"web"}},"egress":[{"hosts":["./*"]}]}}`),
		object(t, `{"apiVersion":"security.istio.io/v1","kind":"PeerAuthentication",`+md+`},"spec":{"mtls":{"mode":"STRICT"},"portLevelMtls":{"8080":{"mode":"DISABLE"}}}}`),
		object(t, `{"apiVersion":"v1","kind":"Service",`+md+`},"spec":{"type":"ExternalName","externalName":"hunter2","selector":{"app":"web"},"ports":[{"port":80,"targetPort":"http"}]}}`),
		object(t, `{"apiVersion":"v1","kind":"Pod",`+md+`,"labels":{"app":"web"}},"spec":{"containers":[{"name":"web","image":"hunter2","args":["hunter2"],"env":[{"name":"PASSWORD","value":"hunter2"}]}],
			"initContainers":[{"name":"istio-proxy"}]},"status":{"phase":"Running","message":"hunter2","conditions":[{"type":"Ready","status":"True"}]}}`),
	)
	// Created through the client: the fake guesses the plural "gatewaies".
	gw := object(t, `{`+ist+`,"kind":"Gateway",`+md+`},"spec":{"selector":{"istio":"ingress"},"servers":[{"hosts":["*"],"port":{"number":443,"protocol":"HTTPS"},"tls":{"mode":"SIMPLE","credentialName":"hunter2"}}]}}`)
	if _, err := cluster.Resource(gvrGateways).Namespace("demo").Create(context.Background(), gw, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	s := New(cluster, Config{}, quiet())
	s.SetFindings(findingsIn("demo"))
	cs := connect(t, s)

	listed, err := cs.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{ // what each answer must contain
		"get_destination_rule": `{"name":"v2","labels":{"version":"v2"},"tlsMode":"DISABLE"}`,
		"get_virtual_service":  `{"host":"web","subset":"v2","port":80,"weight":100}`,
		"get_service":          `{"port":80,"targetPort":"http"}`,
		"list_pods":            `{"name":"x","labels":{"app":"web"},"phase":"Running","ready":true,"sidecar":true}`,
		"list_service_entries": `{"name":"x","hosts":["api.example.com"],"location":"MESH_EXTERNAL"}`,
		"list_gateways":        `{"hosts":["*"],"port":443,"protocol":"HTTPS","tlsMode":"SIMPLE"}`,
		"list_sidecars":        `{"name":"x","egress":[{"hosts":["./*"]}],"workloadLabels":{"app":"web"}}`,
		"get_mtls_status":      `{"name":"x","mode":"STRICT","portModes":{"8080":"DISABLE"}}`,
	}
	if len(listed.Tools) != len(want) {
		t.Errorf("%d tools served, %d checked here", len(listed.Tools), len(want))
	}
	for _, tool := range listed.Tools {
		args := map[string]any{"namespace": "demo"}
		if strings.HasPrefix(tool.Name, "get_") && tool.Name != "get_mtls_status" {
			args["name"] = "x"
		}
		got, isErr := ask(t, cs, tool.Name, args, meta(telltale.OriginCode, "demo"))
		if isErr || !containsObject(t, got, want[tool.Name]) {
			t.Errorf("%s = %s (error %v), want it to contain %s", tool.Name, got, isErr, want[tool.Name])
		}
		if strings.Contains(got, secret) {
			t.Errorf("%s leaked a field it shouldn't return: %s", tool.Name, got)
		}
	}
}

// containsObject reports whether the JSON object want appears somewhere in
// got, whatever the key order.
func containsObject(t *testing.T, got, want string) bool {
	t.Helper()
	var g, w any
	if err := json.Unmarshal([]byte(want), &w); err != nil {
		t.Fatalf("bad expectation %q: %v", want, err)
	}
	if json.Unmarshal([]byte(got), &g) != nil {
		return false
	}
	norm, _ := json.Marshal(w)
	var find func(any) bool
	find = func(v any) bool {
		if b, _ := json.Marshal(v); bytes.Equal(b, norm) {
			return true
		}
		switch x := v.(type) {
		case map[string]any:
			for _, c := range x {
				if find(c) {
					return true
				}
			}
		case []any:
			for _, c := range x {
				if find(c) {
					return true
				}
			}
		}
		return false
	}
	return find(g)
}

// The agent refuses what its cluster doesn't allow, whatever the server says
// it checked.
func TestGuardRefusals(t *testing.T) {
	ns := func(n any) map[string]any { return map[string]any{"namespace": n} }
	code := telltale.OriginCode
	for name, c := range map[string]struct {
		cfg  Config
		args any
		meta mcp.Meta
		want string // "" means answered
	}{
		"ok":                          {Config{}, ns("demo"), meta(code, "demo", "gone"), ""},
		"no meta":                     {Config{}, ns("demo"), nil, "who chose it"},
		"no incident":                 {Config{}, ns("demo"), mcp.Meta{telltale.MetaOrigin: code, telltale.MetaNamespaces: []string{"demo"}}, "names no incident"},
		"unknown origin":              {Config{}, ns("demo"), meta("me", "demo"), "who chose it"},
		"llm without opt-in":          {Config{}, ns("demo"), meta(telltale.OriginLLM, "demo"), "llmFollowUps"},
		"llm with opt-in":             {Config{LLMFollowUps: true}, ns("demo"), meta(telltale.OriginLLM, "demo"), ""},
		"not the incident's":          {Config{}, ns("other"), meta(code, "demo"), "isn't one of the incident's"},
		"claimed but not in findings": {Config{}, ns("kube-system"), meta(code, "kube-system"), "last findings report"},
		"outside the allowlist":       {Config{Namespaces: []string{"other"}}, ns("demo"), meta(code, "demo"), "spec.tools.namespaces"},
		"inside the allowlist":        {Config{Namespaces: []string{"demo"}}, ns("demo"), meta(code, "demo"), ""},
		"no namespace":                {Config{}, map[string]any{}, meta(code, "demo"), "no namespace argument"},
		"empty namespace":             {Config{}, ns(""), meta(code, "demo"), "non-empty string"},
		"namespace of another type":   {Config{}, ns([]string{"demo"}), meta(code, "demo"), "non-empty string"},
		"huge arguments":              {Config{}, map[string]any{"namespace": "demo", "x": strings.Repeat("a", maxArgumentBytes)}, meta(code, "demo"), "arguments are over"},
		"two spellings of namespace":  {Config{}, map[string]any{"namespace": "demo", "Namespace": "kube-system"}, meta(code, "demo"), "must be spelled"},
		"unicode spelling":            {Config{}, map[string]any{"namespace": "demo", "name\u017fpace": "kube-system"}, meta(code, "demo"), "must be spelled"},
		"only another spelling":       {Config{}, map[string]any{"NAMESPACE": "demo"}, meta(code, "demo"), "must be spelled"},
		"not an object":               {Config{}, json.RawMessage(`["demo"]`), meta(code, "demo"), "aren't a JSON object"},
		"arguments the tool lacks":    {Config{}, map[string]any{"namespace": "demo", "allNamespaces": true}, meta(code, "demo"), "allNamespaces"},
	} {
		t.Run(name, func(t *testing.T) {
			s := New(fakeCluster(), c.cfg, quiet())
			s.SetFindings(findingsIn("demo", "other", ""))
			got, isErr := ask(t, connect(t, s), "list_pods", c.args, c.meta)
			if isErr != (c.want != "") || !strings.Contains(got, c.want) {
				t.Errorf("got %q (error %v), want %q", got, isErr, c.want)
			}
		})
	}
}

func TestRelatedNamespacesCountAsFindings(t *testing.T) {
	s := New(fakeCluster(), Config{}, quiet())
	s.SetFindings(&pb.FindingsReport{Findings: []*pb.Finding{{Resource: &pb.ResourceRef{Namespace: "a"}, RelatedRefs: []*pb.ResourceRef{{Namespace: "b"}}}}})
	cs := connect(t, s)
	if got, isErr := ask(t, cs, "list_pods", map[string]any{"namespace": "b"}, meta(telltale.OriginCode, "a", "b")); isErr {
		t.Errorf("refused: %s", got)
	}
	s.SetFindings(findingsIn("a")) // b's problem is gone, and with it the reason to look
	if _, isErr := ask(t, cs, "list_pods", map[string]any{"namespace": "b"}, meta(telltale.OriginCode, "a", "b")); !isErr {
		t.Error("a namespace no longer in the findings was answered")
	}
}

// blocker adds a tool that runs until released or its context ends.
func blocker(s *Service) (started chan struct{}, release chan struct{}, ended chan error) {
	started, release, ended = make(chan struct{}, 16), make(chan struct{}), make(chan error, 16)
	mcp.AddTool(s.server, &mcp.Tool{Name: "block"}, func(ctx context.Context, _ *mcp.CallToolRequest, _ namespaceInput) (*mcp.CallToolResult, any, error) {
		started <- struct{}{}
		select {
		case <-release:
		case <-ctx.Done():
		}
		ended <- ctx.Err()
		return jsonResult("done"), nil, ctx.Err()
	})
	return started, release, ended
}

func TestGuardLimitsConcurrentCallsAcrossSessions(t *testing.T) {
	s := New(fakeCluster(), Config{}, quiet())
	s.SetFindings(findingsIn("demo"))
	started, release, _ := blocker(s)
	a, b := connect(t, s), connect(t, s)
	args, m := map[string]any{"namespace": "demo"}, meta(telltale.OriginCode, "demo")
	var wg sync.WaitGroup
	for i := range 4 {
		cs := []*mcp.ClientSession{a, b}[i%2]
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = cs.CallTool(context.Background(), &mcp.CallToolParams{Meta: maps.Clone(m), Name: "block", Arguments: args})
		}()
	}
	for range 4 {
		<-started
	}
	if got, isErr := ask(t, a, "list_pods", args, m); !isErr || !strings.Contains(got, "already running") {
		t.Errorf("a fifth concurrent call got %q", got)
	}
	close(release)
	wg.Wait()
	if got, isErr := ask(t, a, "list_pods", args, m); isErr {
		t.Errorf("slots weren't given back: %s", got)
	}
}

func TestGuardBudgetOutlivesSessions(t *testing.T) {
	s := New(fakeCluster(), Config{CallsPerMinute: 2}, quiet())
	var mu sync.Mutex
	now := time.Now()
	s.now = func() time.Time { mu.Lock(); defer mu.Unlock(); return now }
	s.SetFindings(findingsIn("demo"))
	args, m := map[string]any{"namespace": "demo"}, meta(telltale.OriginCode, "demo")
	for i := range 2 {
		if got, isErr := ask(t, connect(t, s), "list_pods", args, m); isErr {
			t.Fatalf("call %d: %s", i, got)
		}
	}
	if got, isErr := ask(t, connect(t, s), "list_pods", args, m); !isErr || !strings.Contains(got, "budget of 2") {
		t.Errorf("a new session renewed the budget: %q", got)
	}
	mu.Lock()
	now = now.Add(time.Minute)
	mu.Unlock()
	if got, isErr := ask(t, connect(t, s), "list_pods", args, m); isErr {
		t.Errorf("the budget didn't come back after a minute: %s", got)
	}
}

func TestGuardDeadlineAndCancellation(t *testing.T) {
	s := New(fakeCluster(), Config{CallTimeout: 50 * time.Millisecond}, quiet())
	s.SetFindings(findingsIn("demo"))
	_, _, ended := blocker(s)
	args, m := map[string]any{"namespace": "demo"}, meta(telltale.OriginCode, "demo")
	if got, isErr := ask(t, connect(t, s), "block", args, m); !isErr || !strings.Contains(got, "deadline") {
		t.Errorf("a slow call returned %q", got)
	}
	<-ended

	// The server giving up reaches the tool.
	s = New(fakeCluster(), Config{}, quiet())
	s.SetFindings(findingsIn("demo"))
	started, _, ended := blocker(s)
	ctx, cancel := context.WithCancel(context.Background())
	cs := connect(t, s)
	go func() { <-started; cancel() }()
	if _, err := cs.CallTool(ctx, &mcp.CallToolParams{Meta: m, Name: "block", Arguments: args}); err == nil {
		t.Error("a cancelled call succeeded")
	}
	select {
	case err := <-ended:
		if err == nil {
			t.Error("the tool wasn't cancelled")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("notifications/cancelled never reached the tool")
	}
}

func TestLimitCutsAndMarks(t *testing.T) {
	in := &mcp.CallToolResult{
		Content:           []mcp.Content{&mcp.TextContent{Text: strings.Repeat("é", 100)}, &mcp.ImageContent{Data: []byte("png"), MIMEType: "image/png"}},
		StructuredContent: map[string]any{"big": "data"},
	}
	out, sent, total := limit(in, 51)
	text := out.Content[0].(*mcp.TextContent).Text
	if sent != 50 || total != 200 || !strings.HasPrefix(text, strings.Repeat("é", 25)+"\n[truncated by talam-agent: 50 of 200 bytes]") || !strings.Contains(text, "removed 1 non-text") {
		t.Errorf("limit: sent %d of %d: %q", sent, total, text)
	}
	if out.StructuredContent != nil || len(out.Content) != 1 {
		t.Errorf("unbounded content got through: %+v", out)
	}
	out, _, _ = limit(&mcp.CallToolResult{StructuredContent: map[string]any{"a": 1}}, 100)
	if got := out.Content[0].(*mcp.TextContent).Text; got != `{"a":1}` {
		t.Errorf("structured-only result = %q", got)
	}
}

func TestEveryCallIsLogged(t *testing.T) {
	var mu sync.Mutex
	var buf bytes.Buffer
	s := New(fakeCluster(), Config{LLMFollowUps: true}, slog.New(slog.NewTextHandler(writerFunc(func(p []byte) (int, error) {
		mu.Lock()
		defer mu.Unlock()
		return buf.Write(p)
	}), nil)))
	s.SetFindings(findingsIn("demo"))
	cs := connect(t, s)
	ask(t, cs, "list_pods", map[string]any{"namespace": "demo"}, meta(telltale.OriginLLM, "demo"))
	ask(t, cs, "list_pods", map[string]any{"namespace": "kube-system"}, meta(telltale.OriginCode, "demo\nlevel=INFO msg=forged"))
	mu.Lock()
	defer mu.Unlock()
	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("want one line per call, got:\n%s", buf.String())
	}
	for _, want := range []string{`msg="tool call"`, "chosenBy=llm", "incident=inc-1", "incidentNamespaces=demo", "tool=list_pods", `namespace\":\"demo`, "bytes=", "truncated=false"} {
		if !strings.Contains(lines[0], want) {
			t.Errorf("log line %q lacks %q", lines[0], want)
		}
	}
	if !strings.Contains(lines[1], `msg="tool call refused"`) || !strings.Contains(lines[1], "kube-system") {
		t.Errorf("refusal logged as %q", lines[1])
	}
}

type writerFunc func([]byte) (int, error)

func (f writerFunc) Write(p []byte) (int, error) { return f(p) }

func TestResultsAreCutByTheGuard(t *testing.T) {
	s := New(fakeCluster(), Config{MaxResultBytes: 100}, quiet())
	s.SetFindings(findingsIn("demo"))
	mcp.AddTool(s.server, &mcp.Tool{Name: "big"}, func(context.Context, *mcp.CallToolRequest, namespaceInput) (*mcp.CallToolResult, any, error) {
		return jsonResult(strings.Repeat("x", 5000)), nil, nil
	})
	got, _ := ask(t, connect(t, s), "big", map[string]any{"namespace": "demo"}, meta(telltale.OriginCode, "demo"))
	if len(got) > 200 || !strings.Contains(got, "truncated by talam-agent") {
		t.Errorf("%d bytes left the cluster", len(got))
	}
}

func TestListsAreLimitedAtTheAPIServer(t *testing.T) {
	var limit atomic.Value
	apiServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		limit.Store(r.URL.Query().Get("limit"))
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"apiVersion":"v1","kind":"PodList","metadata":{"continue":"more"},"items":[]}`)
	}))
	t.Cleanup(apiServer.Close)
	s := New(dynamic.NewForConfigOrDie(&rest.Config{Host: apiServer.URL}), Config{}, quiet())
	s.SetFindings(findingsIn("demo"))
	got, isErr := ask(t, connect(t, s), "list_pods", map[string]any{"namespace": "demo"}, meta(telltale.OriginCode, "demo"))
	if isErr || limit.Load() != strconv.Itoa(maxItems) || !strings.Contains(got, "incomplete") {
		t.Errorf("limit %v: %s", limit.Load(), got)
	}
}
