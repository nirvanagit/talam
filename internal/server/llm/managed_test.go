package llm

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	"k8s.io/client-go/kubernetes/fake"
)

// service is a stand-in for a provider that records what it was sent.
type service struct {
	*httptest.Server
	calls  int
	path   string
	header http.Header
	body   map[string]any
	status int
	reply  string
}

// It uses TLS, because the AWS SDK sends a key over nothing else.
func newService(t *testing.T) *service {
	t.Helper()
	s := &service{status: http.StatusOK}
	s.Server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/token" {
			io.WriteString(w, `{"access_token":"google-token","token_type":"Bearer","expires_in":3600}`)
			return
		}
		s.calls++
		s.path, s.header, s.body = r.URL.EscapedPath(), r.Header, nil
		if err := json.NewDecoder(r.Body).Decode(&s.body); err != nil {
			t.Error(err)
		}
		w.WriteHeader(s.status)
		io.WriteString(w, s.reply)
	}))
	t.Cleanup(s.Close)
	return s
}

func converseReply(stop string) string {
	return `{"output":{"message":{"role":"assistant","content":[{"reasoningContent":{"reasoningText":{"text":"hm"}}},{"text":"an"},{"text":"swer"}]}},"stopReason":"` + stop + `","usage":{"inputTokens":1,"outputTokens":1,"totalTokens":2},"metrics":{"latencyMs":1}}`
}

func awsEnv(t *testing.T) {
	t.Helper()
	t.Setenv("AWS_ACCESS_KEY_ID", "AKIDEXAMPLE")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "secret")
	t.Setenv("AWS_BEARER_TOKEN_BEDROCK", "")
	t.Setenv("AWS_CONFIG_FILE", "/nonexistent")
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", "/nonexistent")
}

func TestBedrockSendsTheKeyOrSignsWithTheRole(t *testing.T) {
	awsEnv(t)
	for _, c := range []struct{ name, key, auth string }{
		{"key", "bedrock-key", "Bearer bedrock-key"},
		{"role", "", "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/"},
	} {
		if c.key != "" {
			t.Setenv("AWS_BEARER_TOKEN_BEDROCK", "servers-own") // must lose
		} else {
			t.Setenv("AWS_BEARER_TOKEN_BEDROCK", "")
		}
		s := newService(t)
		s.reply = converseReply("end_turn")
		b := &Bedrock{http: s.Client(), BedrockSettings: BedrockSettings{Region: "eu-west-1", Model: "eu.anthropic.claude-sonnet-5", APIKey: c.key, BaseURL: s.URL}}
		out, err := b.Complete(context.Background(), "sys", "ask")
		if err != nil || out != "answer" {
			t.Fatalf("%s: got %q, %v", c.name, out, err)
		}
		if got := s.header.Get("Authorization"); !strings.HasPrefix(got, c.auth) {
			t.Errorf("%s: Authorization = %q, want %q", c.name, got, c.auth)
		}
		if c.key == "" && !strings.Contains(s.header.Get("Authorization"), "/eu-west-1/bedrock/") {
			t.Errorf("signed for the wrong region or service: %s", s.header.Get("Authorization"))
		}
		if s.path != "/model/eu.anthropic.claude-sonnet-5/converse" {
			t.Errorf("%s: path = %s", c.name, s.path)
		}
		b1, _ := json.Marshal(s.body)
		want := `{"inferenceConfig":{"maxTokens":8192},"messages":[{"content":[{"text":"ask"}],"role":"user"}],"system":[{"text":"sys"}]}`
		if string(b1) != want {
			t.Errorf("%s: body = %s\nwant %s", c.name, b1, want)
		}
	}
}

func TestBedrockLeavesTheReplyLimitOfOtherModels(t *testing.T) {
	s := newService(t)
	s.reply = converseReply("end_turn")
	b := &Bedrock{http: s.Client(), BedrockSettings: BedrockSettings{Region: "us-east-1", Model: "amazon.nova-pro-v1:0", APIKey: "k", BaseURL: s.URL}}
	if _, err := b.Complete(context.Background(), "", "ask"); err != nil {
		t.Fatal(err)
	}
	if s.body["inferenceConfig"] != nil {
		t.Errorf("sent %v", s.body["inferenceConfig"])
	}
}

// Every request can cost money and only talam counts them, so the SDK must
// not repeat one.
func TestBedrockFailsAfterOneRequest(t *testing.T) {
	awsEnv(t)
	for _, key := range []string{"k", ""} {
		for _, status := range []int{http.StatusTooManyRequests, http.StatusInternalServerError, http.StatusServiceUnavailable} {
			s := newService(t)
			s.status, s.reply = status, `{"message":"no"}`
			b := &Bedrock{http: s.Client(), BedrockSettings: BedrockSettings{Region: "us-east-1", Model: "m", APIKey: key, BaseURL: s.URL}}
			_, err := b.Complete(context.Background(), "", "ask")
			var u UnusableReply
			if err == nil || errors.As(err, &u) {
				t.Errorf("%d: err = %v", status, err)
			}
			if s.calls != 1 {
				t.Errorf("%d: %d requests, want 1", status, s.calls)
			}
		}
	}
}

func TestBedrockRepliesThatDidNotEndAreNotUsed(t *testing.T) {
	for _, stop := range []string{"max_tokens", "model_context_window_exceeded", "guardrail_intervened", "content_filtered", "something_new"} {
		s := newService(t)
		s.reply = converseReply(stop)
		b := &Bedrock{http: s.Client(), BedrockSettings: BedrockSettings{Region: "us-east-1", Model: "m", APIKey: "k", BaseURL: s.URL}}
		out, err := b.Complete(context.Background(), "", "ask")
		var u UnusableReply
		if out != "" || !errors.As(err, &u) {
			t.Errorf("%s: got %q, %v", stop, out, err)
		}
	}
}

func serviceAccountKey(t *testing.T, tokenURL string) string {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(map[string]string{
		"type": "service_account", "client_email": "talam@p.iam.gserviceaccount.com", "token_uri": tokenURL,
		"private_key": string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})),
	})
	return string(b)
}

func TestVertexUsesTheFormatOfTheModel(t *testing.T) {
	const claude = `{"content":[{"type":"text","text":"answer"}],"stop_reason":"end_turn"}`
	const openai = `{"choices":[{"message":{"content":"answer"},"finish_reason":"stop"}]}`
	for _, c := range []struct{ model, reply, path, sentModel string }{
		{"claude-sonnet-5", claude, "/v1/projects/p/locations/global/publishers/anthropic/models/claude-sonnet-5:rawPredict", ""},
		{"gemini-x", openai, "/v1/projects/p/locations/global/endpoints/openapi/chat/completions", "google/gemini-x"},
		{"meta/llama-x", openai, "/v1/projects/p/locations/global/endpoints/openapi/chat/completions", "meta/llama-x"},
	} {
		s := newService(t)
		s.reply = c.reply
		v := &Vertex{http: s.Client().Transport, VertexSettings: VertexSettings{Project: "p", Region: "global", Model: c.model, Key: serviceAccountKey(t, s.URL+"/token"), BaseURL: s.URL}}
		out, err := v.Complete(context.Background(), "sys", "ask")
		if err != nil || out != "answer" {
			t.Fatalf("%s: got %q, %v", c.model, out, err)
		}
		if s.path != c.path {
			t.Errorf("%s: path = %s, want %s", c.model, s.path, c.path)
		}
		if got := s.header.Get("Authorization"); got != "Bearer google-token" {
			t.Errorf("%s: Authorization = %q", c.model, got)
		}
		if got, _ := s.body["model"].(string); got != c.sentModel {
			t.Errorf("%s: model in the body = %q, want %q", c.model, got, c.sentModel)
		}
		if c.sentModel == "" && s.body["anthropic_version"] != "vertex-2023-10-16" {
			t.Errorf("%s: body = %v", c.model, s.body)
		}
	}
}

func TestVertexHosts(t *testing.T) {
	for region, want := range map[string]string{
		"global":      "https://aiplatform.googleapis.com/v1/projects/p/locations/global",
		"eu":          "https://aiplatform.eu.rep.googleapis.com/v1/projects/p/locations/eu",
		"us-central1": "https://us-central1-aiplatform.googleapis.com/v1/projects/p/locations/us-central1",
	} {
		if got := (&Vertex{VertexSettings: VertexSettings{Project: "p", Region: region}}).location(); got != want {
			t.Errorf("%s: %s, want %s", region, got, want)
		}
	}
}

// Other kinds of Google key files can name a URL or a file to read from.
func TestVertexAcceptsOnlyServiceAccountKeys(t *testing.T) {
	v := &Vertex{VertexSettings: VertexSettings{Project: "p", Region: "global", Model: "claude-x", Key: `{"type":"external_account","token_url":"http://x"}`}}
	if _, err := v.Complete(context.Background(), "", ""); err == nil || !strings.Contains(err.Error(), "google credentials") {
		t.Errorf("err = %v", err)
	}
}

func TestAnthropicAtAnotherAddress(t *testing.T) {
	s := newService(t)
	s.reply = `{"content":[{"type":"text","text":"answer"}],"stop_reason":"end_turn"}`
	a := &Anthropic{APIKey: "k", Model: "m", BaseURL: s.URL + "/anthropic/", Client: s.Client()}
	if out, err := a.Complete(context.Background(), "", ""); err != nil || out != "answer" {
		t.Fatalf("got %q, %v", out, err)
	}
	if s.path != "/anthropic/v1/messages" || s.header.Get("x-api-key") != "k" || s.body["model"] != "m" {
		t.Errorf("sent %s %v %v", s.path, s.header, s.body)
	}
}

func TestRedirectsAreNotFollowed(t *testing.T) {
	other := newService(t)
	first := httptest.NewServer(http.RedirectHandler(other.URL, http.StatusTemporaryRedirect))
	defer first.Close()
	a := NewAnthropic()
	a.APIKey, a.BaseURL, a.Client.Transport = "k", first.URL, other.Client().Transport
	o := &OpenAICompatible{BaseURL: first.URL, APIKey: "k", Model: "m", Client: other.Client()}
	for _, p := range []Provider{a, o} {
		if _, err := p.Complete(context.Background(), "", ""); err == nil || other.calls != 0 {
			t.Errorf("%s: err = %v, %d calls to the other host", p.Name(), err, other.calls)
		}
	}
}

func resolverFor(t *testing.T, spec map[string]any) *BindingResolver {
	t.Helper()
	core := fake.NewClientset(&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "ns", Name: "keys"},
		Data: map[string][]byte{"apiKey": []byte("one"), "bedrock": []byte("two\n")}})
	binding := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": gvrModelBinding.GroupVersion().String(), "kind": "ModelBinding",
		"metadata": map[string]any{"namespace": "ns", "name": "default"}, "spec": spec,
	}}
	dyn := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(),
		map[schema.GroupVersionResource]string{gvrModelBinding: "ModelBindingList"}, binding)
	return NewBindingResolver(dyn, core, "ns", "default", &Anthropic{Model: "fallback"}, slog.New(slog.NewTextHandler(io.Discard, nil)))
}

func TestBindingBuildsManagedProviders(t *testing.T) {
	t.Setenv("ANTHROPIC_API_KEY", "servers-own")
	t.Setenv("AWS_REGION", "")
	ref := func(key string) map[string]any { return map[string]any{"name": "keys", "key": key} }
	for _, c := range []struct {
		name string
		spec map[string]any
		want any // nil means refused
	}{
		{"bedrock, one of several keys", map[string]any{"provider": "amazon-bedrock", "model": "m", "region": "us-east-1", "apiKeySecretRef": ref("bedrock")},
			BedrockSettings{Region: "us-east-1", Model: "m", APIKey: "two"}},
		{"bedrock with a role", map[string]any{"provider": "amazon-bedrock", "model": "m", "region": "us-east-1"}, BedrockSettings{Region: "us-east-1", Model: "m"}},
		{"bedrock, misspelled key", map[string]any{"provider": "amazon-bedrock", "model": "m", "region": "us-east-1", "apiKeySecretRef": ref("bedrok")}, nil},
		{"bedrock without region", map[string]any{"provider": "amazon-bedrock", "model": "m"}, nil},
		{"bedrock without model", map[string]any{"provider": "amazon-bedrock", "region": "us-east-1"}, nil},
		{"region that changes the host", map[string]any{"provider": "google-vertex", "model": "m", "project": "p", "region": "evil.example/"}, nil},
		{"vertex, default region", map[string]any{"provider": "google-vertex", "model": "m", "project": "p"}, VertexSettings{Project: "p", Region: "global", Model: "m"}},
		{"vertex without project", map[string]any{"provider": "google-vertex", "model": "m"}, nil},
		{"anthropic elsewhere without its key", map[string]any{"provider": "anthropic", "baseURL": "https://x"}, nil},
	} {
		r := resolverFor(t, c.spec)
		r.refresh(context.Background())
		got := settingsOf(r.Current())
		if c.want == nil {
			if r.Current().Name() != "anthropic:fallback" {
				t.Errorf("%s: accepted as %s", c.name, r.Current().Name())
			}
		} else if got != c.want {
			t.Errorf("%s: got %+v, want %+v", c.name, got, c.want)
		}
	}
}

// A change makes talam ask again about failed incidents, which costs money, so
// a client that the provider made for itself must not look like one.
func TestUsedProviderIsNotAChange(t *testing.T) {
	s := newService(t)
	s.reply = converseReply("end_turn")
	r := resolverFor(t, map[string]any{"provider": "amazon-bedrock", "model": "m", "region": "us-east-1", "baseURL": s.URL, "apiKeySecretRef": map[string]any{"name": "keys"}})
	changes := 0
	r.OnChange = func() { changes++ }
	r.refresh(context.Background())
	first := r.Current()
	first.(*Bedrock).http = s.Client()
	if _, err := first.Complete(context.Background(), "", "ask"); err != nil {
		t.Fatal(err)
	}
	r.refresh(context.Background())
	if changes != 0 || r.Current() != first {
		t.Errorf("changes = %d, same provider kept = %v", changes, r.Current() == first)
	}
}
