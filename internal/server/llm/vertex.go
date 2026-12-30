package llm

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"golang.org/x/oauth2"
	"golang.org/x/oauth2/google"
)

// VertexSettings is what a ModelBinding says about Google Vertex AI.
type VertexSettings struct {
	Project string
	// Region is a Google Cloud region, "us", "eu" or "global".
	Region string
	// Model starts with "claude" for Anthropic's models. Others are named
	// publisher/model; without a publisher, Google's own.
	Model string
	// Key is a service account key in JSON. Empty means Google's default
	// credentials: on GKE, talam-server's service account.
	Key string
	// BaseURL replaces the region's public endpoint.
	BaseURL string
}

// Vertex calls models on Google Vertex AI: Claude in Anthropic's format, and
// Gemini and others through the endpoint that takes OpenAI's.
type Vertex struct {
	VertexSettings

	mu     sync.Mutex
	tokens oauth2.TokenSource // made by the first call, renews its token
	http   http.RoundTripper  // for tests; nil means the default
}

func (v *Vertex) Name() string { return "google-vertex:" + v.Model }

func (v *Vertex) settings() any { return v.VertexSettings }

func (v *Vertex) token() (string, error) {
	const scope = "https://www.googleapis.com/auth/cloud-platform"
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.tokens == nil {
		// Not the call's context: the token source outlives the call.
		ctx := context.WithValue(context.Background(), oauth2.HTTPClient, &http.Client{Transport: v.http, Timeout: 30 * time.Second})
		var creds *google.Credentials
		var err error
		if v.Key != "" {
			// Only this type: others can name a URL or a file to read from.
			creds, err = google.CredentialsFromJSONWithType(ctx, []byte(v.Key), google.ServiceAccount, scope)
		} else {
			creds, err = google.FindDefaultCredentials(ctx, scope)
		}
		if err != nil {
			return "", err
		}
		v.tokens = creds.TokenSource
	}
	t, err := v.tokens.Token()
	if err != nil {
		return "", err
	}
	return t.AccessToken, nil
}

func (v *Vertex) location() string {
	base := strings.TrimSuffix(v.BaseURL, "/")
	if base == "" {
		switch v.Region {
		case "global":
			base = "https://aiplatform.googleapis.com"
		case "us", "eu":
			base = "https://aiplatform." + v.Region + ".rep.googleapis.com"
		default:
			base = "https://" + v.Region + "-aiplatform.googleapis.com"
		}
	}
	return base + "/v1/projects/" + url.PathEscape(v.Project) + "/locations/" + url.PathEscape(v.Region)
}

func (v *Vertex) Complete(ctx context.Context, system, user string) (string, error) {
	token, err := v.token()
	if err != nil {
		return "", fmt.Errorf("google credentials: %w", shorten(err))
	}
	client := &http.Client{Transport: v.http, Timeout: 120 * time.Second}
	if !strings.HasPrefix(v.Model, "claude") {
		model := v.Model
		if !strings.Contains(model, "/") {
			model = "google/" + model
		}
		return (&OpenAICompatible{BaseURL: v.location() + "/endpoints/openapi", APIKey: token, Model: model, Client: client}).Complete(ctx, system, user)
	}
	payload := messagesPayload(system, user)
	payload["anthropic_version"] = "vertex-2023-10-16" // the model is in the URL
	return postMessages(ctx, client,
		v.location()+"/publishers/anthropic/models/"+url.PathEscape(v.Model)+":rawPredict",
		http.Header{"Authorization": {"Bearer " + token}}, payload, "google vertex")
}
