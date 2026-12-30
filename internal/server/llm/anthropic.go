package llm

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"
)

// maxOutputTokens limits one reply. Current models spend part of it on
// thinking, so it is far above what an explanation or a patch needs.
const maxOutputTokens = 8192

const anthropicURL = "https://api.anthropic.com"

// Anthropic calls the Anthropic Messages API, at Anthropic or at another
// address that serves it, such as Microsoft Foundry. Selected when
// ANTHROPIC_API_KEY is set.
type Anthropic struct {
	APIKey  string
	Model   string
	BaseURL string // without /v1/messages; empty means Anthropic
	Client  *http.Client
}

var errNoAPIKey = errors.New("no Anthropic API key; nothing was sent")

func NewAnthropic() *Anthropic {
	model := os.Getenv("TALAM_LLM_MODEL")
	if model == "" {
		model = "claude-sonnet-5"
	}
	return &Anthropic{
		APIKey: strings.TrimSpace(os.Getenv("ANTHROPIC_API_KEY")),
		Model:  model,
		Client: &http.Client{Timeout: 120 * time.Second},
	}
}

func (a *Anthropic) Name() string { return "anthropic:" + a.Model }

func (a *Anthropic) Complete(ctx context.Context, system, user string) (string, error) {
	if a.APIKey == "" {
		// The request would be refused, but the evidence would have left.
		return "", errNoAPIKey
	}
	payload := messagesPayload(system, user)
	payload["model"] = a.Model
	base := anthropicURL
	if a.BaseURL != "" {
		base = strings.TrimSuffix(a.BaseURL, "/")
	}
	header := http.Header{}
	header.Set("x-api-key", a.APIKey)
	header.Set("anthropic-version", "2023-06-01")
	return postMessages(ctx, a.Client, base+"/v1/messages", header, payload, "anthropic API")
}

func messagesPayload(system, user string) map[string]any {
	return map[string]any{
		"max_tokens": maxOutputTokens,
		"system":     system,
		"messages": []map[string]any{
			{"role": "user", "content": user},
		},
	}
}

// postMessages sends a request in the Messages API's format and returns the
// text of the reply. who names the service in errors.
func postMessages(ctx context.Context, client *http.Client, url string, header http.Header, payload map[string]any, who string) (string, error) {
	body, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	req.Header = header
	req.Header.Set("Content-Type", "application/json")

	resp, err := doOnce(client, req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return "", err
	}
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("%s %s: %s", who, resp.Status, truncate(string(raw), 500))
	}
	var parsed struct {
		Content []struct {
			Type string `json:"type"`
			Text string `json:"text"`
		} `json:"content"`
		StopReason string `json:"stop_reason"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return "", unusable("the reply is not valid JSON: %w", err)
	}
	// A reply that was cut off can read like a complete one, so it is never
	// used.
	switch parsed.StopReason {
	case "max_tokens", "model_context_window_exceeded":
		return "", unusable("the reply was cut off (stop_reason %q)", parsed.StopReason)
	case "refusal":
		return "", unusable("the model declined to answer (stop_reason %q)", parsed.StopReason)
	}
	var out string
	for _, c := range parsed.Content {
		if c.Type == "text" {
			out += c.Text
		}
	}
	return out, nil
}

// doOnce sends req without following a redirect, which would send the key and
// the evidence to another host, in a request that isn't counted. The setting
// isn't kept in a provider's client: with a function in it, no two providers
// are equal (BindingResolver.set).
func doOnce(client *http.Client, req *http.Request) (*http.Response, error) {
	c := *client
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return c.Do(req)
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}
