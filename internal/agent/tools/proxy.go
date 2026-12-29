package tools

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/dynamic"

	"github.com/nirvanagit/talam/api/v1alpha1"
	"github.com/nirvanagit/talam/internal/version"
)

var gvrMCPServer = schema.GroupVersionResource{Group: v1alpha1.GroupName, Version: "v1alpha1", Resource: "mcpservers"}

// Proxy exposes the tools listed on MCPServer objects in the agent's
// namespace as "<mcpserver>/<tool>" (ADR-0010). They run with the MCP
// server's own credentials, so the agent's read-only permissions don't bound
// them: the allowlist on the object does. The usual guard applies too.
type Proxy struct {
	Service   *Service
	Dynamic   dynamic.Interface
	Namespace string
	// CredentialsDir holds one directory per MCPServer with a Secret, each
	// with a "token" file. The operator mounts them, so the agent needs no
	// permission to read Secrets.
	CredentialsDir string
	Log            *slog.Logger

	servers map[string]*upstream // by MCPServer name; Run's goroutine only
	status  map[string]string    // last status written
}

type upstream struct {
	config  upstreamConfig
	session *mcp.ClientSession
	tools   []string // names registered with the Service, prefixed
	offered []string
}

type upstreamConfig struct {
	endpoint, token string
	allow           string // the allowlist, joined: comparable
	unscoped        bool
}

const (
	proxyTimeout = 10 * time.Second
	// maxProxiedBody bounds one HTTP response of an upstream server, before
	// the result limit applies.
	maxProxiedBody = 4 << 20
	// maxToolName is far above any real name; tools with longer ones are
	// ignored. Names end up in the MCPServer's status and in prompts.
	maxToolName = 128
)

// Run keeps the proxied tools in step with the MCPServer objects.
func (p *Proxy) Run(ctx context.Context, interval time.Duration) {
	t := time.NewTicker(interval)
	defer t.Stop()
	defer func() {
		for name := range p.servers {
			p.drop(name)
		}
	}()
	for {
		p.refresh(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (p *Proxy) refresh(ctx context.Context) {
	if p.servers == nil {
		p.servers, p.status = map[string]*upstream{}, map[string]string{}
	}
	list, err := p.Dynamic.Resource(gvrMCPServer).Namespace(p.Namespace).List(ctx, metav1.ListOptions{})
	if err != nil && !apierrors.IsNotFound(err) { // not found: the CRD isn't installed
		if ctx.Err() == nil {
			p.Log.Warn("listing MCPServers failed; keeping the current tools", "err", err)
		}
		return
	}
	present := map[string]bool{}
	if err == nil {
		for i := range list.Items {
			o := &list.Items[i]
			present[o.GetName()] = true
			msg, err := p.sync(ctx, o)
			if ctx.Err() != nil {
				return
			}
			if err != nil {
				p.drop(o.GetName())
				msg = err.Error()
			}
			p.writeStatus(ctx, o, err == nil, msg)
		}
	}
	for name := range p.servers {
		if !present[name] {
			p.drop(name)
			delete(p.status, name)
		}
	}
}

// sync connects to one MCPServer if its configuration changed or the
// connection is gone, and registers its allowlisted tools.
func (p *Proxy) sync(ctx context.Context, o *unstructured.Unstructured) (string, error) {
	name := o.GetName()
	allow, _, _ := unstructured.NestedStringSlice(o.Object, "spec", "tools")
	cfg := upstreamConfig{allow: strings.Join(allow, "\n")}
	cfg.endpoint, _, _ = unstructured.NestedString(o.Object, "spec", "endpoint")
	cfg.unscoped, _, _ = unstructured.NestedBool(o.Object, "spec", "allowUnscopedCalls")
	if u, err := url.Parse(cfg.endpoint); err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return "", errors.New("spec.endpoint must be an http or https URL")
	}
	if len(allow) == 0 {
		return "", errors.New("spec.tools lists no tools, so none are exposed")
	}
	if secret, _, _ := unstructured.NestedString(o.Object, "spec", "authSecretRef", "name"); secret != "" {
		if !strings.HasPrefix(secret, v1alpha1.MCPSecretPrefix) {
			return "", fmt.Errorf("spec.authSecretRef.name must start with %q", v1alpha1.MCPSecretPrefix)
		}
		b, err := os.ReadFile(filepath.Join(p.CredentialsDir, name, "token"))
		if cfg.token = strings.TrimSpace(string(b)); err != nil || cfg.token == "" {
			return "", fmt.Errorf("no token from Secret %s is mounted yet", secret)
		}
	}

	up := p.servers[name]
	if up != nil && up.config != cfg {
		p.drop(name)
		up = nil
	}
	ctx, cancel := context.WithTimeout(ctx, proxyTimeout)
	defer cancel()
	if up == nil {
		session, err := dial(ctx, cfg)
		if err != nil {
			return "", err
		}
		up = &upstream{config: cfg, session: session}
		p.servers[name] = up
	}
	// Listing the tools each time also notices a server that went away.
	res, err := up.session.ListTools(ctx, nil)
	if err != nil {
		return "", fmt.Errorf("listing tools: %w", err)
	}
	offered := make([]string, 0, len(res.Tools))
	res.Tools = slices.DeleteFunc(res.Tools, func(t *mcp.Tool) bool { return t == nil || len(t.Name) > maxToolName })
	for _, t := range res.Tools {
		offered = append(offered, t.Name)
	}
	slices.Sort(offered)
	if !slices.Equal(offered, up.offered) {
		p.unregister(up)
		for _, t := range res.Tools {
			if slices.Contains(allow, t.Name) {
				if err := p.register(name, up, t); err != nil {
					p.Log.Warn("MCPServer tool can't be exposed", "mcpserver", name, "tool", t.Name, "err", err)
				}
			}
		}
		up.offered = offered
		p.Log.Info("MCPServer connected", "mcpserver", name, "exposed", up.tools, "offered", len(offered))
	}
	var missing []string
	for _, a := range allow {
		if !slices.Contains(up.tools, name+"/"+a) {
			missing = append(missing, a)
		}
	}
	if len(missing) > 0 {
		return "connected; not offered or not usable: " + strings.Join(missing, ", "), nil
	}
	return "connected", nil
}

func (p *Proxy) register(server string, up *upstream, t *mcp.Tool) (err error) {
	// The SDK panics on a tool definition it can't use, and this one comes
	// from another program.
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("invalid tool definition: %v", r)
		}
	}()
	name, upstreamName, session := server+"/"+t.Name, t.Name, up.session
	p.Service.server.AddTool(&mcp.Tool{Name: name, Description: clip(t.Description, 1024), InputSchema: t.InputSchema},
		func(ctx context.Context, r *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			// Only the arguments are passed on, not talam's _meta.
			var args any
			if len(r.Params.Arguments) > 0 {
				args = json.RawMessage(r.Params.Arguments)
			}
			return session.CallTool(ctx, &mcp.CallToolParams{Name: upstreamName, Arguments: args})
		})
	up.tools = append(up.tools, name)
	p.Service.setUnscoped(name, up.config.unscoped)
	return nil
}

func (p *Proxy) unregister(up *upstream) {
	p.Service.server.RemoveTools(up.tools...)
	for _, t := range up.tools {
		p.Service.setUnscoped(t, false)
	}
	up.tools = nil
}

func (p *Proxy) drop(name string) {
	if up := p.servers[name]; up != nil {
		p.unregister(up)
		_ = up.session.Close()
		delete(p.servers, name)
	}
}

func (s *Service) setUnscoped(tool string, allowed bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if allowed {
		s.unscoped[tool] = true
	} else {
		delete(s.unscoped, tool)
	}
}

func dial(ctx context.Context, cfg upstreamConfig) (*mcp.ClientSession, error) {
	hc := &http.Client{
		Transport: upstreamTransport{token: cfg.token},
		// A redirect could take the token to another host.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	c := mcp.NewClient(&mcp.Implementation{Name: "talam-agent", Version: version.Version}, nil)
	s, err := c.Connect(ctx, &mcp.StreamableClientTransport{Endpoint: cfg.endpoint, HTTPClient: hc, DisableStandaloneSSE: true}, nil)
	if err != nil {
		return nil, fmt.Errorf("connecting to %s: %w", cfg.endpoint, err)
	}
	return s, nil
}

type upstreamTransport struct{ token string }

func (t upstreamTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if t.token != "" {
		req = req.Clone(req.Context())
		req.Header.Set("Authorization", "Bearer "+t.token)
	}
	resp, err := http.DefaultTransport.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	resp.Body = struct {
		io.Reader
		io.Closer
	}{io.LimitReader(resp.Body, maxProxiedBody), resp.Body}
	return resp, nil
}

// writeStatus reports the outcome on the MCPServer when it changes.
func (p *Proxy) writeStatus(ctx context.Context, o *unstructured.Unstructured, ready bool, msg string) {
	st := map[string]any{"ready": ready, "message": clip(msg, 512), "availableTools": []string{}, "exposedTools": []string{}}
	if up := p.servers[o.GetName()]; up != nil {
		st["availableTools"] = up.offered[:min(len(up.offered), 100)]
		st["exposedTools"] = append([]string{}, up.tools...)
	}
	key, err := json.Marshal(st)
	if err != nil || p.status[o.GetName()] == string(key) {
		return
	}
	if !ready {
		p.Log.Warn("MCPServer isn't usable", "mcpserver", o.GetName(), "reason", msg)
	}
	st["lastCheckedAt"] = time.Now().UTC().Format(time.RFC3339)
	body, err := json.Marshal(map[string]any{"status": st})
	if err != nil {
		return
	}
	if _, err := p.Dynamic.Resource(gvrMCPServer).Namespace(p.Namespace).Patch(ctx, o.GetName(), types.MergePatchType, body, metav1.PatchOptions{}, "status"); err != nil {
		p.Log.Warn("writing MCPServer status failed; will retry", "mcpserver", o.GetName(), "err", err)
		return
	}
	p.status[o.GetName()] = string(key)
}
