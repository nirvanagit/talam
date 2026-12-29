package tools

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"k8s.io/client-go/dynamic"

	pb "github.com/nirvanagit/talam/api/telltale/v1"
	"github.com/nirvanagit/talam/internal/telltale"
	"github.com/nirvanagit/talam/internal/version"
)

// Config is what the cluster's owner allows (TalamAgent.spec.tools) and the
// fixed limits from ADR-0010. Zero values take the defaults.
type Config struct {
	// Namespaces the tools may look in; empty means any namespace the
	// agent's findings are about.
	Namespaces []string
	// LLMFollowUps allows calls chosen by the server's LLM.
	LLMFollowUps bool
	// CallsPerMinute is the budget over any 60 seconds, for all sessions
	// together: reconnecting doesn't renew it.
	CallsPerMinute int // 60

	MaxConcurrent  int           // 4
	CallTimeout    time.Duration // 10s
	MaxResultBytes int           // 256 KiB
}

func (c Config) withDefaults() Config {
	if c.CallsPerMinute <= 0 {
		c.CallsPerMinute = 60
	}
	if c.MaxConcurrent <= 0 {
		c.MaxConcurrent = 4
	}
	if c.CallTimeout <= 0 {
		c.CallTimeout = 10 * time.Second
	}
	if c.MaxResultBytes <= 0 {
		c.MaxResultBytes = 256 << 10
	}
	return c
}

const (
	maxArgumentBytes = 16 << 10
	// MaxSessionRequests ends a session that sends more requests than any
	// honest server would within a stream's maximum age.
	MaxSessionRequests = 10_000
)

// Service answers the server's tool calls. One Service is shared by all
// sessions, so its limits hold across reconnects.
type Service struct {
	cfg    Config
	log    *slog.Logger
	server *mcp.Server
	now    func() time.Time

	mu       sync.Mutex
	findings map[string]bool // namespaces of the last findings report
	started  []time.Time     // calls admitted in the last minute
	inFlight int
	unscoped map[string]bool // proxied tools allowed without a namespace argument
}

// New builds the service with the built-in tools. Proxied tools are added by
// a Proxy.
func New(dyn dynamic.Interface, cfg Config, log *slog.Logger) *Service {
	s := &Service{cfg: cfg.withDefaults(), log: log, now: time.Now, findings: map[string]bool{}, unscoped: map[string]bool{}}
	s.server = mcp.NewServer(&mcp.Implementation{Name: "talam-agent", Version: version.Version}, nil)
	s.server.AddReceivingMiddleware(s.guard)
	addBuiltins(s.server, dyn)
	return s
}

// Serve answers one session until its stream ends.
func (s *Service) Serve(ctx context.Context, t mcp.Transport) error {
	session, err := s.server.Connect(ctx, t, nil)
	if err != nil {
		return err
	}
	defer session.Close()
	return session.Wait()
}

// SetFindings records which namespaces the latest findings report is about.
// Tools answer for those only.
func (s *Service) SetFindings(r *pb.FindingsReport) {
	set := map[string]bool{}
	for _, f := range r.GetFindings() {
		set[f.GetResource().GetNamespace()] = true
		for _, ref := range f.GetRelatedRefs() {
			set[ref.GetNamespace()] = true
		}
	}
	delete(set, "") // cluster-scoped, or a finding without a resource
	s.mu.Lock()
	s.findings = set
	s.mu.Unlock()
}

// call is one tools/call request as the server described it.
type call struct {
	tool       string
	args       string
	namespace  string // the namespace argument, "" if there is none
	incident   string
	namespaces []string
	origin     string
}

// guard wraps every request. Tool calls are checked, limited, trimmed and
// logged here; nothing reaches a tool any other way.
func (s *Service) guard(next mcp.MethodHandler) mcp.MethodHandler {
	return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
		r, ok := req.(*mcp.CallToolRequest)
		if !ok {
			if method == "tools/call" {
				return nil, errors.New("malformed tools/call request")
			}
			return next(ctx, method, req)
		}
		start := s.now()
		c, err := parseCall(r)
		if err == nil {
			err = s.allowed(c)
		}
		if err == nil {
			var release func()
			if release, err = s.admit(); err == nil {
				defer release()
			}
		}
		if err != nil {
			s.audit(c, start).Warn("tool call refused", "reason", err.Error())
			return errResult("refused by talam-agent: " + err.Error()), nil
		}

		cctx, cancel := context.WithTimeout(ctx, s.cfg.CallTimeout)
		defer cancel()
		res, err := next(cctx, method, req)
		if err == nil && ctx.Err() != nil {
			err = context.Cause(ctx)
		}
		out, _ := res.(*mcp.CallToolResult)
		switch {
		case ctx.Err() != nil:
			s.audit(c, start).Info("tool call cancelled")
			return nil, ctx.Err()
		case cctx.Err() != nil:
			out = errResult(fmt.Sprintf("the call passed talam-agent's %s deadline", s.cfg.CallTimeout))
		case err != nil:
			out = errResult(err.Error())
		case out == nil:
			out = errResult("the tool returned no result")
		}
		out, sent, total := limit(out, s.cfg.MaxResultBytes)
		s.audit(c, start).Info("tool call", "failed", out.IsError, "bytes", sent, "truncated", total > sent)
		return out, nil
	}
}

// audit starts the log line every call gets (ADR-0010). The values come from
// the server, so they are bounded; slog quotes them.
func (s *Service) audit(c call, start time.Time) *slog.Logger {
	return s.log.With("caller", "talam-server", "chosenBy", clip(c.origin, 16), "incident", clip(c.incident, 128),
		"incidentNamespaces", clip(strings.Join(c.namespaces, ","), 512), "tool", clip(c.tool, 256), "arguments", clip(c.args, 1024),
		"duration", s.now().Sub(start).Round(time.Millisecond))
}

func parseCall(r *mcp.CallToolRequest) (call, error) {
	c := call{tool: r.Params.Name, args: string(r.Params.Arguments)}
	c.incident, _ = r.Params.Meta[telltale.MetaIncident].(string)
	c.origin, _ = r.Params.Meta[telltale.MetaOrigin].(string)
	list, _ := r.Params.Meta[telltale.MetaNamespaces].([]any)
	for _, v := range list {
		if ns, ok := v.(string); ok && ns != "" {
			c.namespaces = append(c.namespaces, ns)
		}
	}
	if len(c.args) > maxArgumentBytes {
		return c, fmt.Errorf("the arguments are over %d bytes", maxArgumentBytes)
	}
	if c.args == "" {
		return c, nil
	}
	var args map[string]any
	d := json.NewDecoder(strings.NewReader(c.args))
	d.UseNumber() // large integers must survive the re-encoding below
	if err := d.Decode(&args); err != nil || args == nil || d.More() {
		return c, errors.New("the arguments aren't a JSON object")
	}
	// The tool must see the namespace that is checked here. Some parsers
	// ignore a key's case or take the first of two equal keys, so other
	// spellings are refused, and the tool gets what was parsed, not the
	// original text.
	for k := range args {
		if k != "namespace" && strings.EqualFold(k, "namespace") {
			return c, fmt.Errorf("the argument %q must be spelled \"namespace\"", k)
		}
	}
	clean, err := json.Marshal(args)
	if err != nil {
		return c, errors.New("the arguments can't be encoded")
	}
	r.Params.Arguments, c.args = clean, string(clean)
	if v, ok := args["namespace"]; ok {
		if c.namespace, ok = v.(string); !ok || c.namespace == "" {
			return c, errors.New("the namespace argument must be a non-empty string")
		}
	}
	return c, nil
}

// allowed applies the cluster's own rules to a call.
func (s *Service) allowed(c call) error {
	switch c.origin {
	case telltale.OriginCode:
	case telltale.OriginLLM:
		if !s.cfg.LLMFollowUps {
			return errors.New("this cluster doesn't allow calls chosen by the LLM (TalamAgent spec.tools.llmFollowUps)")
		}
	default:
		return errors.New("the call doesn't say who chose it")
	}
	if c.incident == "" {
		return errors.New("the call names no incident")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if c.namespace == "" {
		if !s.unscoped[c.tool] {
			return errors.New("the call has no namespace argument")
		}
		if len(s.cfg.Namespaces) > 0 {
			return errors.New("the call has no namespace argument, and TalamAgent spec.tools.namespaces is set")
		}
		// Such a tool can't be held to a namespace; its MCPServer accepted
		// that. The incident must still be about something this cluster
		// reported.
		if !slices.ContainsFunc(c.namespaces, func(ns string) bool { return s.findings[ns] }) {
			return errors.New("the incident's namespaces aren't in this cluster's last findings report")
		}
		return nil
	}
	if len(s.cfg.Namespaces) > 0 && !slices.Contains(s.cfg.Namespaces, c.namespace) {
		return fmt.Errorf("namespace %q is outside TalamAgent spec.tools.namespaces", clip(c.namespace, 64))
	}
	if !slices.Contains(c.namespaces, c.namespace) {
		return fmt.Errorf("namespace %q isn't one of the incident's", clip(c.namespace, 64))
	}
	if !s.findings[c.namespace] {
		return fmt.Errorf("namespace %q isn't in this cluster's last findings report", clip(c.namespace, 64))
	}
	return nil
}

// admit takes one slot of the concurrency limit and one call of the budget.
func (s *Service) admit() (release func(), err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	s.started = slices.DeleteFunc(s.started, func(t time.Time) bool { return now.Sub(t) >= time.Minute })
	if s.inFlight >= s.cfg.MaxConcurrent {
		return nil, fmt.Errorf("%d calls are already running", s.inFlight)
	}
	if len(s.started) >= s.cfg.CallsPerMinute {
		return nil, fmt.Errorf("the budget of %d calls a minute is used up", s.cfg.CallsPerMinute)
	}
	s.started = append(s.started, now)
	s.inFlight++
	return func() {
		s.mu.Lock()
		s.inFlight--
		s.mu.Unlock()
	}, nil
}

// limit returns a result holding text only, at most max bytes of it plus a
// marker that says what was cut. Images, links and metadata are dropped;
// structured content is used only if there is no text, which repeats it.
func limit(in *mcp.CallToolResult, max int) (out *mcp.CallToolResult, sent, total int) {
	var b strings.Builder
	dropped := 0
	for _, c := range in.Content {
		t, ok := c.(*mcp.TextContent)
		if !ok {
			dropped++
			continue
		}
		if b.Len() > 0 {
			b.WriteByte('\n')
		}
		b.WriteString(t.Text)
	}
	if b.Len() == 0 && in.StructuredContent != nil {
		if j, err := json.Marshal(in.StructuredContent); err == nil {
			b.Write(j)
		}
	}
	text := b.String()
	total = len(text)
	if total > max {
		text = clip(text, max)
	}
	sent = len(text)
	if sent < total {
		text += fmt.Sprintf("\n[truncated by talam-agent: %d of %d bytes]", sent, total)
	}
	if dropped > 0 {
		text += fmt.Sprintf("\n[talam-agent removed %d non-text parts]", dropped)
	}
	return &mcp.CallToolResult{IsError: in.IsError, Content: []mcp.Content{&mcp.TextContent{Text: text}}}, sent, total
}

// clip cuts s to at most n bytes without splitting a character.
func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}
