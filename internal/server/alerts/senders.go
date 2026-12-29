package alerts

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// failure is why a destination didn't take a message. Its text is shown in
// the console and logged, so it never holds an address or a key.
type failure struct {
	why string
	// refused: it answered, and said no to this message. Others may do.
	refused bool
	// delivered: someone got it, but not everyone.
	delivered bool
	// wait is how long the destination asked to be left alone.
	wait time.Duration
}

func (f failure) Error() string { return f.why }

type sender interface {
	send(ctx context.Context, m Message) error
}

// sizeOf is how many alerts one message to such a destination may carry.
func sizeOf(t Type) int {
	switch t {
	case TypePagerDuty:
		return 1 // each has a life of its own there
	case TypeSlack:
		return maxLines // every alert is named
	}
	return 50
}

func newSender(c Config, consoleURL string) sender {
	v := view{hide: c.HideNames, console: strings.TrimRight(consoleURL, "/")}
	if c.Type == TypeEmail {
		return email{c, v}
	}
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.DisableKeepAlives = true // one message now and then
	t.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: c.roots}
	p := poster{url: c.URL, client: &http.Client{Transport: t,
		// A redirect would send the alert to an address nobody configured.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
	switch c.Type {
	case TypeSlack:
		p.explain = slackReply
		return slack{p, v}
	case TypePagerDuty:
		p.explain = pagerDutyReply(c.RoutingKey)
		return pagerDuty{p, v, c.RoutingKey}
	default:
		return webhook{p, v, c.signingKey}
	}
}

// view is what a destination may see of an alert.
type view struct {
	hide    bool
	console string
}

func (v view) of(it Item) Item {
	if v.hide {
		it.Title, it.Cluster, it.Resource, it.Targets = it.PlainTitle, "", "", nil
		if strings.HasPrefix(it.Rule, "policy/") {
			it.Rule = "policy" // whoever wrote the policy named it
		}
	}
	return it
}

func (v view) link(it Item) string {
	if v.console == "" {
		return ""
	}
	return v.console + "/" + it.Path
}

type poster struct {
	url    string
	client *http.Client
	// explain finds the reason in a refusal, if the format is known. Other
	// text isn't shown: an error page often repeats the address.
	explain func(reply []byte) string
}

var slackCode = regexp.MustCompile(`^[a-z_]{1,50}$`)

func slackReply(reply []byte) string {
	if s := strings.TrimSpace(string(reply)); slackCode.MatchString(s) {
		return s
	}
	return ""
}

func pagerDutyReply(key string) func([]byte) string {
	return func(reply []byte) string {
		var r struct {
			Message string   `json:"message"`
			Errors  []string `json:"errors"`
		}
		_ = json.Unmarshal(reply, &r)
		s := strings.Join(append([]string{r.Message}, r.Errors...), "; ")
		if strings.Contains(s, key) {
			return ""
		}
		return strings.Trim(Clean(s), "; ")
	}
}

func (p poster) post(ctx context.Context, body any, header func(raw []byte) http.Header) error {
	raw, err := json.Marshal(body)
	if err != nil {
		return failure{why: "building the message failed", refused: true}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.url, bytes.NewReader(raw))
	if err != nil {
		return failure{why: "the address isn't valid", refused: true}
	}
	if header != nil {
		req.Header = header(raw)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "talam")
	resp, err := p.client.Do(req)
	if err != nil {
		return failure{why: "no answer: " + reason(err)}
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 == 2 {
		return nil
	}
	f := failure{why: "it answered " + strconv.Itoa(resp.StatusCode)}
	if text := http.StatusText(resp.StatusCode); text != "" {
		f.why += " " + text
	}
	if p.explain != nil {
		reply, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		if s := p.explain(reply); s != "" {
			f.why += ": " + s
		}
	}
	switch s := resp.StatusCode; {
	case s == http.StatusTooManyRequests, s == http.StatusServiceUnavailable:
		if n, err := strconv.Atoi(resp.Header.Get("Retry-After")); err == nil && n > 0 {
			f.wait = time.Duration(min(n, 86400)) * time.Second
		}
	case s < 500 && s != http.StatusRequestTimeout:
		f.refused = true
	}
	return f
}

// reason drops the address from err: a Slack address is a credential.
func reason(err error) string {
	if errors.Is(err, context.DeadlineExceeded) {
		return "timed out"
	}
	var u *url.Error
	if errors.As(err, &u) {
		err = u.Err
	}
	return Clean(err.Error())
}

// --- Webhook ----------------------------------------------------------------

type webhook struct {
	poster
	view
	key []byte
}

type wireAlert struct {
	ID         string     `json:"id"`
	Status     string     `json:"status"` // "open" or "resolved"
	Kind       Kind       `json:"kind"`
	Severity   string     `json:"severity"`
	Title      string     `json:"title"`
	Cluster    string     `json:"cluster,omitempty"`
	Resource   string     `json:"resource,omitempty"`
	Rule       string     `json:"rule"`
	Targets    []string   `json:"targets,omitempty"`
	OpenedAt   time.Time  `json:"openedAt"`
	ResolvedAt *time.Time `json:"resolvedAt,omitempty"`
	URL        string     `json:"url,omitempty"`
}

func (v view) wire(items []Item) []wireAlert {
	out := make([]wireAlert, 0, len(items))
	for _, it := range items {
		it = v.of(it)
		w := wireAlert{ID: it.ID, Status: "open", Kind: it.Kind, Severity: it.Severity, Title: it.Title, Cluster: it.Cluster,
			Resource: it.Resource, Rule: it.Rule, Targets: it.Targets, OpenedAt: it.OpenedAt, URL: v.link(it)}
		if !it.ResolvedAt.IsZero() {
			w.Status, w.ResolvedAt = "resolved", new(it.ResolvedAt)
		}
		out = append(out, w)
	}
	return out
}

// send follows Standard Webhooks (https://www.standardwebhooks.com). The ID
// comes from the content, so a repeated message has the same one.
func (w webhook) send(ctx context.Context, m Message) error {
	var newest time.Time
	for _, it := range append(m.Items[:len(m.Items):len(m.Items)], m.StillOpen...) {
		for _, t := range []time.Time{it.OpenedAt, it.ResolvedAt} {
			if t.After(newest) {
				newest = t
			}
		}
	}
	type data struct {
		Alerts    []wireAlert `json:"alerts"`
		StillOpen []wireAlert `json:"stillOpen,omitempty"`
	}
	kind := "talam.alerts"
	if m.Daily {
		kind, newest = "talam.summary", time.Now().UTC().Truncate(24*time.Hour)
	}
	return w.post(ctx, map[string]any{
		"type": kind, "timestamp": newest, "data": data{w.wire(m.Items), w.wire(m.StillOpen)},
	}, func(raw []byte) http.Header {
		sum := sha256.Sum256(raw)
		id, at := "msg_"+hex.EncodeToString(sum[:16]), strconv.FormatInt(time.Now().Unix(), 10)
		h := http.Header{}
		h.Set("webhook-id", id)
		h.Set("webhook-timestamp", at)
		if w.key != nil {
			mac := hmac.New(sha256.New, w.key)
			fmt.Fprintf(mac, "%s.%s.%s", id, at, raw)
			h.Set("webhook-signature", "v1,"+base64.StdEncoding.EncodeToString(mac.Sum(nil)))
		}
		return h
	})
}

// --- Slack ------------------------------------------------------------------

type slack struct {
	poster
	view
}

var slackEscape = strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;")

// maxLines is how many alerts of a list a Slack message names. Only a daily
// summary can have more.
const maxLines = 20

func (s slack) send(ctx context.Context, m Message) error {
	return s.post(ctx, map[string]any{"text": s.text(m), "unfurl_links": false, "unfurl_media": false}, nil)
}

func (s slack) text(m Message) string {
	var b strings.Builder
	if m.Daily || len(m.Items) > 1 {
		fmt.Fprintf(&b, "*talam: %s*\n", headline(m))
	}
	list := func(items []Item) {
		for i, it := range items {
			if i == maxLines {
				fmt.Fprintf(&b, "…and %d more\n", len(items)-i)
				break
			}
			it = s.of(it)
			icon, state := ":large_blue_circle:", strings.ToUpper(it.Severity[:1])+it.Severity[1:]
			switch {
			case !it.ResolvedAt.IsZero():
				icon, state = ":white_check_mark:", "Resolved"
			case it.Severity == Critical:
				icon = ":red_circle:"
			case it.Severity == Warning:
				icon = ":large_orange_circle:"
			}
			fmt.Fprintf(&b, "%s *%s:* %s\n", icon, state, slackEscape.Replace(it.Title))
			for _, t := range it.Targets {
				fmt.Fprintf(&b, "      `%s`\n", slackEscape.Replace(t)) // in code, so it isn't made a link
			}
			// Shown in each reader's own time zone.
			fmt.Fprintf(&b, "      Since <!date^%d^{date_short_pretty} {time}|%s>", it.OpenedAt.Unix(), it.OpenedAt.Format("2006-01-02 15:04 UTC"))
			if link := s.link(it); link != "" {
				fmt.Fprintf(&b, " · <%s|Open in talam>", slackEscape.Replace(link))
			}
			b.WriteString("\n")
		}
	}
	list(m.Items)
	if len(m.StillOpen) > 0 {
		b.WriteString("*Still open*\n")
		list(m.StillOpen)
	}
	return b.String()
}

// headline counts what m says.
func headline(m Message) string {
	fresh, resolved := 0, 0
	for _, it := range m.Items {
		if it.ResolvedAt.IsZero() {
			fresh++
		} else {
			resolved++
		}
	}
	var parts []string
	for _, p := range []struct {
		n    int
		what string
	}{{fresh, "new"}, {resolved, "resolved"}, {len(m.StillOpen), "still open"}} {
		if p.n > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", p.n, p.what))
		}
	}
	return strings.Join(parts, ", ")
}

// --- PagerDuty --------------------------------------------------------------

type pagerDuty struct {
	poster
	view
	key string
}

func (p pagerDuty) send(ctx context.Context, m Message) error {
	for _, it := range m.Items {
		it = p.of(it)
		ev := map[string]any{"routing_key": p.key, "dedup_key": "talam-" + it.ID, "event_action": "trigger"}
		if !it.ResolvedAt.IsZero() {
			ev["event_action"] = "resolve"
		} else {
			payload := map[string]any{
				"summary": it.Title, "source": "talam", "severity": it.Severity,
				"timestamp": it.OpenedAt.Format(time.RFC3339), "class": it.Rule,
				"custom_details": p.wire([]Item{it})[0],
			}
			if it.Cluster != "" {
				payload["source"], payload["group"] = it.Cluster, it.Cluster
			}
			if it.Resource != "" {
				payload["component"] = it.Resource
			}
			ev["payload"], ev["client"] = payload, "talam"
			if link := p.link(it); link != "" {
				ev["client_url"] = link
			}
		}
		if err := p.post(ctx, ev, nil); err != nil {
			return err
		}
	}
	return nil
}
