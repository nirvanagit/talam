package alerts

import (
	"bufio"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"log/slog"
	"mime"
	"mime/quotedprintable"
	"net"
	"net/http"
	"net/http/httptest"
	"net/mail"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// receiver is an HTTPS server that remembers what it got.
type receiver struct {
	*httptest.Server
	mu     sync.Mutex
	bodies []string
	heads  []http.Header
	status int
	header map[string]string
	reply  string
}

func newReceiver(t *testing.T) *receiver {
	r := &receiver{status: http.StatusOK}
	r.Server = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		raw, _ := io.ReadAll(req.Body)
		r.mu.Lock()
		defer r.mu.Unlock()
		r.bodies, r.heads = append(r.bodies, string(raw)), append(r.heads, req.Header)
		for k, v := range r.header {
			w.Header().Set(k, v)
		}
		w.WriteHeader(r.status)
		_, _ = io.WriteString(w, r.reply)
	}))
	r.Config.ErrorLog = slog.NewLogLogger(slog.DiscardHandler, 0)
	r.StartTLS()
	t.Cleanup(r.Close)
	return r
}

func caOf(s *httptest.Server) string {
	return "ca: |\n  " + strings.ReplaceAll(strings.TrimSpace(string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.Certificate().Raw}))), "\n", "\n  ") + "\n"
}

func (r *receiver) last(t *testing.T) map[string]any {
	t.Helper()
	var v map[string]any
	if err := json.Unmarshal([]byte(r.bodies[len(r.bodies)-1]), &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func testItem() Item {
	return Item{Alert: incident("web"), ID: "0123", OpenedAt: t0}
}

func send(t *testing.T, config string, items ...Item) error {
	t.Helper()
	return newSender(mustParse(t, config), "https://talam.example.com/").send(context.Background(), Message{Items: items})
}

func TestWebhookIsSignedAndRepeatsHaveTheSameID(t *testing.T) {
	r := newReceiver(t)
	key := []byte("0123456789abcdef0123456789abcdef")
	config := "type: webhook\nurl: " + r.URL + "\nsecret: whsec_" + base64.StdEncoding.EncodeToString(key) + "\n" + caOf(r.Server)
	for range 2 {
		if err := send(t, config, testItem()); err != nil {
			t.Fatal(err)
		}
	}
	h := r.heads[0]
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(h.Get("webhook-id") + "." + h.Get("webhook-timestamp") + "." + r.bodies[0]))
	if want := "v1," + base64.StdEncoding.EncodeToString(mac.Sum(nil)); h.Get("webhook-signature") != want {
		t.Errorf("signature %q, want %q", h.Get("webhook-signature"), want)
	}
	if h.Get("webhook-id") != r.heads[1].Get("webhook-id") {
		t.Error("a repeated message has another ID")
	}
	a := r.last(t)["data"].(map[string]any)["alerts"].([]any)[0].(map[string]any)
	if a["status"] != "open" || a["cluster"] != "prod" || a["url"] != "https://talam.example.com/#incident=web" || a["key"] != nil {
		t.Errorf("alert = %v", a)
	}
}

func TestHideNames(t *testing.T) {
	r := newReceiver(t)
	it := testItem()
	it.Cluster, it.Resource, it.Title, it.Targets, it.Rule = "secret-cluster", "secret-res", "secret-title", []string{"secret-host"}, "policy/secret-policy"
	for _, config := range []string{"type: webhook\n", "type: slack\n", "type: pagerduty\nroutingKey: 0123456789abcdef0123456789abcdef\n"} {
		if err := send(t, config+"hideNames: true\nurl: "+r.URL+"\n"+caOf(r.Server), it); err != nil {
			t.Fatal(err)
		}
		if body := r.bodies[len(r.bodies)-1]; strings.Contains(body, "secret") || !strings.Contains(body, "an incident") {
			t.Errorf("%s: %s", config, body)
		}
	}
	c := mustParse(t, "type: email\nserver: m:587\nfrom: a@b.c\nto: [a@b.c]\nhideNames: true\n")
	if msg := string(newSender(c, "").(email).message(Message{Items: []Item{it}}, t0)); strings.Contains(msg, "secret") {
		t.Error(msg)
	}
}

func TestSlackTextCannotBeSteeredByNames(t *testing.T) {
	it := testItem()
	it.Title, it.Targets = "<!channel> & <https://evil.example|click>", []string{Clean("evil.example`<!here>")}
	text := slack{}.text(Message{Items: []Item{it}})
	if strings.Contains(text, "<!channel>") || strings.Contains(text, "<!here>") || strings.Contains(text, "<https://evil") || strings.Count(text, "`") != 2 {
		t.Error(text)
	}
	many := make([]Item, 50)
	for i := range many {
		many[i] = it
	}
	if text := (slack{}).text(Message{Items: many}); !strings.Contains(text, "50 new") || !strings.Contains(text, "and 30 more") {
		t.Error(text)
	}
}

func TestPagerDutyOpensAndCloses(t *testing.T) {
	r := newReceiver(t)
	r.status = http.StatusAccepted
	config := "type: pagerduty\nroutingKey: 0123456789abcdef0123456789abcdef\nurl: " + r.URL + "\n" + caOf(r.Server)
	it := testItem()
	if err := send(t, config, it); err != nil {
		t.Fatal(err)
	}
	open := r.last(t)
	p := open["payload"].(map[string]any)
	if open["event_action"] != "trigger" || p["severity"] != "critical" || p["source"] != "prod" || p["summary"] == "" {
		t.Errorf("trigger = %v", open)
	}
	it.ResolvedAt = t0.Add(time.Hour)
	if err := send(t, config, it); err != nil {
		t.Fatal(err)
	}
	if end := r.last(t); end["event_action"] != "resolve" || end["dedup_key"] != open["dedup_key"] {
		t.Errorf("resolve = %v", end)
	}
}

func TestFailuresSayWhyWithoutTheAddress(t *testing.T) {
	r := newReceiver(t)
	config := "type: slack\nurl: " + r.URL + "/services/s3cret\n"
	check := func(name, config, want string, refused bool, wait time.Duration) {
		t.Helper()
		f, ok := send(t, config, testItem()).(failure)
		if !ok || !strings.Contains(f.why, want) || strings.Contains(f.why, "s3cret") || f.refused != refused || f.wait != wait {
			t.Errorf("%s: %+v, want %q", name, f, want)
		}
	}
	check("unknown certificate", config, "certificate", false, 0)
	config += caOf(r.Server)
	r.status, r.reply = 404, "no_service\n"
	check("refused", config, "404 Not Found: no_service", true, 0)
	r.reply = "The requested URL /services/s3cret was not found"
	check("an error page", config, "404 Not Found", true, 0)
	r.status, r.header, r.reply = 429, map[string]string{"Retry-After": "90"}, ""
	check("rate limited", config, "429", false, 90*time.Second)
	r.status, r.header = 500, nil
	check("broken", config, "500", false, 0)
	n := len(r.bodies)
	r.status, r.header = 307, map[string]string{"Location": r.URL + "/elsewhere"}
	check("redirect", config, "307", true, 0)
	if len(r.bodies) != n+1 {
		t.Error("followed a redirect")
	}
	r.Close()
	check("down", config, "no answer", false, 0)
}

// mailServer accepts one connection and returns the commands and the message.
func mailServer(t *testing.T, cert *tls.Config, starttls bool) (addr string, got func() string) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	out := make(chan string, 1)
	go func() {
		conn, err := l.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		var log strings.Builder
		defer func() { out <- log.String() }()
		say := func(s string) { _, _ = io.WriteString(conn, s+"\r\n") }
		in := bufio.NewReader(conn)
		say("220 hi")
		for data := false; ; {
			line, err := in.ReadString('\n')
			if err != nil {
				return
			}
			log.WriteString(line)
			switch cmd := strings.ToUpper(strings.TrimSpace(line)); {
			case data:
				if cmd == "." {
					data = false
					say("250 ok")
				}
			case strings.HasPrefix(cmd, "EHLO") && starttls:
				say("250-x\r\n250 STARTTLS")
			case strings.HasPrefix(cmd, "EHLO"):
				say("250-x\r\n250 AUTH PLAIN")
			case cmd == "STARTTLS":
				say("220 go")
				tc := tls.Server(conn, cert)
				conn, in, starttls = tc, bufio.NewReader(tc), false
			case strings.HasPrefix(cmd, "AUTH"):
				say("235 ok")
			case cmd == "DATA":
				data = true
				say("354 go")
			case strings.HasPrefix(cmd, "RCPT TO:<NOBODY"):
				say("550 no such user")
			case strings.HasPrefix(cmd, "RCPT TO:<FULL"):
				say("452 mailbox full")
			case cmd == "QUIT":
				say("221 bye")
				return
			default:
				say("250 ok")
			}
		}
	}()
	return l.Addr().String(), func() string { return <-out }
}

func TestEmail(t *testing.T) {
	r := newReceiver(t) // for its certificate, valid for 127.0.0.1
	config := func(addr, to string) string {
		return "type: email\nserver: " + addr + "\nusername: me\npassword: s3cret\nfrom: Talam <talam@example.com>\nto: [" + to + "]\n" + caOf(r.Server)
	}
	addr, got := mailServer(t, r.TLS, true)
	it := testItem()
	it.Title, it.Targets = "Wörkload is odd", []string{"evil.example.com"}
	if err := send(t, config(addr, "ops@example.com"), it); err != nil {
		t.Fatal(err)
	}
	log := got()
	before, _, _ := strings.Cut(log, "STARTTLS")
	if strings.Contains(before, "AUTH") || !strings.Contains(log, "RCPT TO:<ops@example.com>") {
		t.Fatalf("session:\n%s", log)
	}
	_, raw, _ := strings.Cut(log, "DATA\r\n")
	raw, _, _ = strings.Cut(raw, "\r\n.\r\n")
	msg, err := mail.ReadMessage(strings.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	subject, _ := new(mime.WordDecoder).DecodeHeader(msg.Header.Get("Subject"))
	body, _ := io.ReadAll(quotedprintable.NewReader(msg.Body))
	if subject != "[critical] Wörkload is odd" || !strings.Contains(string(body), "evil[.]example[.]com") {
		t.Errorf("subject %q, body:\n%s", subject, body)
	}

	addr, got = mailServer(t, r.TLS, false)
	if err := send(t, config(addr, "ops@example.com"), it); err == nil || !strings.Contains(err.Error(), "STARTTLS") {
		t.Errorf("without encryption: %v", err)
	}
	if log := got(); strings.Contains(log, "AUTH") || strings.Contains(log, "MAIL") {
		t.Errorf("sent without encryption:\n%s", log)
	}
	addr, _ = mailServer(t, r.TLS, true)
	if f, _ := send(t, config(addr, "nobody@example.com"), it).(failure); !f.refused || !strings.Contains(f.why, "entry 1 of to") {
		t.Errorf("unknown recipient: %+v", f)
	}
}

func TestOneWrongRecipientDoesNotStopTheOthers(t *testing.T) {
	r := newReceiver(t)
	for _, bad := range []string{"nobody", "full"} {
		addr, got := mailServer(t, r.TLS, true)
		err := send(t, "type: email\nserver: "+addr+"\nfrom: a@b.c\nto: ["+bad+"@example.com, ops@example.com]\n"+caOf(r.Server), testItem())
		if f, _ := err.(failure); !f.delivered || !strings.Contains(f.why, "entry 1 of to") || !strings.Contains(got(), "DATA") {
			t.Errorf("%s: %+v", bad, err)
		}
	}
}

func TestSlackSummaryNamesWhatIsNew(t *testing.T) {
	var m Message
	for range 30 {
		it := testItem()
		it.ResolvedAt = t0
		m.Items = append(m.Items, it)
	}
	it := testItem()
	it.Title = "the new one"
	m.Items, m.Daily = append(m.Items, it), true
	if text := (slack{}).text(m); !strings.Contains(text, "the new one") {
		t.Error(text)
	}
}

func TestPagerDutyExplainsWithoutTheKey(t *testing.T) {
	explain := pagerDutyReply("s3cret")
	if got := explain([]byte(`{"status":"invalid event","message":"Event object is invalid","errors":["'payload.source' is missing"]}`)); got != "Event object is invalid; 'payload.source' is missing" {
		t.Errorf("%q", got)
	}
	for _, reply := range []string{`{"message":"bad key s3cret"}`, `<html>s3cret</html>`, `{"message":""}`} {
		if got := explain([]byte(reply)); got != "" {
			t.Errorf("%s: %q", reply, got)
		}
	}
}

type memory struct {
	mu sync.Mutex
	st State
}

func (m *memory) UpdateAlerts(f func(State) bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	f(m.st)
}

func TestNotifier(t *testing.T) {
	r := newReceiver(t)
	dir := t.TempDir()
	write := func(name, s string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	store := &memory{st: State{}}
	open := []Alert{incident("a"), incident("b")}
	n := &Notifier{Dir: dir, Store: store, Log: slog.New(slog.DiscardHandler),
		Snapshot: func(time.Time) Snapshot { return Snapshot{Open: open, Resolved: func(Alert) bool { return true }} }}
	round := func() { n.Round(context.Background(), time.Now().UTC()) }
	round()
	if len(store.st) != 0 {
		t.Fatal("state without destinations")
	}
	r.status = 500
	write("team", "type: webhook\nurl: "+r.URL+"\n"+caOf(r.Server))
	write("typo", "type: slak\n")
	round()
	round()
	if len(r.bodies) != 1 || store.st["typo"].Error == "" || !strings.Contains(store.st["team"].Error, "500") {
		t.Fatalf("%d requests, state %+v", len(r.bodies), store.st)
	}
	// Changed settings are tried at once.
	r.status = 200
	write("team", "type: webhook\nurl: "+r.URL+"/v2\n"+caOf(r.Server))
	round()
	round()
	if len(r.bodies) != 2 || store.st["team"].Error != "" {
		t.Fatalf("%d requests, state %+v", len(r.bodies), store.st["team"])
	}
	st := n.Status(func(c string) bool { return c == "prod" })
	if len(st) != 2 || st[0].Name != "team" || st[0].LastSentAt == nil || st[0].Waiting != 0 || !st[1].Refused {
		t.Errorf("status = %+v", st)
	}
	// A broken edit keeps what was delivered; removing the file doesn't.
	write("team", "type: webhook\n")
	round()
	write("team", "type: webhook\nurl: "+r.URL+"/v2\n"+caOf(r.Server))
	round()
	if len(r.bodies) != 2 {
		t.Error("everything was sent again after a broken edit")
	}
	if err := Test(context.Background(), dir, "team", ""); err != nil || !strings.Contains(r.bodies[2], "Nothing is wrong") {
		t.Errorf("test alert: %v", err)
	}
	_ = os.Remove(filepath.Join(dir, "team"))
	round()
	if store.st["team"] != nil {
		t.Error("the removed destination's state is still there")
	}
}
