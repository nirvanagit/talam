package threatfox

import (
	"archive/zip"
	"bytes"
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nirvanagit/talam/internal/schedule"
)

// header is the columns of the current download.
const header = `################################################################
# ThreatFox IOCs: CSV export                                   #
################################################################
#
# "first_seen_utc","ioc_id","ioc_value","ioc_type","threat_type","fk_malware","malware_alias","malware_printable","last_seen_utc","confidence_level","is_compromised","reference","tags","anonymous","reporter"
`

func row(id int, value, kind string, confidence int, compromised string) string {
	return fmt.Sprintf(`"2026-12-01 10:00:00", "%d", "%s", "%s", "botnet_cc", "win.x", "None", "Bad ""Bot""", "", "%d", "%s", "None", "a,b", "0", "someone"`+"\n", id, value, kind, confidence, compromised)
}

func zipped(t *testing.T, name, content string) []byte {
	t.Helper()
	var b bytes.Buffer
	zw := zip.NewWriter(&b)
	w, err := zw.Create(name)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.WriteString(w, content)
	_ = zw.Close()
	return b.Bytes()
}

func TestLookup(t *testing.T) {
	list, err := parseZip(zipped(t, "full.csv", header+
		row(1, "203.0.113.7:443", "ip:port", 100, "False")+
		row(2, "C2.Example.", "domain", 50, "False")+
		row(3, "https://c3.example/x", "url", 100, "False")+
		row(4, strings.Repeat("a", 64), "sha256_hash", 100, "False")+
		row(5, "shop.example", "domain", 100, "True")+
		row(6, "shop.example", "domain", 80, "False")+
		row(7, "203.0.113.8:80", "ip:port", 90, "")+
		row(8, "[2001:db8::1]:8443", "ip:port", 90, "")+
		"# Number of entries: 8\n"))
	if err != nil {
		t.Fatal(err)
	}
	if list.Len() != 5 {
		t.Errorf("listed %d", list.Len())
	}
	for target, id := range map[string]int{
		"203.0.113.7:443": 1, "[::ffff:203.0.113.7]:443": 1, "203.0.113.7:80": 0, "203.0.113.7": 0,
		"c2.example": 2, "C2.EXAMPLE.": 2, "c2.example:8443": 2, "x.c2.example": 0, "example": 0, "c3.example": 0,
		"shop.example": 5, // the surest report
		"203.0.113.8":  7, "203.0.113.8:80": 7, "[2001:db8::1]:8443": 8, "": 0, "unknown": 0, ":": 0, "[": 0,
	} {
		got, ok := list.Lookup(target)
		if ok != (id != 0) || got.ID != id {
			t.Errorf("%q: %+v %t", target, got, ok)
		}
	}
	got, _ := list.Lookup("203.0.113.7:443")
	if got != (Threat{ID: 1, Use: "botnet_cc", Malware: `Bad "Bot"`, Confidence: 100, Listed: "2026-12-01"}) {
		t.Errorf("%+v", got)
	}
	if got, _ := list.Lookup("shop.example"); !got.Compromised {
		t.Errorf("one report says it was taken over: %+v", got)
	}
	if _, ok := (*List)(nil).Lookup("c2.example"); ok || (*List)(nil).Len() != 0 {
		t.Error("no list lists something")
	}
}

func TestBadLists(t *testing.T) {
	ip, name := row(1, "203.0.113.7:443", "ip:port", 100, "False"), row(2, "c2.example", "domain", 100, "False")
	good := zipped(t, "full.csv", header+ip+name)
	if _, err := parseZip(good); err != nil {
		t.Fatal(err)
	}
	hashes := ""
	for i := range 200 {
		hashes += row(i, strings.Repeat("a", 64), "sha256_hash", 100, "False")
	}
	many := header
	for i := range 20 {
		many += row(i, "not an address", "ip:port", 100, "False")
	}
	for name, raw := range map[string][]byte{
		"not a zip": []byte(`{"error":"unknown_auth_key"}`), "empty": nil, "cut off": good[:len(good)-30],
		"no csv": zipped(t, "x.txt", "x"), "no rows": zipped(t, "full.csv", header), "nothing": zipped(t, "full.csv", ""),
		"no header":            zipped(t, "full.csv", ip+name),
		"another column":       zipped(t, "full.csv", strings.ReplaceAll(header, "confidence_level", "sureness")+ip+name),
		"no is_compromised":    zipped(t, "full.csv", strings.ReplaceAll(header, "is_compromised", "taken")+ip+name),
		"another type":         zipped(t, "full.csv", header+strings.ReplaceAll(ip, "ip:port", "ipv4:port")+name),
		"only hashes readable": zipped(t, "full.csv", header+hashes+many[len(header):]+ip+name),
		"endless line":         zipped(t, "full.csv", header+ip+name+`"`+strings.Repeat("x", 10<<20)),
		"endless record":       zipped(t, "full.csv", header+ip+name+`"`+strings.Repeat(strings.Repeat("x", 1000)+"\n", 10<<10)),
		"endless comment":      zipped(t, "full.csv", "#"+strings.Repeat("x", 10<<20)),
		"another format":       zipped(t, "full.csv", many+ip+name),
	} {
		if l, err := parseZip(raw); err == nil {
			t.Errorf("%s: accepted, %d listed", name, l.Len())
		}
	}
	// A changed byte inside the compressed rows.
	bad := bytes.Clone(good)
	bad[len(bad)/2] ^= 0xff
	if _, err := parseZip(bad); err == nil {
		t.Error("damaged: accepted")
	}
}

const secret = "abcdef0123456789secret"

func TestReader(t *testing.T) {
	var answer func(w http.ResponseWriter, r *http.Request)
	paths := []string{}
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.URL.Path)
		answer(w, r)
	}))
	defer ts.Close()
	list := func(ids ...int) func(http.ResponseWriter, *http.Request) {
		rows := header + row(99, "c2.example", "domain", 100, "False")
		for _, id := range ids {
			rows += row(id, fmt.Sprintf("203.0.113.%d:443", id), "ip:port", 100, "False")
		}
		raw := zipped(t, "full.csv", rows)
		return func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(raw) }
	}
	var logs bytes.Buffer
	var lists []*List
	file := filepath.Join(t.TempDir(), "key")
	r := &Reader{URL: ts.URL + "/v2/" + keyMark + "/full.csv.zip", KeyFile: file, Schedule: schedule.Every(time.Hour), Client: ts.Client(),
		Log: slog.New(slog.NewTextHandler(&logs, nil)), OnList: func(l *List) { lists = append(lists, l) }}
	check := func() bool {
		key, err := r.key()
		return r.Check(context.Background(), key, err)
	}
	write := func(s string) {
		if err := os.WriteFile(file, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	// Without a key nothing is called.
	if !check() || r.Status().On || len(paths) != 0 {
		t.Fatalf("without a key: %+v, called %v", r.Status(), paths)
	}
	write(" \n")
	if !check() || r.Status().On || len(paths) != 0 {
		t.Fatalf("with an empty key: %+v, called %v", r.Status(), paths)
	}

	write(secret + "\n")
	answer = list(1, 2)
	if !check() || r.Status().List.Len() != 3 || len(lists) != 1 || paths[0] != "/v2/"+secret+"/full.csv.zip" {
		t.Fatalf("%+v, called %v", r.Status(), paths)
	}

	// Failures keep the list, are reported, and never show the key.
	for name, f := range map[string]func(http.ResponseWriter, *http.Request){
		"refused": func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, "bad key "+secret, http.StatusUnauthorized)
		},
		"moved": func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "https://elsewhere.example/"+secret, http.StatusFound)
		},
		"not a zip": func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, secret) },
		"hung up":   func(http.ResponseWriter, *http.Request) { panic(http.ErrAbortHandler) },
		"broken off": func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Length", "1000")
			_, _ = w.Write([]byte("PK"))
		},
	} {
		answer = f
		called := len(paths)
		if check() {
			t.Errorf("%s: succeeded", name)
		}
		if s := r.Status(); s.Error == "" || s.List.Len() != 3 || !s.On || strings.Contains(s.Error, secret) {
			t.Errorf("%s: %+v", name, s)
		}
		if name == "moved" && len(paths) != called+1 {
			t.Errorf("%s: %d calls", name, len(paths)-called)
		}
	}
	ts.CloseClientConnections()
	answer = list(1, 2, 3)
	if !check() || r.Status().Error != "" || r.Status().List.Len() != 4 {
		t.Errorf("didn't recover: %+v", r.Status())
	}

	called := len(paths)
	write("two keys\nhere")
	if check() || r.Status().Error == "" || len(paths) != called {
		t.Errorf("a bad key file: %+v", r.Status())
	}
	write(secret)
	plain := &Reader{URL: "http://list.example/" + keyMark, KeyFile: file, Log: r.Log, OnList: r.OnList}
	if key, _ := plain.key(); plain.Check(context.Background(), key, nil) || !strings.Contains(plain.Status().Error, "https") {
		t.Errorf("sent the key without TLS: %+v", plain.Status())
	}

	// Taking the key away turns it off and drops the list.
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	if !check() || r.Status().On || r.Status().List != nil || lists[len(lists)-1] != nil {
		t.Errorf("still on: %+v", r.Status())
	}
	if strings.Contains(logs.String(), secret) {
		t.Errorf("the key is in the log:\n%s", logs.String())
	}
}

func TestMirrorNeedsNoKey(t *testing.T) {
	raw := zipped(t, "full.csv", header+row(1, "c2.example", "domain", 100, "False")+row(2, "203.0.113.7:443", "ip:port", 100, "False"))
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(raw) }))
	defer ts.Close()
	ctx, cancel := context.WithCancel(context.Background())
	got := make(chan *List, 1)
	r := &Reader{URL: ts.URL, Schedule: schedule.Every(time.Hour), Log: slog.New(slog.DiscardHandler), OnList: func(l *List) { got <- l }}
	done := make(chan struct{})
	go func() { r.Run(ctx); close(done) }()
	select {
	case l := <-got:
		if l.Len() != 2 {
			t.Errorf("listed %d", l.Len())
		}
	case <-time.After(10 * time.Second):
		t.Error("nothing read")
	}
	cancel()
	<-done
}

func TestReason(t *testing.T) {
	for body, want := range map[string]string{
		"Email address not confirmed\n":        ": Email address not confirmed",
		"":                                     "",
		"  <html>Forbidden</html>":             "",
		"invalid key secret...":                "",
		"unknown key SECRET-1":                 "",
		"a\x00b\x1b[31m\nc\xff \u202ed":        ": a b [31m c d",
		strings.Repeat("é", 201):               ": " + strings.Repeat("é", 200) + "…",
		strings.Repeat("x", 5000) + "secret-1": "",
	} {
		if got := reason(strings.NewReader(body), "secret-1"); got != want {
			t.Errorf("%.40q: %q, want %q", body, got, want)
		}
	}
	if got := reason(strings.NewReader("closed"), ""); got != "" {
		t.Errorf("without a key: %q", got)
	}
}
