package server

import (
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
)

func TestUIIsServedWithStrictCSP(t *testing.T) {
	ts := httptest.NewServer(uiHandler())
	defer ts.Close()
	for _, path := range []string{"/", "/app.js", "/app.css"} {
		resp, err := http.Get(ts.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("%s: %s", path, resp.Status)
		}
		csp := resp.Header.Get("Content-Security-Policy")
		if !strings.Contains(csp, "script-src 'self'") || strings.Contains(csp, "unsafe-inline") {
			t.Errorf("%s: CSP %q", path, csp)
		}
	}
}

// The console must never parse untrusted strings as HTML (ADR-0012), and
// the CSP forbids inline script and style, so neither may appear.
func TestUIHasNoHTMLParsingOrInlineCode(t *testing.T) {
	for _, name := range []string{"ui/dist/index.html", "ui/dist/app.js"} {
		raw, err := uiFS.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		src := string(raw)
		for _, banned := range []string{"innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function"} {
			if strings.Contains(src, banned) {
				t.Errorf("%s uses %s", name, banned)
			}
		}
		if name == "ui/dist/index.html" {
			if regexp.MustCompile(`<script>|<style>|\sstyle=|\son[a-z]+=`).MatchString(src) {
				t.Errorf("index.html has inline script, style or handlers")
			}
		}
		if name == "ui/dist/app.js" && regexp.MustCompile(`style:`).MatchString(src) {
			t.Errorf("app.js sets inline styles")
		}
	}
}
