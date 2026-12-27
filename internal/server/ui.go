package server

import (
	"io/fs"
	"net/http"
)

// uiHandler serves the embedded console (internal/server/ui/dist): static
// HTML, CSS and vanilla JS with no build step, so `go build` alone produces a
// working UI.
//
// Everything the console shows (cluster data, MCP results, LLM output) is
// untrusted, so the page never parses it as HTML (see app.js), and this
// Content-Security-Policy makes sure injected markup couldn't run anyway: no
// inline script or style, nothing loaded from elsewhere, no framing (ADR-0012).
func uiHandler() http.Handler {
	sub, err := fs.Sub(uiFS, "ui/dist")
	if err != nil {
		panic(err)
	}
	files := http.FileServer(http.FS(sub))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", contentSecurityPolicy)
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		files.ServeHTTP(w, r)
	})
}

const contentSecurityPolicy = "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; " +
	"base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
