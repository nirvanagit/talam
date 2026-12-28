package server

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/nirvanagit/talam/internal/apiauth"
)

// Console sessions. The browser never keeps the API token: it is exchanged
// once for a random session id in an HttpOnly cookie. "__Host-" makes the
// browser insist on Secure, Path=/ and no Domain.
const (
	sessionCookie = "__Host-talam-session"
	sessionMaxAge = 12 * time.Hour
	// maxSessionsPerPrincipal bounds memory without letting one principal
	// use up everyone's sessions.
	maxSessionsPerPrincipal = 20
	maxBodyBytes            = 1 << 20
)

type consoleSession struct {
	principal string
	tokenHash string
	expires   time.Time
}

// Auth authenticates REST and console requests. The zero value, and a nil
// Principals, refuse everyone.
type Auth struct {
	// Principals returns the current principal set.
	Principals func() *apiauth.Set

	mu       sync.Mutex
	sessions map[string]consoleSession
}

type principalKey struct{}

// principal returns the request's authenticated caller. Only handlers
// behind Auth.require call it.
func principal(r *http.Request) *apiauth.Principal {
	p, _ := r.Context().Value(principalKey{}).(*apiauth.Principal)
	return p
}

func (a *Auth) set() *apiauth.Set {
	if a == nil || a.Principals == nil {
		return nil
	}
	return a.Principals()
}

// authenticate returns the caller. A bearer token wins over a cookie; a
// wrong one is an error, never a fallback to the cookie.
func (a *Auth) authenticate(r *http.Request) (*apiauth.Principal, bool) {
	if h := r.Header.Get("Authorization"); h != "" {
		scheme, tok, _ := strings.Cut(h, " ")
		if !strings.EqualFold(scheme, "Bearer") {
			return nil, false
		}
		p, _, ok := a.set().Lookup(strings.TrimSpace(tok))
		return p, ok
	}
	c, err := r.Cookie(sessionCookie)
	if err != nil || a == nil {
		return nil, false
	}
	a.mu.Lock()
	s, ok := a.sessions[c.Value]
	if ok && time.Now().After(s.expires) {
		delete(a.sessions, c.Value)
		ok = false
	}
	a.mu.Unlock()
	if !ok {
		return nil, false
	}
	// Looked up again on every request, so a removed token ends the session.
	return a.set().ByHash(s.tokenHash)
}

// require wraps h: the caller must be authenticated and hold role.
func (a *Auth) require(role apiauth.Role, h http.HandlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		p, ok := a.authenticate(r)
		if !ok {
			w.Header().Set("WWW-Authenticate", `Bearer realm="talam"`)
			http.Error(w, "authentication required: send a talam API token as a bearer token", http.StatusUnauthorized)
			return
		}
		if !p.Can(role) {
			http.Error(w, fmt.Sprintf("%s doesn't have the %s role", p.Name, role), http.StatusForbidden)
			return
		}
		h(w, r.WithContext(context.WithValue(r.Context(), principalKey{}, p)))
	})
}

// handleLogin exchanges an API token for a console session cookie.
func (a *Auth) handleLogin(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	var req struct {
		Token string `json:"token"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	p, hash, ok := a.set().Lookup(strings.TrimSpace(req.Token))
	if !ok {
		http.Error(w, "unknown token", http.StatusUnauthorized)
		return
	}
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		http.Error(w, "no randomness available", http.StatusInternalServerError)
		return
	}
	id := base64.RawURLEncoding.EncodeToString(b)
	now := time.Now()
	a.mu.Lock()
	if a.sessions == nil {
		a.sessions = map[string]consoleSession{}
	}
	set, mine, oldest := a.set(), 0, ""
	for k, s := range a.sessions {
		if _, ok := set.ByHash(s.tokenHash); !ok || now.After(s.expires) {
			delete(a.sessions, k)
			continue
		}
		if s.principal == p.Name {
			mine++
			if oldest == "" || s.expires.Before(a.sessions[oldest].expires) {
				oldest = k
			}
		}
	}
	if mine >= maxSessionsPerPrincipal {
		delete(a.sessions, oldest)
	}
	a.sessions[id] = consoleSession{principal: p.Name, tokenHash: hash, expires: now.Add(sessionMaxAge)}
	a.mu.Unlock()
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: id, Path: "/", MaxAge: int(sessionMaxAge.Seconds()),
		HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode})
	writeJSON(w, http.StatusOK, p)
}

func (a *Auth) handleLogout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(sessionCookie); err == nil {
		a.mu.Lock()
		delete(a.sessions, c.Value)
		a.mu.Unlock()
	}
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Path: "/", MaxAge: -1, HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode})
	w.WriteHeader(http.StatusNoContent)
}

// readJSON decodes a request body, refusing unknown fields: a client that
// still sends decidedBy must learn that the server ignores it.
func readJSON(w http.ResponseWriter, r *http.Request, v any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBodyBytes))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		status := http.StatusBadRequest
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			status = http.StatusRequestEntityTooLarge
		}
		http.Error(w, "invalid request: "+err.Error(), status)
		return false
	}
	return true
}
