// Command talamctl is a minimal CLI against talam-server's REST API — the
// scriptable counterpart to the console (docs/components/server/README.md).
package main

import (
	"bytes"
	"cmp"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/nirvanagit/talam/internal/telltale"
	"github.com/nirvanagit/talam/internal/version"
)

// client calls the REST API with a principal's token (ADR-0010).
type client struct {
	base, token string
	http        *http.Client
}

func main() {
	server := flag.String("server", envOr("TALAM_SERVER", "https://localhost:8443"), "talam-server base URL ($TALAM_SERVER)")
	tokenFile := flag.String("token-file", os.Getenv("TALAM_TOKEN_FILE"), "file holding your API token ($TALAM_TOKEN_FILE)")
	caFile := flag.String("ca-file", os.Getenv("TALAM_CA_FILE"), "CA bundle that signs the server's certificate; default: the system's ($TALAM_CA_FILE)")
	serverName := flag.String("tls-server-name", os.Getenv("TALAM_TLS_SERVER_NAME"), "name to verify on the server's certificate, if not the URL's host ($TALAM_TLS_SERVER_NAME)")
	claimID := flag.String("claim-id", "", "for claim and outcome: an ID for this worker or run, so another one with the same token can't take over its claim")
	flag.Usage = usage
	flag.Parse()
	args := flag.Args()
	if len(args) == 0 {
		usage()
		os.Exit(2)
	}
	switch args[0] {
	case "version":
		fmt.Println(version.Version)
		return
	case "telltale":
		telltaleCmd(args[1:])
		return
	case "auth":
		authCmd(args[1:])
		return
	}

	c := func() *client {
		c, err := newClient(*server, *tokenFile, *caFile, *serverName)
		fatalIf(err)
		return c
	}
	arg := func(i int) string {
		if len(args) > i {
			return args[i]
		}
		return ""
	}
	proposal := func(action string) string {
		if arg(1) == "" {
			fmt.Fprintf(os.Stderr, "usage: talamctl %s <proposal-id> ...\n", args[0])
			os.Exit(2)
		}
		return "/v1/proposals/" + url.PathEscape(arg(1)) + "/" + action
	}
	switch args[0] {
	case "whoami", "clusters", "incidents", "diagnoses", "stats":
		c().do("GET", "/v1/"+args[0], nil)
	case "report":
		format := cmp.Or(arg(2), "markdown")
		if arg(1) == "" || !slices.Contains([]string{"markdown", "html", "json"}, format) {
			fmt.Fprintln(os.Stderr, "usage: talamctl report <incident-id> [markdown|html|json]")
			os.Exit(2)
		}
		// download leaves out the links that only work on the server.
		c().do("GET", "/v1/incidents/"+url.PathEscape(arg(1))+"/report?download=1&format="+format, nil)
	case "proposals":
		q := ""
		if arg(1) != "" {
			q = "?state=" + url.QueryEscape(arg(1))
		}
		c().do("GET", "/v1/proposals"+q, nil)
	case "approve", "reject":
		c().do("POST", proposal("decision"), map[string]any{"approve": args[0] == "approve", "reason": arg(2)})
	case "claim":
		// Chosen here and shown first, so a claim whose answer is lost can be
		// repeated instead of locking its own caller out.
		if *claimID == "" {
			b := make([]byte, 8)
			_, err := rand.Read(b)
			fatalIf(err)
			*claimID = hex.EncodeToString(b)
		}
		fmt.Fprintf(os.Stderr, "claim ID %s; to repeat or extend this claim, pass -claim-id %s\n", *claimID, *claimID)
		body := map[string]any{"claimId": *claimID}
		if arg(2) != "" {
			d, err := time.ParseDuration(arg(2))
			fatalIf(err)
			body["leaseSeconds"] = int(d.Seconds())
		}
		c().do("POST", proposal("claim"), body)
	case "outcome":
		if arg(2) != "applied" && arg(2) != "failed" {
			fmt.Fprintln(os.Stderr, "usage: talamctl outcome <proposal-id> applied|failed [detail]")
			os.Exit(2)
		}
		c().do("POST", proposal("outcome"), map[string]any{"success": arg(2) == "applied", "detail": arg(3), "claimId": *claimID})
	default:
		usage()
		os.Exit(2)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, `talamctl [flags] <command>

Read:
  incidents                          list incidents, newest first
  diagnoses                          what talam found out about alerts it was sent, newest first
  report <incident-id> [format]      what happened, why and what to do, on one page to pass on (markdown|html|json, default markdown)
  proposals [state]                  list remediation proposals, optionally filtered (Pending|Approved|InProgress|Rejected|Applied|Failed)
  stats                              fleet summary
  clusters                           each cluster's agent: connected, or stale since when
  whoami                             the principal your token identifies, its roles and clusters

Decide (approver role):
  approve <id> [reason]              approve a pending proposal
  reject  <id> [reason]              reject a pending proposal

Apply (applier role):
  claim   <id> [lease]               claim an approved proposal before applying it, e.g. 10m (default 15m);
                                     to extend, pass -claim-id with the claim ID it printed
  outcome <id> applied|failed [detail]

Credentials and local commands:
  auth token                         create an API token for a principal (talamctl auth for help)
  telltale <command>                 agent connection credentials and checks (talamctl telltale for help)
  version                            print talamctl's version

Flags:`)
	flag.PrintDefaults()
}

func newClient(base, tokenFile, caFile, serverName string) (*client, error) {
	u, err := url.Parse(base)
	if err != nil {
		return nil, err
	}
	if u.Scheme != "https" {
		return nil, errors.New("-server must be an https:// URL: talamctl sends your token with every request")
	}
	if tokenFile == "" {
		return nil, errors.New("no API token: set -token-file or TALAM_TOKEN_FILE")
	}
	raw, err := os.ReadFile(tokenFile)
	if err != nil {
		return nil, err
	}
	token := strings.TrimSpace(string(raw))
	if token == "" {
		return nil, fmt.Errorf("%s is empty", tokenFile)
	}
	cfg := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: serverName}
	if caFile != "" {
		pem, err := os.ReadFile(caFile)
		if err != nil {
			return nil, err
		}
		if cfg, err = telltale.ClientTLSConfig(pem, serverName); err != nil {
			return nil, err
		}
	}
	return &client{
		base: strings.TrimRight(base, "/"), token: token,
		http: &http.Client{
			Timeout:   30 * time.Second,
			Transport: &http.Transport{TLSClientConfig: cfg, Proxy: http.ProxyFromEnvironment, ForceAttemptHTTP2: true},
			// The API never redirects, and a token must not follow one.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}, nil
}

func (c *client) do(method, path string, body any) {
	var rd io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		fatalIf(err)
		rd = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, c.base+path, rd)
	fatalIf(err)
	req.Header.Set("Authorization", "Bearer "+c.token)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	fatalIf(err)
	defer resp.Body.Close()
	printPretty(resp)
}

func printPretty(resp *http.Response) {
	raw, err := io.ReadAll(resp.Body)
	fatalIf(err)
	if resp.StatusCode >= 300 {
		fmt.Fprintf(os.Stderr, "%s: %s\n", resp.Status, raw)
		os.Exit(1)
	}
	if len(raw) == 0 {
		fmt.Println("ok")
		return
	}
	var v any
	if json.Unmarshal(raw, &v) == nil {
		pretty, _ := json.MarshalIndent(v, "", "  ")
		fmt.Println(string(pretty))
		return
	}
	fmt.Println(string(raw))
}

func envOr(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

func fatalIf(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}
