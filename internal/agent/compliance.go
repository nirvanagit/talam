package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"time"

	ipolicy "github.com/nirvanagit/talam/internal/policy"
	"github.com/nirvanagit/talam/pkg/mesh"
	"github.com/nirvanagit/talam/pkg/policy"
)

// Compliance evaluates the policies talam-server holds this cluster to and
// reports the result (ADR-0011). It runs on the scan loop's snapshot, so
// policies and analyzers always see the same cluster state. It never
// enforces anything.
//
// v0.1 transport is REST: GET /v1/policysets/{cluster} before each
// evaluation, POST /v1/compliance after it. ADR-0010's Telltale stream
// replaces both with a pushed PolicySet and a ComplianceReport message.
type Compliance struct {
	ServerURL string
	Cluster   string
	Engine    *ipolicy.Engine
	Client    *http.Client
	Log       *slog.Logger
	Now       func() time.Time
	// Resend is how often an unchanged report is sent anyway, so a server
	// that lost its state catches up (Telltale's keepalive_report_interval).
	// Zero means 5 minutes.
	Resend time.Duration

	// set is the last policy set fetched. If the server is unreachable the
	// agent keeps evaluating it, so posture keeps being checked; the report
	// names the set version, so the server can tell when it's stale.
	set      *policy.PolicySet
	lastRep  string    // version of the last report the server accepted
	lastSent time.Time // when it was accepted
}

// Evaluate fetches the current policy set, evaluates it against snap and
// sends the report if it changed. Errors are logged, never fatal.
func (c *Compliance) Evaluate(ctx context.Context, snap *mesh.MeshSnapshot) {
	if set, err := c.fetch(ctx); err != nil {
		c.Log.Warn("policy set fetch failed; using last known set", "err", err, "haveSet", c.set != nil)
	} else {
		c.set = &set
	}
	if c.set == nil {
		return // never received a set: nothing to evaluate, nothing to claim
	}
	now := time.Now
	if c.Now != nil {
		now = c.Now
	}
	t := now()
	report := c.Engine.Evaluate(ctx, *c.set, snap, t)
	resend := c.Resend
	if resend == 0 {
		resend = 5 * time.Minute
	}
	if report.Version == c.lastRep && t.Sub(c.lastSent) < resend {
		return
	}
	if err := c.post(ctx, report); errors.Is(err, errNotApplied) {
		c.Log.Info("compliance report stored but not applied by the server (policies loading or changed); will resend next scan")
		return
	} else if err != nil {
		c.Log.Warn("compliance report failed; will resend next scan", "err", err)
		return
	}
	c.lastRep, c.lastSent = report.Version, t
	c.Log.Info("compliance report sent", "policies", len(c.set.Policies), "results", len(report.Results), "version", report.Version)
}

func (c *Compliance) fetch(ctx context.Context) (policy.PolicySet, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.ServerURL+"/v1/policysets/"+url.PathEscape(c.Cluster), nil)
	if err != nil {
		return policy.PolicySet{}, err
	}
	resp, err := c.Client.Do(req)
	if err != nil {
		return policy.PolicySet{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return policy.PolicySet{}, fmt.Errorf("server returned %s", resp.Status)
	}
	var set policy.PolicySet
	if err := json.NewDecoder(resp.Body).Decode(&set); err != nil {
		return policy.PolicySet{}, fmt.Errorf("decoding policy set: %w", err)
	}
	return set, nil
}

func (c *Compliance) post(ctx context.Context, report policy.ComplianceReport) error {
	body, err := json.Marshal(report)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.ServerURL+"/v1/compliance", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.Client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK:
		return nil
	case http.StatusAccepted:
		return errNotApplied
	default:
		return fmt.Errorf("server returned %s", resp.Status)
	}
}

// errNotApplied means the server stored a report but didn't act on it: it
// hadn't loaded its policies yet, or the report evaluated a set that has
// since changed. The agent resends on the next scan.
var errNotApplied = errors.New("report stored but not applied")
