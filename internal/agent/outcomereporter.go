package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"

	"github.com/nirvanagit/talam/pkg/api"
)

// OutcomeReporter forwards to talam-server what an external system reported
// after it acted on an approved MeshResolution. talam-agent never applies a
// patch itself — see ADR-0007 (docs/decisions/0007-agent-never-applies-remediation.md)
// — this type only knows how to relay an outcome someone else produced. What
// notices a new outcome to relay is ResolutionReconciler's job
// (internal/agent/resolutionreconciler.go).
type OutcomeReporter struct {
	ServerURL string
	Cluster   string
	Client    *http.Client
	Log       *slog.Logger
}

// relayError is a non-2xx answer from talam-server.
type relayError struct {
	status int
	msg    string
}

func (e *relayError) Error() string { return e.msg }

// permanent reports whether retrying the same report can't succeed: a 4xx
// other than 408 (timeout) and 429 (rate limited). Network errors and 5xx
// are transient.
func (e *relayError) permanent() bool {
	return e.status >= 400 && e.status < 500 &&
		e.status != http.StatusRequestTimeout && e.status != http.StatusTooManyRequests
}

// reportOutcome tells talam-server what an external system reported. A
// non-2xx answer is returned as *relayError so callers can tell a permanent
// rejection from a transient failure.
func (r *OutcomeReporter) reportOutcome(ctx context.Context, proposalID string, outcome api.OutcomeRequest) error {
	body, err := json.Marshal(outcome)
	if err != nil {
		return err
	}
	url := fmt.Sprintf("%s/v1/proposals/%s/outcome", r.ServerURL, proposalID)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := r.Client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return &relayError{
			status: resp.StatusCode,
			msg:    strings.TrimSpace(fmt.Sprintf("server returned %s: %s", resp.Status, msg)),
		}
	}
	return nil
}
