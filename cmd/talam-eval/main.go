// talam-eval measures how accurate the LLM's explanations and proposed fixes
// are on the scenario lab. It needs no cluster. It calls the Anthropic API
// with ANTHROPIC_API_KEY, which costs money: two requests per case and run.
//
//	go run ./cmd/talam-eval -dry-run         # show what would be sent, call nothing
//	go run ./cmd/talam-eval -runs 3 -out before.json
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"math"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/nirvanagit/talam/internal/eval"
	"github.com/nirvanagit/talam/internal/server/llm"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "talam-eval:", err)
		os.Exit(1)
	}
}

func run() error {
	dir := flag.String("scenarios", "deploy/scenarios", "the scenario lab")
	runs := flag.Int("runs", 3, "how often to ask about each case")
	only := flag.String("only", "", "only cases whose file name contains this")
	model := flag.String("model", "", "model to use (default: TALAM_LLM_MODEL, then talam's default)")
	limit := flag.Int("max-requests", 70, "stop before sending more requests than this")
	out := flag.String("out", "", "write every answer to this JSON file")
	dry := flag.Bool("dry-run", false, "print the evidence for each case and call nothing")
	flag.Parse()

	var cases []eval.Case
	for _, c := range eval.Cases {
		if strings.Contains(c.File, *only) {
			cases = append(cases, c)
		}
	}
	if len(cases) == 0 || *runs < 1 {
		return fmt.Errorf("nothing to run")
	}
	if *dry {
		for _, c := range cases {
			_, inc, err := eval.Incident(*dir, c)
			if err != nil {
				return err
			}
			b, err := json.MarshalIndent(inc.Findings, "", "  ")
			if err != nil {
				return err
			}
			fmt.Printf("== %s\n%s\n", c.File, b)
		}
		return nil
	}

	provider := llm.NewAnthropic()
	if *model != "" {
		provider.Model = *model
	}
	if provider.APIKey == "" {
		return fmt.Errorf("ANTHROPIC_API_KEY isn't set")
	}
	if need := 2 * len(cases) * *runs; need > *limit {
		return fmt.Errorf("this needs %d requests and -max-requests is %d", need, *limit)
	}
	meter := &meter{next: http.DefaultTransport, limit: *limit, models: map[string]int{}, stops: map[string]int{}}
	provider.Client.Transport = meter
	gateway := &llm.Gateway{ProviderFunc: func() llm.Provider { return provider }}

	results := make([]eval.Result, len(cases)**runs)
	var wg sync.WaitGroup
	slots := make(chan struct{}, 4)
	for i := range results {
		wg.Add(1)
		go func() {
			defer wg.Done()
			slots <- struct{}{}
			defer func() { <-slots }()
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
			defer cancel()
			results[i] = eval.Run(ctx, gateway, *dir, cases[i / *runs], i%*runs+1)
		}()
	}
	wg.Wait()

	report(os.Stdout, cases, results, *runs)
	fmt.Printf("\nasked for %s; served by %v; %d requests, %d input and %d output tokens; stop reasons %v\n",
		provider.Model, meter.models, meter.requests, meter.input, meter.output, meter.stops)
	if *out != "" {
		b, err := json.MarshalIndent(map[string]any{
			"model": provider.Model, "servedBy": meter.models, "requests": meter.requests,
			"inputTokens": meter.input, "outputTokens": meter.output, "stopReasons": meter.stops, "results": results,
		}, "", "  ")
		if err != nil {
			return err
		}
		return os.WriteFile(*out, append(b, '\n'), 0o600)
	}
	return nil
}

func report(w io.Writer, cases []eval.Case, results []eval.Result, runs int) {
	var explained, fixed, scored int
	fmt.Fprintf(w, "%-34s %-12s %s\n", "case", "explanation", "fix")
	for i, c := range cases {
		var e, f, n int
		for _, r := range results[i*runs : (i+1)*runs] {
			if r.Error != "" {
				continue
			}
			n++
			if r.ExplanationOK() {
				e++
			}
			if r.PatchOK {
				f++
			}
		}
		fmt.Fprintf(w, "%-34s %-12s %d/%d\n", strings.TrimSuffix(c.File, ".yaml"), fmt.Sprintf("%d/%d", e, n), f, n)
		explained, fixed, scored = explained+e, fixed+f, scored+n
	}
	fmt.Fprintf(w, "%-34s %-12s %d/%d\n", "total", fmt.Sprintf("%d/%d", explained, scored), fixed, scored)
	if scored > 0 {
		fmt.Fprintf(w, "95%% interval: explanations %s, fixes %s (too narrow if runs of one case agree with each other)\n", wilson(explained, scored), wilson(fixed, scored))
	}
	for _, r := range results {
		if r.Error != "" {
			fmt.Fprintf(w, "\nnot scored: %s run %d: %s\n", r.Case, r.Run, r.Error)
			continue
		}
		for _, p := range r.Problems {
			fmt.Fprintf(w, "\n%s run %d: %s\n", r.Case, r.Run, p)
		}
		if !r.PatchOK {
			fmt.Fprintf(w, "\n%s run %d: fix: %s\n", r.Case, r.Run, r.PatchNote)
		}
	}
}

// wilson is the 95% Wilson score interval for k successes in n tries.
func wilson(k, n int) string {
	const z = 1.96
	p, m := float64(k)/float64(n), float64(n)
	mid := (p + z*z/(2*m)) / (1 + z*z/m)
	half := z / (1 + z*z/m) * math.Sqrt(p*(1-p)/m+z*z/(4*m*m))
	return fmt.Sprintf("%.0f-%.0f%%", 100*max(0, mid-half), 100*min(1, mid+half))
}

// meter counts what the API reports about each reply and enforces the limit
// on requests.
type meter struct {
	next  http.RoundTripper
	limit int

	mu                      sync.Mutex
	requests, input, output int
	models, stops           map[string]int
}

func (m *meter) RoundTrip(req *http.Request) (*http.Response, error) {
	m.mu.Lock()
	if m.requests >= m.limit {
		m.mu.Unlock()
		return nil, fmt.Errorf("-max-requests %d reached", m.limit)
	}
	m.requests++
	m.mu.Unlock()
	resp, err := m.next.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	body, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		return nil, err
	}
	resp.Body = io.NopCloser(bytes.NewReader(body))
	var reply struct {
		Model      string `json:"model"`
		StopReason string `json:"stop_reason"`
		Usage      struct {
			Input  int `json:"input_tokens"`
			Output int `json:"output_tokens"`
		} `json:"usage"`
	}
	if resp.StatusCode == http.StatusOK && json.Unmarshal(body, &reply) == nil {
		m.mu.Lock()
		m.models[reply.Model]++
		m.stops[reply.StopReason]++
		m.input += reply.Usage.Input
		m.output += reply.Usage.Output
		m.mu.Unlock()
	}
	return resp, nil
}
