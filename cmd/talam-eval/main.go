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
	// Opened first: a bad path must not lose answers that were paid for.
	var file *os.File
	if *out != "" {
		var err error
		if file, err = os.OpenFile(*out, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600); err != nil {
			return err
		}
		defer file.Close()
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

	failed := report(os.Stdout, cases, results, *runs)
	fmt.Printf("\nasked for %s; served by %v; %d requests, %d input and %d output tokens; stop reasons %v\n",
		provider.Model, meter.models, meter.requests, meter.input, meter.output, meter.stops)
	if file != nil {
		b, err := json.MarshalIndent(map[string]any{
			"model": provider.Model, "servedBy": meter.models, "requests": meter.requests,
			"inputTokens": meter.input, "outputTokens": meter.output, "stopReasons": meter.stops, "results": results,
		}, "", "  ")
		if err != nil {
			return err
		}
		if _, err := file.Write(append(b, '\n')); err != nil {
			return err
		}
	}
	if failed > 0 {
		return fmt.Errorf("%d answers couldn't be scored", failed)
	}
	return nil
}

// tally counts right answers among scored ones.
type tally struct{ ok, n int }

func (t *tally) add(ok bool) {
	t.n++
	if ok {
		t.ok++
	}
}

func (t tally) String() string { return fmt.Sprintf("%d/%d", t.ok, t.n) }

// report prints the scores and returns how many answers it couldn't score.
func report(w io.Writer, cases []eval.Case, results []eval.Result, runs int) (failed int) {
	// Declining is right in most cases, so fixes that exist are counted
	// apart: a model that always declines would look good in one total.
	var explained, fixed, declined tally
	fmt.Fprintf(w, "%-34s %-12s %-6s %s\n", "case", "explanation", "fix", "right answer")
	for i, c := range cases {
		var e, f tally
		for _, r := range results[i*runs : (i+1)*runs] {
			if r.ExplainError == "" {
				e.add(r.ExplanationOK())
				explained.add(r.ExplanationOK())
			}
			if r.FixError != "" {
				continue
			}
			f.add(r.PatchOK)
			if c.Fixed != nil {
				fixed.add(r.PatchOK)
			} else {
				declined.add(r.PatchOK)
			}
		}
		want := "propose none"
		if c.Fixed != nil {
			want = "a patch"
		}
		fmt.Fprintf(w, "%-34s %-12s %-6s %s\n", strings.TrimSuffix(c.File, ".yaml"), e, f, want)
	}
	fmt.Fprintln(w, "\nThe 95% intervals are too narrow if the runs of one case agree with each other.")
	fmt.Fprintf(w, "explanations right:                 %s %s\n", explained, wilson(explained))
	fmt.Fprintf(w, "patched when a patch was right:     %s %s\n", fixed, wilson(fixed))
	fmt.Fprintf(w, "declined when declining was right:  %s %s\n", declined, wilson(declined))
	for _, r := range results {
		for _, p := range r.Problems {
			fmt.Fprintf(w, "\n%s run %d: %s\n", r.Case, r.Run, p)
		}
		if r.FixError == "" && !r.PatchOK {
			fmt.Fprintf(w, "\n%s run %d: fix: %s\n", r.Case, r.Run, r.PatchNote)
		}
		for _, part := range [][2]string{{"explanation", r.ExplainError}, {"fix", r.FixError}} {
			if part[1] != "" {
				failed++
				fmt.Fprintf(w, "\nnot scored: %s run %d, %s: %s\n", r.Case, r.Run, part[0], part[1])
			}
		}
	}
	return failed
}

// wilson is the 95% Wilson score interval.
func wilson(t tally) string {
	if t.n == 0 {
		return ""
	}
	const z = 1.96
	p, n := float64(t.ok)/float64(t.n), float64(t.n)
	mid := (p + z*z/(2*n)) / (1 + z*z/n)
	half := z / (1 + z*z/n) * math.Sqrt(p*(1-p)/n+z*z/(4*n*n))
	return fmt.Sprintf("(95%% interval %.0f-%.0f%%)", 100*max(0, mid-half), 100*min(1, mid+half))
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
