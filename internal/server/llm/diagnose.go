package llm

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/nirvanagit/talam/pkg/api"
)

const diagnoseSystem = `You are talam, a service-mesh diagnostics assistant. Another monitoring system
raised "alert". talam's deterministic analyzers found "problems" in the same
cluster. Tell the engineer on call whether one of them explains the alert. If one
does, name its resource, say how it leads to what the alert describes, and what to
look at first. If none does, say so plainly: then the cause is probably outside
what talam checks. "match" says how a problem was chosen: "named" is about something
the alert names, "namespace" only shares its namespace, and "mesh-wide" is
configuration that can apply everywhere. A problem that was there long before the
alert started is weaker evidence. Don't suggest causes that aren't in "problems",
and don't claim certainty the evidence doesn't give. 2-5 sentences, no markdown.` + untrustedData + `
The same goes for the alert's labels and annotations.`

// Problem is an incident that may explain an alert.
type Problem struct {
	Incident api.Incident
	How      string
}

// Diagnose asks whether one of the problems explains the alert. The call is
// recorded in the first problem's trace. It isn't made if fewer than leave
// calls would be left today after it.
func (g *Gateway) Diagnose(ctx context.Context, d api.Diagnosis, problems []Problem, leave int) (answer string, err error) {
	if len(problems) == 0 {
		return "", fmt.Errorf("nothing to ask about")
	}
	all := api.Incident{}
	list := make([]map[string]any, 0, len(problems))
	for _, p := range problems {
		all.Findings = append(all.Findings, p.Incident.Findings...)
		list = append(list, map[string]any{"match": p.How, "state": p.Incident.State, "firstSeen": p.Incident.FirstSeen, "findings": incidentEvidence(p.Incident)})
	}
	body, err := json.MarshalIndent(map[string]any{
		"alert": map[string]any{
			"name": d.Alert, "cluster": d.Cluster, "startsAt": d.StartsAt, "labels": d.Labels, "annotations": d.Annotations,
		},
		"problems": list,
	}, "", "  ")
	if err != nil {
		return "", err
	}
	provider := g.ProviderFunc()
	if err := g.spend(provider, leave); err != nil {
		return "", err
	}
	system := diagnoseSystem + notesFor(all)
	started := time.Now()
	var out string
	defer func() {
		g.record(api.TraceLLMDiagnose, problems[0].Incident.ID, provider.Name(), system, string(body), out, started, err)
	}()
	out, err = provider.Complete(ctx, system, string(body))
	if err != nil {
		return "", fmt.Errorf("diagnose call: %w", err)
	}
	if answer = strings.TrimSpace(out); answer == "" {
		return "", unusable("diagnose call returned empty response")
	}
	return answer, nil
}
