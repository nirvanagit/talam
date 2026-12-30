package main

// A page of the website's documentation: a Markdown file under docs/.
type page struct {
	src   string // relative to docs/
	label string // in the menu
	about string // on the overview
}

type group struct {
	title string
	pages []page
}

// nav is the menu, and the list of what is published. Everything else under
// docs/ is for people who work on talam and stays on GitHub.
var nav = []group{
	{"Start here", []page{
		{"user-guide.md", "User guide", "What talam does, a tour of the console, and your first week with it."},
		{"getting-started.md", "Getting started", "Try it on your own machine, with a small broken mesh."},
		{"walkthroughs.md", "Walkthroughs", "Two complete stories: a payment call breaks, and a workload is taken over."},
		{"install.md", "Install a release", "Put it on a real cluster, upgrade it, or remove it."},
	}},
	{"Set it up", []page{
		{"configuration.md", "Configuration", "Every setting on one page: what it does and its default."},
		{"llm-providers.md", "LLM providers", "Use Anthropic, Amazon Bedrock, Google Vertex AI, Azure, OpenAI or your own model."},
		{"alerts.md", "Alerts", "Hear about urgent problems in Slack, PagerDuty, email or a webhook."},
		{"incoming-alerts.md", "Diagnose alerts", "Let Alertmanager or Grafana ask talam what caused an alert."},
		{"cost-and-schedules.md", "LLM costs and schedules", "Limit the calls to the LLM, and choose when talam works."},
		{"threatfox.md", "Known bad addresses", "Notice when a workload calls an address that malware uses."},
		{"guides.md", "Common tasks", "Commands for what you do every day."},
	}},
	{"Understand it", []page{
		{"concepts/finding-and-incident.md", "Findings and incidents", "How one problem is found, followed and closed."},
		{"concepts/remediation-flow.md", "From proposal to fix", "Who approves, who applies, and what talam checks."},
		{"concepts/policy-and-compliance.md", "Policies and compliance", "How rules are declared, checked and exempted."},
		{"concepts/investigation-trace.md", "Investigation trace", "The record behind every conclusion."},
		{"concepts/security-model.md", "Security model", "Who may do what, and what protects each connection."},
		{"concepts/object-model.md", "Object model", "Where configuration and history are kept."},
	}},
	{"Look it up", []page{
		{"api/policy-catalog.md", "Policy checks", "The seven checks, and exactly how each decides."},
		{"api/analyzer-catalog.md", "Analyzers", "The ten problems talam finds by itself."},
		{"api/crds.md", "Custom resources", "TalamAgent, ModelBinding, TalamPolicy and MCPServer."},
		{"api/rest-api.md", "REST API and metrics", "Endpoints, roles and Prometheus metrics."},
		{"components/agent/tools.md", "The agent's tools", "What the LLM's evidence is made of, and its limits."},
		{"glossary/README.md", "Glossary", "What each word means here."},
	}},
	{"Releases", []page{
		{"changelog.md", "Changelog", "What changed in each release, and how to upgrade."},
		{"roadmap.md", "Roadmap", "What is planned."},
	}},
}
