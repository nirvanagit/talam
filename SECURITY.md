# Security policy

## Reporting a vulnerability

Please don't open a public issue. Report it privately through GitHub:
[**Report a vulnerability**](https://github.com/nirvanagit/talam/security/advisories/new).

Include what's affected, how to reproduce it, and the impact you expect. We aim to acknowledge reports within 3 business days and will keep you updated until it's fixed and disclosed.

## Supported versions

Only the latest release gets security fixes while talam is pre-1.0.

## Known limitations

These are documented design gaps, not vulnerabilities to report:

- The REST API and console have **no authentication or TLS** yet. Anyone who can reach talam-server's port 8443 can read incidents, traces and compliance reports and approve proposals. Keep it on a trusted network. On `main` since v0.1.0, findings, policy sets and compliance reports travel over Telltale (port 9443), encrypted and authenticated per cluster. The agent's incident mirror and outcome relay still use the plaintext REST API, so wait for REST authentication before connecting remote clusters. In v0.1.0 itself all agent traffic was plain HTTP. [ADR-0010](docs/decisions/0010-telltale-agent-server-protocol.md) adds REST authentication next.
- The investigation trace stores LLM prompts and responses and MCP tool results. See the [security model](docs/concepts/security-model.md).
