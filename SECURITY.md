# Security policy

## Reporting a vulnerability

Please don't open a public issue. Report it privately through GitHub:
[**Report a vulnerability**](https://github.com/nirvanagit/talam/security/advisories/new).

Include what's affected, how to reproduce it, and the impact you expect. We aim to acknowledge reports within 3 business days and will keep you updated until it's fixed and disclosed.

## Supported versions

Only the latest release gets security fixes while talam is pre-1.0.

## Known limitations

These are documented design gaps, not vulnerabilities to report:

- The REST API, console and agent↔server traffic have **no authentication or TLS** in v0.1. Anyone who can reach talam-server can read incidents, traces and compliance reports and approve proposals. Keep it on a trusted network. [ADR-0010](docs/decisions/0010-telltale-agent-server-protocol.md) adds authentication.
- The investigation trace stores LLM prompts and responses and MCP tool results. See the [security model](docs/concepts/security-model.md).
