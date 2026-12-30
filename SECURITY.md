# Security policy

## Reporting a vulnerability

Please don't open a public issue. Report it privately through GitHub:
[**Report a vulnerability**](https://github.com/nirvanagit/talam/security/advisories/new).

Include what's affected, how to reproduce it, and the impact you expect. We aim to acknowledge reports within 3 business days and will keep you updated until it's fixed and disclosed.

## Supported versions

Only the latest release gets security fixes while talam is pre-1.0.

## Known limitations

These are documented design gaps, not vulnerabilities to report:

- **v0.1.0** has no authentication or encryption at all. Anyone who can reach talam-server's port 8443 can read incidents and approve proposals. Keep it on a trusted network, or [upgrade](https://nirvanagit.github.io/talam/docs/install/#upgrade-from-v010) to v0.4.0, where the REST API, the console and agent connections are encrypted and authenticated.
- **v0.1.0 and v0.2.0** send incident evidence to Anthropic even when no LLM key is set. Fixed in v0.2.1.
- API tokens don't expire by themselves, and there is no single sign-on, rate limiting or lockout. Keep port 8443 off the public internet.
- Port 8081 (`/healthz`, `/readyz`, `/metrics`) is plain HTTP without authentication. It returns counts only, and the Service doesn't expose it.
- The investigation trace stores LLM prompts and responses and tool results. See the [security model](https://nirvanagit.github.io/talam/docs/concepts/security-model/).
