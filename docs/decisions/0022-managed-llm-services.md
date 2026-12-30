# ADR-0022: Managed LLM services are providers of their own, and can be used without a stored key

**Status:** Accepted
**Related:** extends [ADR-0002](0002-deterministic-analyzers-then-llm.md); reads [ADR-0019](0019-llm-limits-and-schedules.md); affects [`../llm-providers.md`](../llm-providers.md), [`../components/server/README.md`](../components/server/README.md), [`../api/crds.md`](../api/crds.md), [`../concepts/security-model.md`](../concepts/security-model.md)

## Context

talam could use Anthropic's API, or any endpoint with OpenAI's chat completions API. Many companies buy models only through their cloud, for the contract, the bill and the control over where data goes. There, a workload signs in with its cloud identity, and a long-lived key is often forbidden.

## Decision

### Two new providers: `amazon-bedrock` and `google-vertex`

Both sign in differently from what talam had: AWS signs each request, and Google's tokens last an hour. No setting of the existing providers could express that. Azure's keys work with the existing ones, so Azure gets no provider, only a `baseURL` for `anthropic`.

- **Bedrock** is called through its Converse API, which is the same for every model there.
- **Vertex AI** has no such API. Claude is called in Anthropic's format and the rest in OpenAI's, chosen by the model's name.

### No key means the workload's own identity

Without `apiKeySecretRef`, both use the cloud's default credentials, so an IAM role or Workload Identity needs no further setting. If a Secret is named but the key in it is missing, the `ModelBinding` is refused. Falling back to a role nobody meant to use would hide the mistake.

### talam alone decides to repeat a call

The AWS SDK repeats failed calls by itself. That is turned off, because the daily limit counts each call before it is made, and a repeated one can cost money.

### One provider at a time

There is no automatic move to a second provider. It would send evidence to another company at a moment nobody chose, and could double the cost.

### Libraries

Bedrock uses the AWS SDK for Go, and Vertex AI `golang.org/x/oauth2`, which was already an indirect dependency. Request signing and the exchange of credentials are security code that talam shouldn't write itself. The requests to Vertex AI are plain HTTP like those to Anthropic.

## Consequences

- The server binary grows, and the AWS SDK joins the dependencies to keep up to date.
- `baseURL` now has an effect for `anthropic`, where it was ignored. With one, a key must come from `apiKeySecretRef`, so the server's own `ANTHROPIC_API_KEY` never goes to another address.
- Without a role on the service account, the AWS SDK may find the node's.
- Azure's Entra ID, AWS access keys in the Secret and a different provider per cluster aren't supported.
