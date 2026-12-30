# Choose an LLM provider

_Read this page on the [talam website](https://nirvanagit.github.io/talam/docs/llm-providers/)._

**Related:** settings in [`configuration.md`](configuration.md#the-llm-modelbinding); limits in [`cost-and-schedules.md`](cost-and-schedules.md); why it works this way in [ADR-0022](decisions/0022-managed-llm-services.md).

talam needs an LLM to explain problems and draft fixes. You choose who runs it, and you pay them directly. The `ModelBinding` named `default` in `talam-system` says which one to use.

| You have | `provider` | How talam signs in |
|---|---|---|
| A key from Anthropic | `anthropic` | The key |
| An AWS account: [Amazon Bedrock](#amazon-bedrock) | `amazon-bedrock` | An IAM role, or a Bedrock API key |
| A Google Cloud project: [Vertex AI](#google-vertex-ai) | `google-vertex` | talam's service account on GKE, or a service account key |
| An Azure subscription: [Claude in Microsoft Foundry](#microsoft-foundry-and-azure-openai) | `anthropic` with a `baseURL` | The key |
| An Azure subscription: [other models](#microsoft-foundry-and-azure-openai) | `openai-compatible` | The key |
| [OpenAI](#openai-gateways-and-your-own-model), a gateway, or a model you host | `openai-compatible` | The key, or none |

**With a role there is no key** to store, leak or rotate. Prefer it if talam-server runs in that cloud:

```
A key                                   A role
talam-llm-credentials ──► talam-server   talam-server's service account
   (stays valid until        │              │ the cloud swaps it for
    you revoke it)           ▼              ▼ credentials that expire
                          provider       talam-server ──► provider
```

> **Not tried with real accounts yet.** talam's support for Bedrock, Vertex AI and Azure was tested against stand-ins for these services, not in a real AWS, Google Cloud or Azure account. Its [accuracy](https://github.com/nirvanagit/talam/blob/main/docs/contribute.md#measure-the-llms-accuracy) was measured only with claude-sonnet-5 from Anthropic. If something doesn't work, please [tell us](https://github.com/nirvanagit/talam/issues/new).

The daily limit, the schedule and the rules for [failed calls](cost-and-schedules.md#when-an-llm-call-fails) are the same for every provider.

## Keep several keys and switch between them

One Secret can hold a key for each provider:

```bash
kubectl -n talam-system create secret generic talam-llm-credentials \
  --from-literal=anthropic="$ANTHROPIC_API_KEY" \
  --from-literal=bedrock="$BEDROCK_API_KEY"
```

`apiKeySecretRef.key` picks one. To switch, change `provider`, `model` and that `key`. talam-server notices within 30 seconds, without a restart. It uses one provider at a time, and doesn't move to another by itself if one fails.

To add a key to the Secret later, put it in a file, here `bedrock.txt`, and run:

```bash
test -s bedrock.txt && kubectl -n talam-system patch secret talam-llm-credentials --type=merge \
  -p "{\"data\":{\"bedrock\":\"$(base64 < bedrock.txt | tr -d '\n')\"}}"
```

Keep the name `talam-llm-credentials`: it is the only Secret that talam-server may read.

## Amazon Bedrock

```yaml
apiVersion: talam.dev/v1alpha1
kind: ModelBinding
metadata:
  name: default
  namespace: talam-system
spec:
  provider: amazon-bedrock
  region: us-east-1
  model: global.anthropic.claude-sonnet-5
```

`model` is what Bedrock calls a model ID or inference profile ID, or its ARN. Any model that supports Bedrock's Converse API with a system prompt can be named, from any vendor. Many can only be called through an inference profile, whose ID starts with `global.`, `us.` or `eu.`: the model's page in the [Bedrock guide](https://docs.aws.amazon.com/bedrock/latest/userguide/models-supported.html) lists them. The prefix also says where AWS may process the request.

**First, call the model once in the Bedrock console,** signed in as someone who may subscribe to AWS Marketplace offers. The first call to many vendors' models [subscribes your account](https://docs.aws.amazon.com/bedrock/latest/userguide/model-access.html), which talam's role below may not do. For some Claude models AWS also asks for your use case there.

**With an IAM role, on EKS.** Create a role with this policy, and let the service account `talam-server` in `talam-system` use it:

```json
{
  "Version": "2012-10-17",
  "Statement": [{
    "Effect": "Allow",
    "Action": "bedrock:InvokeModel",
    "Resource": [
      "arn:aws:bedrock:*:ACCOUNT:inference-profile/global.anthropic.claude-sonnet-5",
      "arn:aws:bedrock:*::foundation-model/anthropic.claude-sonnet-5"
    ]
  }]
}
```

AWS's guide has [stricter policies](https://docs.aws.amazon.com/bedrock/latest/userguide/global-cross-region-inference.html) that also name the region.

- **[EKS Pod Identity](https://docs.aws.amazon.com/eks/latest/userguide/pod-identities.html):** create an association between the role and the service account.
- **[IAM roles for service accounts](https://docs.aws.amazon.com/eks/latest/userguide/iam-roles-for-service-accounts.html):** annotate it: `kubectl -n talam-system annotate serviceaccount talam-server eks.amazonaws.com/role-arn=ROLE_ARN`

Both take effect in new pods only: `kubectl -n talam-system rollout restart deploy/talam-server`.

Leave `apiKeySecretRef` out. talam-server then uses the AWS SDK's default credentials. If the service account has no role, that can be the node's role.

**With a [Bedrock API key](https://docs.aws.amazon.com/bedrock/latest/userguide/api-keys.html),** anywhere else. Put it in the Secret and add:

```yaml
  apiKeySecretRef: { name: talam-llm-credentials, key: bedrock }
```

A long-term key is what you need. Short-term keys last at most 12 hours.

## Google Vertex AI

Google now also calls it Agent Platform.

```yaml
spec:
  provider: google-vertex
  project: my-project
  region: global            # the default
  model: claude-sonnet-5
```

- **Claude:** `model` is the ID that Vertex AI uses, such as `claude-sonnet-5`. `region` can be `global`, `us` or `eu`; only older models are offered in single regions.
- **Gemini:** `model` is the ID, such as `gemini-…`. A model from another vendor needs its publisher in front, `publisher/model`. talam calls these through Vertex AI's endpoint for OpenAI's chat completions.

Enable the model in your project first.

**Without a key, on GKE** with [Workload Identity Federation](https://cloud.google.com/kubernetes-engine/docs/how-to/workload-identity): allow talam-server's service account to call models.

```bash
gcloud projects add-iam-policy-binding PROJECT_ID \
  --role=roles/aiplatform.user --condition=None \
  --member="principal://iam.googleapis.com/projects/PROJECT_NUMBER/locations/global/workloadIdentityPools/PROJECT_ID.svc.id.goog/subject/ns/talam-system/sa/talam-server"
```

**With a service account key,** anywhere else. Give the Google service account the same role and store its JSON key in the Secret:

```bash
kubectl -n talam-system create secret generic talam-llm-credentials --from-file=vertex=key.json
```

If the Secret exists already, [add the file to it](#keep-several-keys-and-switch-between-them). Then add to the `ModelBinding`:

```yaml
  apiKeySecretRef: { name: talam-llm-credentials, key: vertex }
```

## Microsoft Foundry and Azure OpenAI

Both use the key of your Azure resource. Signing in with Entra ID isn't supported yet.

Claude in Microsoft Foundry; `model` is the name of your deployment:

```yaml
spec:
  provider: anthropic
  baseURL: https://RESOURCE.services.ai.azure.com/anthropic
  model: claude-sonnet-5
  apiKeySecretRef: { name: talam-llm-credentials, key: azure }
```

OpenAI's and other models:

```yaml
spec:
  provider: openai-compatible
  baseURL: https://RESOURCE.openai.azure.com/openai/v1
  model: YOUR-DEPLOYMENT
  apiKeySecretRef: { name: talam-llm-credentials, key: azure }
```

## OpenAI, gateways and your own model

`openai-compatible` works with every service that has OpenAI's chat completions API:

| | `baseURL` |
|---|---|
| OpenAI | `https://api.openai.com/v1` |
| A gateway, such as LiteLLM | Its address, usually ending in `/v1` |
| A model you host, for example with vLLM or Ollama | `http://llm.internal.example.com:8000/v1` |

`apiKeySecretRef` is optional here, for a service that needs no key.

## Check that it works

The top of the console shows the provider and model in use. For a mistake in the `ModelBinding`, such as a missing region, look in the server's log. talam-server then keeps the provider it had:

```bash
kubectl -n talam-system logs deploy/talam-server | grep -i modelbinding
```

If the provider refuses the call, the incident's trace shows its answer. The usual reasons are a model that isn't enabled for your account, a missing permission, or a wrong region.

## How well does it explain?

talam's [accuracy tests](https://github.com/nirvanagit/talam/tree/main/deploy/scenarios) have been run with `claude-sonnet-5` from Anthropic only. Another model may explain less well or draft worse fixes. talam checks the form of every fix, whichever model wrote it, and a person approves it.
