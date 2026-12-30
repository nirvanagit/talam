package llm

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awshttp "github.com/aws/aws-sdk-go-v2/aws/transport/http"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/bedrockruntime"
	"github.com/aws/aws-sdk-go-v2/service/bedrockruntime/types"
	"github.com/aws/smithy-go/auth/bearer"
)

// BedrockSettings is what a ModelBinding says about Amazon Bedrock.
type BedrockSettings struct {
	Region string
	// Model is a model ID, or the ID or ARN of an inference profile.
	Model string
	// APIKey is a Bedrock API key. Empty means the AWS SDK's default
	// credentials: on EKS, the IAM role of talam-server's service account.
	APIKey string
	// BaseURL replaces the region's public endpoint.
	BaseURL string
}

// Bedrock calls Amazon Bedrock's Converse API, which has the same shape for
// every model that Bedrock offers.
type Bedrock struct {
	BedrockSettings

	mu     sync.Mutex
	client *bedrockruntime.Client    // made by the first call, holds the role's temporary credentials
	http   bedrockruntime.HTTPClient // for tests; nil means a new one
}

func (b *Bedrock) Name() string { return "amazon-bedrock:" + b.Model }

func (b *Bedrock) settings() any { return b.BedrockSettings }

func (b *Bedrock) connect(ctx context.Context) (*bedrockruntime.Client, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.client != nil {
		return b.client, nil
	}
	options := func(o *bedrockruntime.Options) {
		if o.HTTPClient = b.http; b.http == nil {
			o.HTTPClient = awshttp.NewBuildableClient().WithTimeout(120 * time.Second)
		}
		// The SDK would repeat a failed call by itself, past the daily limit
		// (ADR-0019). talam has its own retries.
		o.Retryer = aws.NopRetryer{}
		if b.BaseURL != "" {
			o.BaseEndpoint = aws.String(b.BaseURL)
		}
		if b.APIKey != "" {
			// Here, because New puts AWS_BEARER_TOKEN_BEDROCK in its place.
			o.BearerAuthTokenProvider = bearer.StaticTokenProvider{Token: bearer.Token{Value: b.APIKey}}
			o.AuthSchemePreference = []string{"httpBearerAuth"}
		}
	}
	if b.APIKey != "" {
		b.client = bedrockruntime.New(bedrockruntime.Options{Region: b.Region}, options)
		return b.client, nil
	}
	cfg, err := config.LoadDefaultConfig(ctx, config.WithRegion(b.Region))
	if err != nil {
		return nil, fmt.Errorf("AWS credentials: %w", err)
	}
	b.client = bedrockruntime.NewFromConfig(cfg, options)
	return b.client, nil
}

func (b *Bedrock) Complete(ctx context.Context, system, user string) (string, error) {
	client, err := b.connect(ctx)
	if err != nil {
		return "", err
	}
	in := &bedrockruntime.ConverseInput{
		ModelId: aws.String(b.Model),
		System:  []types.SystemContentBlock{&types.SystemContentBlockMemberText{Value: system}},
		Messages: []types.Message{{
			Role:    types.ConversationRoleUser,
			Content: []types.ContentBlock{&types.ContentBlockMemberText{Value: user}},
		}},
	}
	// Some other models refuse a limit this high; they keep their own.
	if strings.Contains(b.Model, "anthropic.claude") {
		in.InferenceConfig = &types.InferenceConfiguration{MaxTokens: aws.Int32(maxOutputTokens)}
	}
	resp, err := client.Converse(ctx, in)
	if err != nil {
		return "", fmt.Errorf("amazon bedrock: %w", shorten(err))
	}
	// Anything but a normal end may have cut the reply off.
	switch resp.StopReason {
	case types.StopReasonEndTurn, types.StopReasonStopSequence:
	case types.StopReasonMaxTokens, types.StopReasonModelContextWindowExceeded:
		return "", unusable("the reply was cut off (stopReason %q)", resp.StopReason)
	default:
		return "", unusable("the model didn't finish its answer (stopReason %q)", resp.StopReason)
	}
	msg, ok := resp.Output.(*types.ConverseOutputMemberMessage)
	if !ok {
		return "", unusable("amazon bedrock returned no message")
	}
	var out strings.Builder
	for _, c := range msg.Value.Content {
		if t, ok := c.(*types.ContentBlockMemberText); ok {
			out.WriteString(t.Value)
		}
	}
	return out.String(), nil
}

// shorten limits an error's text, which can hold a whole response.
func shorten(err error) error {
	if s := err.Error(); len(s) > 700 {
		return errors.New(truncate(s, 700))
	}
	return err
}
