package console

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"slices"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials/stscreds"
	"github.com/aws/aws-sdk-go-v2/service/bedrock"
	catalog "github.com/aws/aws-sdk-go-v2/service/bedrock/types"
	runtime "github.com/aws/aws-sdk-go-v2/service/bedrockruntime"
	"github.com/aws/aws-sdk-go-v2/service/bedrockruntime/types"
	"github.com/aws/aws-sdk-go-v2/service/sts"
)

type bedrockProvider struct {
	catalog *bedrock.Client
	runtime *runtime.Client
}

var bedrockID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,149}$`)
var aiRegion = regexp.MustCompile(`^(us|eu|ap|ca|me|af|sa|il|mx)-[a-z]+-[1-9][0-9]?$`)
var aiRole = regexp.MustCompile(`^arn:aws:iam::[0-9]{12}:role/[A-Za-z0-9+=,.@_/-]{1,512}$`)
var aiProfile = regexp.MustCompile(`^[A-Za-z0-9_+=,.@-]{1,128}$`)

func bedrockConnection(ctx context.Context, client *http.Client, c aiConnection) (*bedrockProvider, error) {
	if !aiRegion.MatchString(c.Region) || (c.Profile != "" && !aiProfile.MatchString(c.Profile)) || (c.Role != "" && !aiRole.MatchString(c.Role)) {
		return nil, errors.New("invalid AWS configuration")
	}
	opts := []func(*config.LoadOptions) error{config.WithRegion(c.Region), config.WithHTTPClient(client), config.WithRetryMaxAttempts(1)}
	if c.Profile != "" {
		opts = append(opts, config.WithSharedConfigProfile(c.Profile))
	}
	cfg, err := config.LoadDefaultConfig(ctx, opts...)
	if err != nil {
		return nil, err
	}
	// Pin service endpoints independently of the scanner's endpoint overrides.
	endpoint := func(service string) *string {
		return aws.String("https://" + service + "." + c.Region + ".amazonaws.com")
	}
	if c.Role != "" {
		source := sts.NewFromConfig(cfg, func(o *sts.Options) { o.BaseEndpoint = endpoint("sts") })
		cfg.Credentials = aws.NewCredentialsCache(stscreds.NewAssumeRoleProvider(source, c.Role))
	}
	return &bedrockProvider{
		catalog: bedrock.NewFromConfig(cfg, func(o *bedrock.Options) { o.BaseEndpoint = endpoint("bedrock") }),
		runtime: runtime.NewFromConfig(cfg, func(o *runtime.Options) { o.BaseEndpoint = endpoint("bedrock-runtime") }),
	}, nil
}

func (b *bedrockProvider) discover(ctx context.Context) ([]string, error) {
	var ids []string
	models, err := b.catalog.ListFoundationModels(ctx, &bedrock.ListFoundationModelsInput{ByOutputModality: catalog.ModelModalityText})
	if err == nil {
		for _, m := range models.ModelSummaries {
			ids = append(ids, aws.ToString(m.ModelId))
		}
	}
	pages := bedrock.NewListInferenceProfilesPaginator(b.catalog, &bedrock.ListInferenceProfilesInput{})
	for n := 0; pages.HasMorePages() && n < 50; n++ {
		page, e := pages.NextPage(ctx)
		if e != nil {
			if len(ids) == 0 {
				return nil, e
			}
			break
		}
		for _, m := range page.InferenceProfileSummaries {
			if m.Status == catalog.InferenceProfileStatusActive {
				ids = append(ids, aws.ToString(m.InferenceProfileId))
			}
		}
	}
	if len(ids) == 0 && err != nil {
		return nil, err
	}
	slices.Sort(ids)
	return slices.Compact(ids), nil
}

func (b *bedrockProvider) complete(ctx context.Context, model string, messages []map[string]string, schema map[string]any) (string, error) {
	raw, err := json.Marshal(schema)
	if err != nil {
		return "", err
	}
	in := &runtime.ConverseInput{ModelId: aws.String(model),
		OutputConfig:    &types.OutputConfig{TextFormat: &types.OutputFormat{Type: types.OutputFormatTypeJsonSchema, Structure: &types.OutputFormatStructureMemberJsonSchema{Value: types.JsonSchemaDefinition{Name: aws.String("advisor"), Schema: aws.String(string(raw))}}}},
		InferenceConfig: &types.InferenceConfiguration{MaxTokens: aws.Int32(640)},
	}
	for _, m := range messages {
		if m["role"] == "system" {
			in.System = append(in.System, &types.SystemContentBlockMemberText{Value: m["content"]})
			continue
		}
		in.Messages = append(in.Messages, types.Message{Role: types.ConversationRoleUser, Content: []types.ContentBlock{&types.ContentBlockMemberText{Value: m["content"]}}})
	}
	out, err := b.runtime.Converse(ctx, in)
	if err != nil {
		return "", err
	}
	if msg, ok := out.Output.(*types.ConverseOutputMemberMessage); ok {
		for _, block := range msg.Value.Content {
			if t, ok := block.(*types.ContentBlockMemberText); ok {
				return t.Value, nil
			}
		}
	}
	return "", errors.New("missing Bedrock text")
}
