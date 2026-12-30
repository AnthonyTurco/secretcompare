package console

import (
	"context"
	"encoding/json"
	"errors"

	"os"
	"slices"
	"strings"
)

type aiConnection struct{ Region, Profile, Role, Auth, Resource, Subscription, ResourceGroup, ClientID string }
type advisorRequest struct {
	Model, Question, Provider, Operation string
	Consent                              bool
	Facts                                advisorFacts
	Connection                           aiConnection
}

func (a *advisorService) info() map[string]string {
	out := map[string]string{}
	if p := a.enterprise; p != nil {
		out["host"] = p.host
		out["model"] = p.model
		out["auth"] = p.header
		if p.discovery {
			out["discovery"] = "enabled"
		}
	}
	if name := os.Getenv("SECRETCOMPARE_AZURE_AI_RESOURCE"); aiResource.MatchString(name) && os.Getenv("SECRETCOMPARE_AZURE_AI_KEY") != "" {
		out["azureResource"] = name
	}
	return out
}

func (p *enterpriseProvider) models(ctx context.Context) ([]string, error) {
	ids := []string{p.model}
	if p.discovery {
		var page struct{ Data []struct{ ID string } }
		if err := callModel(ctx, p.client, strings.TrimSuffix(p.endpoint, "/chat/completions")+"/models", p.header, p.credential, nil, &page); err != nil {
			return nil, err
		}
		for _, m := range page.Data {
			if modelName.MatchString(m.ID) {
				ids = append(ids, m.ID)
			}
		}
	}
	slices.Sort(ids)
	return slices.Compact(ids), nil
}

func (a *advisorService) discover(ctx context.Context, in advisorRequest) ([]string, error) {
	c := in.Connection
	switch in.Provider {
	case "", "ollama":
		return a.localModels(ctx)
	case "azure":
		if c.Auth == "api-key" {
			c.Auth = "entra"
		}
		cred, err := azureIdentity(c)
		if err != nil {
			return nil, err
		}
		return azureDeployments(ctx, a.client, c, cred)
	case "bedrock":
		b, err := bedrockConnection(ctx, a.client, c)
		if err != nil {
			return nil, err
		}
		return b.discover(ctx)
	case "enterprise":
		if a.enterprise != nil {
			return a.enterprise.models(ctx)
		}
	}
	return nil, errors.New("provider unavailable")
}

func testInference(ctx context.Context, p inferenceProvider, model string) error {
	schema := map[string]any{"type": "object", "properties": map[string]any{"status": map[string]string{"type": "string"}}, "required": []string{"status"}, "additionalProperties": false}
	reply, err := p.complete(ctx, model, []map[string]string{{"role": "user", "content": "Reply with a JSON object with status set to ok."}}, schema)
	if err != nil {
		return err
	}
	var result map[string]string
	if json.Unmarshal([]byte(reply), &result) != nil || len(result) != 1 || result["status"] != "ok" {
		return errors.New("invalid response")
	}
	return nil
}
